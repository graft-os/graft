pub mod ast;
pub mod eval;
pub mod fmt;
pub mod lexer;
pub mod parser;
pub mod repl;
pub mod span;
pub mod types;

use eval::{EvalOutput, Evaluator};
use parser::Parser;
use span::Diagnostic;
use std::collections::BTreeMap;
use std::path::Path;
use types::{Type, TypeChecker};

#[allow(dead_code)]
pub fn check_and_eval(src: &str) -> Result<(BTreeMap<String, Type>, EvalOutput), Diagnostic> {
    check_and_eval_with_base(src, None)
}

pub fn check_and_eval_file(
    src: &str,
    file: &Path,
) -> Result<(BTreeMap<String, Type>, EvalOutput), Diagnostic> {
    check_and_eval_with_base(src, file.parent())
}

fn check_and_eval_with_base(
    src: &str,
    base_dir: Option<&Path>,
) -> Result<(BTreeMap<String, Type>, EvalOutput), Diagnostic> {
    let program = Parser::parse_source(src)?;
    let mut checker = TypeChecker::with_base_dir(base_dir.map(Path::to_path_buf));
    let types = checker.check_program(&program)?;
    let mut evaluator = Evaluator::with_base_dir(base_dir.map(Path::to_path_buf));
    let output = evaluator.eval_program(&program)?;
    Ok((types, output))
}

#[allow(dead_code)]
pub fn check_only(src: &str) -> Result<BTreeMap<String, Type>, Diagnostic> {
    check_only_with_base(src, None)
}

pub fn check_only_file(src: &str, file: &Path) -> Result<BTreeMap<String, Type>, Diagnostic> {
    check_only_with_base(src, file.parent())
}

fn check_only_with_base(
    src: &str,
    base_dir: Option<&Path>,
) -> Result<BTreeMap<String, Type>, Diagnostic> {
    let program = Parser::parse_source(src)?;
    let mut checker = TypeChecker::with_base_dir(base_dir.map(Path::to_path_buf));
    checker.check_program(&program)
}

/// Type-checks a file and returns *every* diagnostic (all syntax errors, or else all type errors).
pub fn check_all_file(src: &str, file: &Path) -> Result<BTreeMap<String, Type>, Vec<Diagnostic>> {
    // Syntax errors are all reported, but type checking needs a complete program.
    let program = Parser::parse_source_all(src)?;
    let mut checker = TypeChecker::with_base_dir(file.parent().map(Path::to_path_buf));
    let (types, diags) = checker.check_program_all(&program);
    if diags.is_empty() {
        Ok(types)
    } else {
        Err(diags)
    }
}

/// Finds where a registry package `name` is referenced in `src` (`debian.name`,
/// `debian."name"`, or inside a projection `debian.{ ..., name }`), for pointing
/// resolution errors at the source.
pub fn find_package_reference(src: &str, name: &str) -> Option<span::Span> {
    use lexer::{Lexer, RawStringChunk, TokenKind};
    let tokens = Lexer::new(src).tokenize().ok()?;
    let is_name = |k: &TokenKind| match k {
        TokenKind::Ident(s) => s == name,
        TokenKind::StringParts(parts) => {
            matches!(parts.as_slice(), [RawStringChunk::Lit(s)] if s == name)
        }
        _ => false,
    };
    let mut in_projection = false;
    for (i, tok) in tokens.iter().enumerate() {
        match tok.kind {
            TokenKind::LBrace if i > 0 && tokens[i - 1].kind == TokenKind::Dot => {
                in_projection = true;
                continue;
            }
            TokenKind::RBrace => in_projection = false,
            _ => {}
        }
        let after_registry_kw =
            i >= 2 && matches!(&tokens[i - 2].kind, TokenKind::Ident(r) if r == "registry");
        if is_name(&tok.kind)
            && !after_registry_kw
            && (in_projection || (i > 0 && tokens[i - 1].kind == TokenKind::Dot))
        {
            return Some(tok.span);
        }
    }
    None
}

/// Finds where a (nested) record field is defined, e.g. `["services", "dns"]` matches the
/// `dns = ...` key inside the first `services = { ... }`, and `["files", "/etc/motd"]`
/// matches a quoted key. Falls back to the deepest prefix of `path` that was found.
pub fn find_field_definition(src: &str, path: &[&str]) -> Option<span::Span> {
    use lexer::{Lexer, RawStringChunk, TokenKind};
    let tokens = Lexer::new(src).tokenize().ok()?;
    let key_at = |i: usize, name: &str| -> bool {
        let is_name = match &tokens[i].kind {
            TokenKind::Ident(s) => s == name,
            TokenKind::StringParts(parts) => {
                matches!(parts.as_slice(), [RawStringChunk::Lit(s)] if s == name)
            }
            _ => false,
        };
        is_name && tokens.get(i + 1).is_some_and(|t| t.kind == TokenKind::Eq)
    };
    let mut found = None;
    let mut from = 0;
    for name in path {
        let Some(i) = (from..tokens.len()).find(|&i| key_at(i, name)) else {
            break;
        };
        found = Some(tokens[i].span);
        from = i + 1;
    }
    found
}

/// If `err` is a "no package provides 'x'" resolution error and `x` appears in `src`,
/// renders it as a source diagnostic pointing at the reference.
pub fn annotate_resolution_error(err: &str, filename: &str, src: &str) -> Option<String> {
    let rest = err.split("no package provides '").nth(1)?;
    let joined = &rest[..rest.find('\'')?];
    let first = joined.split('|').next()?.trim();
    let first = registry_name_only(first);
    let span = find_package_reference(src, first)?;
    let (message, help) = match err.find(" (did you mean: ") {
        Some(i) => (
            err[..i].trim().to_string(),
            Some(format!(
                "did you mean: {}",
                err[i + 16..].trim_end_matches(')')
            )),
        ),
        None => (err.trim().to_string(), None),
    };
    let mut d = span::Diagnostic::new(span::DiagnosticKind::EvalError, message, span);
    d.help = help;
    Some(d.render(filename, src))
}

fn registry_name_only(spec: &str) -> &str {
    let end = spec.find(['<', '>', '=']).unwrap_or(spec.len());
    spec[..end].trim()
}

#[cfg(test)]
mod locate_tests {
    use super::*;

    #[test]
    fn finds_nested_field_definitions() {
        let src = "let s = system {\n  hostname = \"x\",\n  services = {\n    dns = { after = [\"net\"] },\n  },\n  files = { \"/etc/motd\" = \"hi\" },\n}\n";
        let at = |p: &[&str]| find_field_definition(src, p).map(|sp| &src[sp.start..sp.end]);
        assert_eq!(at(&["hostname"]), Some("hostname"));
        assert_eq!(at(&["services", "dns"]), Some("dns"));
        assert_eq!(at(&["files", "/etc/motd"]), Some("\"/etc/motd\""));
        // Unknown leaf: falls back to the parent key.
        assert_eq!(at(&["services", "nope"]), Some("services"));
        assert_eq!(at(&["nothing"]), None);
    }

    #[test]
    fn finds_field_and_projection_references() {
        let src = "import debian from registry.debian {}\nlet a = debian.jqq\nlet b = compose debian.{ bash, \"libfoo++\" }\n";
        let s = find_package_reference(src, "jqq").unwrap();
        assert_eq!(&src[s.start..s.end], "jqq");
        let s = find_package_reference(src, "bash").unwrap();
        assert_eq!(&src[s.start..s.end], "bash");
        assert!(find_package_reference(src, "libfoo++").is_some());
        assert!(find_package_reference(src, "debian").is_none());
        let msg = annotate_resolution_error(
            "no package provides 'jqq' in debian:trixie:x86_64 (did you mean: jq, jqp?)",
            "t.graft",
            src,
        )
        .unwrap();
        assert!(msg.contains("t.graft:2:16"), "{}", msg);
        assert!(msg.contains("did you mean: jq, jqp?"), "{}", msg);
    }
}
