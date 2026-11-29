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

/// Type-checks a file and returns *every* diagnostic (a parse error is still fatal).
pub fn check_all_file(src: &str, file: &Path) -> Result<BTreeMap<String, Type>, Vec<Diagnostic>> {
    let program = Parser::parse_source(src).map_err(|d| vec![d])?;
    let mut checker = TypeChecker::with_base_dir(file.parent().map(Path::to_path_buf));
    let (types, diags) = checker.check_program_all(&program);
    if diags.is_empty() {
        Ok(types)
    } else {
        Err(diags)
    }
}
