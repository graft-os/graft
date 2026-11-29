//! `graft fmt`: canonical source formatting.
//!
//! Safety first: every top-level item is pretty-printed from its AST and accepted only if it
//! re-parses to the *identical* AST (spans aside). Items that contain comments, or whose output
//! would not round-trip, are kept verbatim. String, `cmd` and path literals and type
//! annotations are always copied byte-for-byte from the source, so escapes and `"""` blocks
//! are never rewritten. Finally the whole output is re-parsed and compared once more.

use crate::lang::ast::*;
use crate::lang::parser::Parser;
use crate::lang::span::{Diagnostic, DiagnosticKind, Span};

const WIDTH: usize = 90;
const INDENT: &str = "  ";

/// Formats a whole `.graft` source file.
pub fn format_source(src: &str) -> Result<String, Diagnostic> {
    let layout = Parser::parse_layout(src)?;
    let items = &layout.program.items;
    debug_assert_eq!(items.len(), layout.item_extents.len());
    let comments = &layout.comments;
    let mut out = String::new();
    let mut ci = 0; // next comment to place
    let mut cursor = 0; // byte offset up to which the source has been consumed

    for (idx, item) in items.iter().enumerate() {
        let (start, end) = layout.item_extents[idx];
        // Leading comments (and blank-line structure) before this item.
        while ci < comments.len() && comments[ci].start < start {
            let c = comments[ci];
            push_separator(&mut out, &src[cursor..c.start]);
            out.push_str(src[c.start..c.end].trim_end());
            cursor = c.end;
            ci += 1;
        }
        push_separator(&mut out, &src[cursor..start]);

        let inner_comment = comments[ci..].iter().any(|c| c.start < end);
        let original = &src[start..end];
        let text = if inner_comment {
            original.to_string()
        } else {
            let f = Formatter { src };
            let candidate = f.item(item);
            if round_trips(item, &candidate) {
                candidate
            } else {
                original.to_string()
            }
        };
        out.push_str(&text);
        cursor = end;
        while ci < comments.len() && comments[ci].start < end {
            ci += 1; // inside a verbatim item
        }
        // A trailing comment on the same line stays attached.
        if ci < comments.len() && !src[end..comments[ci].start].contains('\n') {
            let c = comments[ci];
            out.push_str("  ");
            out.push_str(src[c.start..c.end].trim_end());
            cursor = c.end;
            ci += 1;
        }
    }
    while ci < comments.len() {
        let c = comments[ci];
        push_separator(&mut out, &src[cursor..c.start]);
        out.push_str(src[c.start..c.end].trim_end());
        cursor = c.end;
        ci += 1;
    }
    let mut out = out.trim_end().to_string();
    out.push('\n');
    if out.trim().is_empty() {
        return Ok(String::new());
    }

    // Whole-file guarantee: identical AST.
    let reparsed = Parser::parse_source(&out).map_err(|d| {
        Diagnostic::new(
            DiagnosticKind::ParseError,
            format!("internal formatter error (output does not parse): {}", d.message),
            Span::new(0, 0),
        )
    })?;
    if shape(&reparsed.items) != shape(items) {
        return Err(Diagnostic::new(
            DiagnosticKind::ParseError,
            "internal formatter error: output changes the program; file left unchanged",
            Span::new(0, 0),
        ));
    }
    Ok(out)
}

/// Emits the newline(s) separating two pieces of output: none at file start, one newline
/// normally, and one blank line if the original gap had a blank line.
fn push_separator(out: &mut String, gap: &str) {
    if out.is_empty() {
        return;
    }
    let newlines = gap.matches('\n').count();
    if newlines >= 2 {
        out.push_str("\n\n");
    } else if newlines == 1 {
        out.push('\n');
    } else {
        // Two items on one line in the source: put them on separate lines.
        out.push('\n');
    }
}

/// Structural fingerprint of the AST with all spans removed.
fn shape<T: std::fmt::Debug>(v: &T) -> String {
    let dbg = format!("{:?}", v);
    let mut out = String::with_capacity(dbg.len());
    let mut rest = dbg.as_str();
    while let Some(i) = rest.find("Span { start: ") {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match rest.find('}') {
            Some(j) => rest = &rest[j + 1..],
            None => break,
        }
    }
    out.push_str(rest);
    out
}

fn round_trips(item: &Item, text: &str) -> bool {
    match Parser::parse_source(text) {
        Ok(p) => p.items.len() == 1 && shape(&p.items[0]) == shape(item),
        Err(_) => false,
    }
}

struct Formatter<'a> {
    src: &'a str,
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let ok_start = chars
        .next()
        .map(|c| c.is_ascii_alphabetic() || c == '_')
        .unwrap_or(false);
    ok_start
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && !matches!(
            s,
            "import"
                | "from"
                | "let"
                | "in"
                | "fn"
                | "if"
                | "then"
                | "else"
                | "match"
                | "true"
                | "false"
                | "self"
                | "super"
                | "cmd"
        )
}

fn quote(s: &str) -> String {
    let mut q = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            '\n' => q.push_str("\\n"),
            '\t' => q.push_str("\\t"),
            '\r' => q.push_str("\\r"),
            '$' => q.push_str("\\$"),
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

fn name(s: &str) -> String {
    if is_ident(s) {
        s.to_string()
    } else {
        quote(s)
    }
}

fn binop(op: BinaryOp) -> (&'static str, u8) {
    match op {
        BinaryOp::Or => ("||", 1),
        BinaryOp::And => ("&&", 2),
        BinaryOp::Eq => ("==", 3),
        BinaryOp::Neq => ("!=", 3),
        BinaryOp::Lt => ("<", 4),
        BinaryOp::Le => ("<=", 4),
        BinaryOp::Gt => (">", 4),
        BinaryOp::Ge => (">=", 4),
        BinaryOp::Merge => ("&", 5),
        BinaryOp::Add => ("+", 6),
        BinaryOp::Sub => ("-", 6),
        BinaryOp::Concat => ("++", 6),
        BinaryOp::Mul => ("*", 7),
        BinaryOp::Div => ("/", 7),
    }
}

const PREC_UNARY: u8 = 8;
const PREC_POSTFIX: u8 = 9;

fn prec(e: &Expr) -> u8 {
    match &e.kind {
        ExprKind::Lambda { .. } | ExprKind::Let { .. } | ExprKind::If { .. } | ExprKind::Match { .. } => 0,
        ExprKind::Binary { op, .. } => binop(*op).1,
        ExprKind::Unary { .. } => PREC_UNARY,
        ExprKind::Int(n) if *n < 0 => PREC_UNARY,
        ExprKind::Call { .. } | ExprKind::FieldAccess { .. } | ExprKind::ProjectList { .. } => {
            PREC_POSTFIX
        }
        _ => 10,
    }
}

impl<'a> Formatter<'a> {
    fn slice(&self, span: Span) -> &'a str {
        &self.src[span.start..span.end]
    }

    fn item(&self, item: &Item) -> String {
        match item {
            Item::ImportRegistry {
                alias,
                provider,
                config,
                ..
            } => {
                let head = format!("import {} from registry.{} ", alias, provider);
                let cfg = self.expr(config, 0, head.len());
                format!("{}{}", head, cfg)
            }
            Item::ImportFile { alias, path, span } => {
                // Keep the path token exactly as written (bare path or quoted string).
                let text = self.slice(*span);
                match text.find(" from ") {
                    Some(i) => format!("import {} from {}", alias, text[i + 6..].trim()),
                    None => format!("import {} from {}", alias, quote(path)),
                }
            }
            Item::Let { name: n, ty, value, .. } => {
                let mut head = format!("let {}", n);
                if let Some(t) = ty {
                    head.push_str(": ");
                    head.push_str(self.slice(t.span).trim());
                }
                head.push_str(" = ");
                let v = self.expr(value, 0, head.len());
                format!("{}{}", head, v)
            }
            Item::Expr(e) => self.expr(e, 0, 0),
        }
    }

    /// Single-line rendering.
    fn flat(&self, e: &Expr) -> String {
        match &e.kind {
            ExprKind::Int(n) => n.to_string(),
            ExprKind::Bool(b) => b.to_string(),
            ExprKind::Str(_) | ExprKind::Cmd(_) | ExprKind::Path(_) => self.slice(e.span).to_string(),
            ExprKind::Var(v) => v.clone(),
            ExprKind::SelfRef => "self".into(),
            ExprKind::SuperRef => "super".into(),
            ExprKind::List(items) => {
                if items.is_empty() {
                    "[]".into()
                } else {
                    format!(
                        "[{}]",
                        items.iter().map(|i| self.flat(i)).collect::<Vec<_>>().join(", ")
                    )
                }
            }
            ExprKind::Record(fields) => {
                if fields.is_empty() {
                    "{}".into()
                } else {
                    format!(
                        "{{ {} }}",
                        fields
                            .iter()
                            .map(|f| self.field_flat(f))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            ExprKind::FieldAccess { target, field } => {
                format!("{}.{}", self.operand(target, PREC_POSTFIX), name(field))
            }
            ExprKind::ProjectList { target, fields } => format!(
                "{}.{{ {} }}",
                self.operand(target, PREC_POSTFIX),
                fields.iter().map(|f| name(f)).collect::<Vec<_>>().join(", ")
            ),
            ExprKind::Lambda { params, body } => {
                format!("{}{}", self.lambda_head(e, params), self.flat(body))
            }
            ExprKind::Call { callee, args } => {
                let head = self.operand(callee, PREC_POSTFIX);
                if let Some(arg) = juxtaposed_arg(args) {
                    format!("{} {}", head, self.flat(arg))
                } else {
                    format!(
                        "{}({})",
                        head,
                        args.iter().map(|a| self.flat(a)).collect::<Vec<_>>().join(", ")
                    )
                }
            }
            ExprKind::Let { name: n, ty, value, body } => {
                let t = ty
                    .as_ref()
                    .map(|t| format!(": {}", self.slice(t.span).trim()))
                    .unwrap_or_default();
                format!("let {}{} = {} in {}", n, t, self.flat(value), self.flat(body))
            }
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => format!(
                "if {} then {} else {}",
                self.flat(cond),
                self.flat(then_branch),
                self.flat(else_branch)
            ),
            ExprKind::Match { scrutinee, arms } => format!(
                "match {} {{ {} }}",
                self.operand(scrutinee, 1),
                arms.iter()
                    .map(|a| format!("{} -> {}", pattern(&a.pat), self.flat(&a.body)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ExprKind::Unary { op, expr } => {
                let sym = if *op == UnaryOp::Neg { "-" } else { "!" };
                format!("{}{}", sym, self.operand(expr, PREC_UNARY))
            }
            ExprKind::Binary { op, left, right } => {
                let (sym, p) = binop(*op);
                format!(
                    "{} {} {}",
                    self.operand(left, p),
                    sym,
                    self.operand(right, p + 1)
                )
            }
        }
    }

    /// Flat rendering of `e`, parenthesized if its precedence is below `min`.
    fn operand(&self, e: &Expr, min: u8) -> String {
        let s = self.flat(e);
        if prec(e) < min {
            format!("({})", s)
        } else {
            s
        }
    }

    fn params(&self, params: &[(String, Option<TypeExpr>)]) -> String {
        params
            .iter()
            .map(|(n, t)| match t {
                Some(t) => format!("{}: {}", n, self.slice(t.span).trim()),
                None => n.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn field_key(&self, f: &RecordField) -> String {
        if f.path.len() == 1 && !is_ident(&f.path[0]) {
            quote(&f.path[0])
        } else {
            f.path.join(".")
        }
    }

    fn is_pun(f: &RecordField) -> bool {
        f.path.len() == 1
            && is_ident(&f.path[0])
            && matches!(&f.value.kind, ExprKind::Var(v) if *v == f.path[0])
    }

    fn field_flat(&self, f: &RecordField) -> String {
        if Self::is_pun(f) {
            f.path[0].clone()
        } else {
            format!("{} = {}", self.field_key(f), self.flat(&f.value))
        }
    }

    /// Whether the author left a blank line between two sibling elements.
    fn blank_between(&self, a: Span, b: Span) -> bool {
        a.end <= b.start && self.src[a.end..b.start].matches('\n').count() >= 2
    }

    /// A record / list / projection the author wrote across several lines stays expanded
    /// (and so does everything containing one).
    fn forced_break(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Record(fields) => {
                (!fields.is_empty() && self.slice(e.span).contains('\n'))
                    || fields.iter().any(|f| self.forced_break(&f.value))
            }
            ExprKind::List(items) => {
                (!items.is_empty() && self.slice(e.span).contains('\n'))
                    || items.iter().any(|i| self.forced_break(i))
            }
            ExprKind::ProjectList { target, fields } => {
                let s = self.slice(e.span);
                let body = s.rfind(".{").map(|i| &s[i..]).unwrap_or("");
                (!fields.is_empty() && body.contains('\n')) || self.forced_break(target)
            }
            ExprKind::Call { callee, args } => {
                self.forced_break(callee) || args.iter().any(|a| self.forced_break(a))
            }
            ExprKind::FieldAccess { target, .. } => self.forced_break(target),
            ExprKind::Binary { left, right, .. } => {
                self.forced_break(left) || self.forced_break(right)
            }
            ExprKind::Lambda { body, .. } => self.forced_break(body),
            ExprKind::Let { value, body, .. } => self.forced_break(value) || self.forced_break(body),
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.forced_break(cond)
                    || self.forced_break(then_branch)
                    || self.forced_break(else_branch)
            }
            ExprKind::Match { arms, .. } => arms.iter().any(|a| self.forced_break(&a.body)),
            ExprKind::Unary { expr, .. } => self.forced_break(expr),
            _ => false,
        }
    }

    /// `fn(x) -> ...` or `\x -> ...`, matching how the lambda was written.
    fn lambda_head(&self, e: &Expr, params: &[(String, Option<TypeExpr>)]) -> String {
        if self.src[e.span.start..].starts_with("fn") {
            format!("fn({}) -> ", self.params(params))
        } else {
            format!("\\{} -> ", self.params(params))
        }
    }

    /// Layout-aware rendering starting at column `col`, with block indentation `indent`.
    fn expr(&self, e: &Expr, indent: usize, col: usize) -> String {
        let flat = self.flat(e);
        if !flat.contains('\n') && col + flat.len() <= WIDTH && !self.forced_break(e) {
            return flat;
        }
        let pad = INDENT.repeat(indent);
        let inner = INDENT.repeat(indent + 1);
        match &e.kind {
            ExprKind::Record(fields) if !fields.is_empty() => {
                let mut s = String::from("{\n");
                for (i, f) in fields.iter().enumerate() {
                    if i > 0 && self.blank_between(fields[i - 1].span, f.span) {
                        s.push('\n');
                    }
                    s.push_str(&inner);
                    if Self::is_pun(f) {
                        s.push_str(&f.path[0]);
                    } else {
                        let key = format!("{} = ", self.field_key(f));
                        let v = self.expr(&f.value, indent + 1, inner.len() + key.len());
                        s.push_str(&key);
                        s.push_str(&v);
                    }
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::List(items) if !items.is_empty() => {
                let mut s = String::from("[\n");
                for (n, i) in items.iter().enumerate() {
                    if n > 0 && self.blank_between(items[n - 1].span, i.span) {
                        s.push('\n');
                    }
                    s.push_str(&inner);
                    s.push_str(&self.expr(i, indent + 1, inner.len()));
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push(']');
                s
            }
            ExprKind::ProjectList { target, fields } if prec(target) >= PREC_POSTFIX => {
                let mut s = format!("{}.{{\n", self.flat(target));
                for f in fields {
                    s.push_str(&inner);
                    s.push_str(&name(f));
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::Call { callee, args } if prec(callee) >= PREC_POSTFIX => {
                let head = self.flat(callee);
                if let Some(arg) = juxtaposed_arg(args) {
                    let a = self.expr(arg, indent, col + head.len() + 1);
                    return format!("{} {}", head, a);
                }
                let mut s = format!("{}(\n", head);
                for a in args {
                    s.push_str(&inner);
                    s.push_str(&self.expr(a, indent + 1, inner.len()));
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push(')');
                s
            }
            ExprKind::Binary { op, left, right } => {
                let (sym, p) = binop(*op);
                let l = if prec(left) < p {
                    format!("({})", self.flat(left))
                } else {
                    self.expr(left, indent, col)
                };
                let last_line = l.rsplit('\n').next().unwrap_or(&l).len();
                let rcol = if l.contains('\n') { last_line } else { col + l.len() } + sym.len() + 2;
                let r = if prec(right) < p + 1 {
                    format!("({})", self.flat(right))
                } else {
                    self.expr(right, indent, rcol)
                };
                format!("{} {} {}", l, sym, r)
            }
            ExprKind::Lambda { params, body } => {
                let head = self.lambda_head(e, params);
                let b = self.expr(body, indent, col + head.len());
                format!("{}{}", head, b)
            }
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => format!(
                "if {}\n{}then {}\n{}else {}",
                self.flat(cond),
                inner,
                self.expr(then_branch, indent + 1, inner.len() + 5),
                inner,
                self.expr(else_branch, indent + 1, inner.len() + 5)
            ),
            ExprKind::Match { scrutinee, arms } => {
                let mut s = format!("match {} {{\n", self.operand(scrutinee, 1));
                for a in arms {
                    let head = format!("{} -> ", pattern(&a.pat));
                    s.push_str(&inner);
                    s.push_str(&head);
                    s.push_str(&self.expr(&a.body, indent + 1, inner.len() + head.len()));
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::Let { name: n, ty, value, body } => {
                let t = ty
                    .as_ref()
                    .map(|t| format!(": {}", self.slice(t.span).trim()))
                    .unwrap_or_default();
                let head = format!("let {}{} = ", n, t);
                let v = self.expr(value, indent, col + head.len());
                format!("{}{} in\n{}{}", head, v, pad, self.expr(body, indent, pad.len()))
            }
            _ => flat,
        }
    }
}

/// Single record / list / projection arguments are written ML-style: `shell { ... }`.
fn juxtaposed_arg(args: &[Expr]) -> Option<&Expr> {
    match args {
        [a] if matches!(
            a.kind,
            ExprKind::Record(_) | ExprKind::List(_) | ExprKind::ProjectList { .. }
        ) =>
        {
            Some(a)
        }
        _ => None,
    }
}

fn pattern(p: &Pattern) -> String {
    match p {
        Pattern::Wildcard => "_".into(),
        Pattern::Var(v) => v.clone(),
        Pattern::Int(n) => n.to_string(),
        Pattern::Bool(b) => b.to_string(),
        Pattern::Str(s) => quote(s),
    }
}

#[cfg(test)]
mod tests {
    use super::format_source;

    #[test]
    fn formats_layout_and_keeps_comments() {
        let src = "-- header\nimport debian from registry.debian {release=\"trixie\"}\n\n\nlet x={a=1,b=[1,2]}  -- trailing\nlet y = x.a+2*3\nlet keep = { a = 1, -- inner comment\n  b = 2 }\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "-- header\nimport debian from registry.debian { release = \"trixie\" }\n\nlet x = { a = 1, b = [1, 2] }  -- trailing\nlet y = x.a + 2 * 3\nlet keep = { a = 1, -- inner comment\n  b = 2 }\n"
        );
        assert_eq!(format_source(&out).unwrap(), out, "idempotent");
    }

    #[test]
    fn breaks_long_records_and_preserves_precedence() {
        let src = "let s = shell { env = compose debian.{ bash, coreutils, jq, curl, git, ripgrep, fd-find }, vars = { A = \"1\" }, hook = \"echo hi\", tools = [] }\nlet p = (1 + 2) * 3\nlet q = 1 - (2 - 3)\nlet f = (\\x -> x + 1)(2)\nlet m = match p { 1 -> \"a\", _ -> \"b\" }\n";
        let out = format_source(src).unwrap();
        assert!(out.contains("let s = shell {\n  env = compose debian.{ bash, coreutils, jq, curl, git, ripgrep, fd-find },\n"), "{}", out);
        assert!(out.contains("let p = (1 + 2) * 3\n"));
        assert!(out.contains("let q = 1 - (2 - 3)\n"));
        assert!(out.contains("let f = (\\x -> x + 1)(2)\n"));
        assert_eq!(format_source(&out).unwrap(), out);
    }

    #[test]
    fn author_layout_is_respected() {
        let src = "let s = system {\n  a = 1,\n\n  b = [\n    1,\n  ],\n  f = fn(x: Int) -> x,\n}\n";
        let out = format_source(src).unwrap();
        assert_eq!(out, "let s = system {\n  a = 1,\n\n  b = [\n    1,\n  ],\n  f = fn(x: Int) -> x,\n}\n");
    }

    #[test]
    fn string_literals_are_copied_verbatim() {
        let src = "let s = \"a\\tb ${toString(1+1)} \\$HOME\"\nlet m = \"\"\"\n  line1\n    line2\n\"\"\"\nlet c = cmd \"echo \\\"$OUT\\\"\"\n";
        let out = format_source(src).unwrap();
        assert!(out.contains("\"a\\tb ${toString(1+1)} \\$HOME\""));
        assert!(out.contains("\"\"\"\n  line1\n    line2\n\"\"\""));
        assert!(out.contains("cmd \"echo \\\"$OUT\\\"\""));
    }
}
