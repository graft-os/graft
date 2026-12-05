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
    let import_align = import_alignment(src, items, &layout.item_extents, comments);
    let mut texts: Vec<String> = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let (start, end) = layout.item_extents[idx];
        let inner: Vec<Span> = comments
            .iter()
            .copied()
            .filter(|c| c.start >= start && c.start < end)
            .collect();
        let original = &src[start..end];
        let f = Formatter {
            src,
            comments: inner.clone(),
            emitted: std::cell::RefCell::new(Vec::new()),
        };
        let candidate = f.item(item, import_align[idx]);
        let mut emitted = f.emitted.borrow().clone();
        emitted.sort_unstable();
        let all_comments_placed = emitted == inner.iter().map(|c| c.start).collect::<Vec<_>>();
        texts.push(if all_comments_placed && round_trips(item, &candidate) {
            candidate
        } else {
            if std::env::var_os("GRAFT_FMT_DEBUG").is_some() {
                eprintln!(
                    "[fmt] item at byte {} kept verbatim (no round-trip):\n{}",
                    start, candidate
                );
            }
            original.to_string()
        });
    }
    align_top_level_lets(src, items, &layout.item_extents, comments, &mut texts);

    let mut out = String::new();
    let mut ci = 0; // next comment to place
    let mut cursor = 0; // byte offset up to which the source has been consumed

    for (idx, &(start, end)) in layout.item_extents.iter().enumerate() {
        // Leading comments (and blank-line structure) before this item.
        while ci < comments.len() && comments[ci].start < start {
            let c = comments[ci];
            push_separator(&mut out, &src[cursor..c.start]);
            out.push_str(src[c.start..c.end].trim_end());
            cursor = c.end;
            ci += 1;
        }
        push_separator(&mut out, &src[cursor..start]);

        out.push_str(&texts[idx]);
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
            format!(
                "internal formatter error (output does not parse): {}",
                d.message
            ),
            Span::new(0, 0),
        )
    })?;
    let comment_texts = |text: &str, spans: &[Span]| -> Vec<String> {
        spans
            .iter()
            .map(|c| text[c.start..c.end].trim_end().to_string())
            .collect()
    };
    let out_layout = Parser::parse_layout(&out).ok();
    let comments_kept = out_layout
        .map(|l| comment_texts(&out, &l.comments) == comment_texts(src, comments))
        .unwrap_or(false);
    if shape(&reparsed.items) != shape(items) || !comments_kept {
        return Err(Diagnostic::new(
            DiagnosticKind::ParseError,
            "internal formatter error: output changes the program; file left unchanged",
            Span::new(0, 0),
        ));
    }
    Ok(out)
}

/// Column widths `(alias, registry.<provider>)` for runs of consecutive import lines that the
/// author aligned (`import debian   from registry.debian { ... }`); `(0, 0)` = unaligned.
fn import_alignment(
    src: &str,
    items: &[Item],
    extents: &[(usize, usize)],
    comments: &[Span],
) -> Vec<(usize, usize)> {
    let mut out = vec![(0usize, 0usize); items.len()];
    let is_import = |i: usize| {
        matches!(
            items[i],
            Item::ImportRegistry { .. } | Item::ImportFile { .. }
        )
    };
    let mut i = 0;
    while i < items.len() {
        if !is_import(i) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < items.len() && is_import(j) {
            let gap = &src[extents[j - 1].1..extents[j].0];
            let commented = comments
                .iter()
                .any(|c| c.start >= extents[j - 1].1 && c.end <= extents[j].0);
            if gap.matches('\n').count() != 1 || commented {
                break;
            }
            j += 1;
        }
        if j - i > 1 {
            let mut alias_w = 0;
            let mut prov_w = 0;
            let mut alias_padded = false;
            let mut prov_padded = false;
            for k in i..j {
                let text = &src[extents[k].0..extents[k].1];
                match &items[k] {
                    Item::ImportRegistry {
                        alias, provider, ..
                    } => {
                        alias_w = alias_w.max(alias.len());
                        prov_w = prov_w.max(provider.len() + 9);
                        let reg = format!("registry.{}", provider);
                        if let Some(p) = text.find(&reg) {
                            prov_padded |= text[p + reg.len()..].starts_with("  ");
                        }
                    }
                    Item::ImportFile { alias, .. } => alias_w = alias_w.max(alias.len()),
                    _ => {}
                }
                let alias = match &items[k] {
                    Item::ImportRegistry { alias, .. } | Item::ImportFile { alias, .. } => alias,
                    _ => continue,
                };
                if let Some(rest) = text.strip_prefix("import ") {
                    if let Some(after) = rest.trim_start().strip_prefix(alias.as_str()) {
                        alias_padded |= after.starts_with("  ");
                    }
                }
            }
            for slot in out.iter_mut().take(j).skip(i) {
                *slot = (
                    if alias_padded { alias_w } else { 0 },
                    if prov_padded { prov_w } else { 0 },
                );
            }
        }
        i = j;
    }
    out
}

/// Pads `let name = ...` in runs of consecutive single-line, unannotated top-level lets that
/// the author aligned (`let debugFlags   = ...`).
fn align_top_level_lets(
    src: &str,
    items: &[Item],
    extents: &[(usize, usize)],
    comments: &[Span],
    texts: &mut [String],
) {
    let single_line: Vec<bool> = texts.iter().map(|t| !t.contains('\n')).collect();
    let name_of = |i: usize| match &items[i] {
        Item::Let { name, ty: None, .. } if single_line[i] => Some(name.clone()),
        _ => None,
    };
    let mut i = 0;
    while i < items.len() {
        if name_of(i).is_none() {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < items.len() && name_of(j).is_some() {
            let gap = &src[extents[j - 1].1..extents[j].0];
            let commented = comments
                .iter()
                .any(|c| c.start >= extents[j - 1].1 && c.end <= extents[j].0);
            if gap.matches('\n').count() != 1 || commented {
                break;
            }
            j += 1;
        }
        if j - i > 1 {
            let padded = (i..j).any(|k| {
                let name = name_of(k).unwrap_or_default();
                src[extents[k].0..extents[k].1]
                    .strip_prefix("let ")
                    .and_then(|r| r.strip_prefix(name.as_str()))
                    .map(|r| r.starts_with("  "))
                    .unwrap_or(false)
            });
            if padded {
                let w = (i..j)
                    .map(|k| name_of(k).unwrap_or_default().len())
                    .max()
                    .unwrap_or(0);
                for (k, text) in texts.iter_mut().enumerate().take(j).skip(i) {
                    let name = name_of_item(&items[k]);
                    let from = format!("let {} = ", name);
                    let to = format!("let {}{} = ", name, " ".repeat(w - name.len()));
                    *text = text.replacen(&from, &to, 1);
                }
            }
        }
        i = j;
    }
}

fn name_of_item(item: &Item) -> String {
    match item {
        Item::Let { name, .. } => name.clone(),
        _ => String::new(),
    }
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
    /// Comments inside the item being formatted.
    comments: Vec<Span>,
    /// Start offsets of the comments written so far (each must be written exactly once).
    emitted: std::cell::RefCell<Vec<usize>>,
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
        BinaryOp::Pipe => ("|>", 1),
        BinaryOp::Or => ("||", 2),
        BinaryOp::And => ("&&", 3),
        BinaryOp::Eq => ("==", 4),
        BinaryOp::Neq => ("!=", 4),
        BinaryOp::Lt => ("<", 5),
        BinaryOp::Le => ("<=", 5),
        BinaryOp::Gt => (">", 5),
        BinaryOp::Ge => (">=", 5),
        BinaryOp::Merge => ("&", 6),
        BinaryOp::Add => ("+", 7),
        BinaryOp::Sub => ("-", 7),
        BinaryOp::Concat => ("++", 7),
        BinaryOp::Mul => ("*", 8),
        BinaryOp::Div => ("/", 8),
        BinaryOp::Mod => ("%", 8),
    }
}

const PREC_UNARY: u8 = 9;
const PREC_POSTFIX: u8 = 10;

fn prec(e: &Expr) -> u8 {
    match &e.kind {
        ExprKind::Lambda { .. }
        | ExprKind::Let { .. }
        | ExprKind::If { .. }
        | ExprKind::Match { .. } => 0,
        ExprKind::Binary { op, .. } => binop(*op).1,
        ExprKind::Unary { .. } => PREC_UNARY,
        ExprKind::Int(n) if *n < 0 => PREC_UNARY,
        ExprKind::Call { .. } | ExprKind::FieldAccess { .. } | ExprKind::ProjectList { .. } => {
            PREC_POSTFIX
        }
        _ => 11,
    }
}

impl<'a> Formatter<'a> {
    fn slice(&self, span: Span) -> &'a str {
        &self.src[span.start..span.end]
    }

    fn item(&self, item: &Item, align: (usize, usize)) -> String {
        let (alias_w, prov_w) = align;
        let pad = |s: &str, w: usize| format!("{}{}", s, " ".repeat(w.saturating_sub(s.len())));
        match item {
            Item::ImportRegistry {
                alias,
                provider,
                config,
                ..
            } => {
                let head = format!(
                    "import {} from {} ",
                    pad(alias, alias_w),
                    pad(&format!("registry.{}", provider), prov_w)
                );
                let cfg = self.expr(config, 0, head.len());
                format!("{}{}", head, cfg)
            }
            Item::ImportFile { alias, path, span } => {
                // Keep the path token exactly as written (bare path or quoted string).
                let text = self.slice(*span);
                let target = match text.find(" from ") {
                    Some(i) => text[i + 6..].trim().to_string(),
                    None => quote(path),
                };
                format!("import {} from {}", pad(alias, alias_w), target)
            }
            Item::Let {
                name: n, ty, value, ..
            } => {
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
            ExprKind::Str(_) | ExprKind::Cmd(_) | ExprKind::Path(_) => {
                self.slice(e.span).to_string()
            }
            ExprKind::Var(v) => v.clone(),
            ExprKind::SelfRef => "self".into(),
            ExprKind::SuperRef => "super".into(),
            ExprKind::List(items) => {
                if items.is_empty() {
                    "[]".into()
                } else {
                    let padded = self
                        .src
                        .get(e.span.start + 1..e.span.start + 2)
                        .map(|c| c.chars().all(char::is_whitespace))
                        .unwrap_or(true);
                    let body = items
                        .iter()
                        .map(|i| self.flat(i))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if padded {
                        format!("[ {} ]", body)
                    } else {
                        format!("[{}]", body)
                    }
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
                fields
                    .iter()
                    .map(|f| name(f))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ExprKind::Lambda { params, body } => {
                format!("{}{}", self.lambda_head(e, params), self.flat(body))
            }
            ExprKind::Call { callee, args } => {
                let head = self.operand(callee, PREC_POSTFIX);
                if let Some(arg) = self.juxtaposed(callee, args) {
                    format!("{} {}", head, self.flat(arg))
                } else {
                    format!(
                        "{}({})",
                        head,
                        args.iter()
                            .map(|a| self.flat(a))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            ExprKind::Let {
                name: n,
                ty,
                value,
                body,
            } => {
                let t = ty
                    .as_ref()
                    .map(|t| format!(": {}", self.slice(t.span).trim()))
                    .unwrap_or_default();
                format!(
                    "let {}{} = {} in {}",
                    n,
                    t,
                    self.flat(value),
                    self.flat(body)
                )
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
                self.operand(scrutinee, 2),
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

    /// `{ a }` shorthand, kept only where the author wrote it that way.
    fn is_pun(&self, f: &RecordField) -> bool {
        f.path.len() == 1
            && is_ident(&f.path[0])
            && matches!(&f.value.kind, ExprKind::Var(v) if *v == f.path[0])
            && !self.slice(f.span).contains('=')
    }

    fn field_flat(&self, f: &RecordField) -> String {
        if self.is_pun(f) {
            f.path[0].clone()
        } else {
            format!("{} = {}", self.field_key(f), self.flat(&f.value))
        }
    }

    fn has_comment_in(&self, span: Span) -> bool {
        self.comments
            .iter()
            .any(|c| c.start >= span.start && c.end <= span.end)
    }

    fn comments_between(&self, from: usize, to: usize) -> Vec<Span> {
        self.comments
            .iter()
            .copied()
            .filter(|c| c.start >= from && c.end <= to)
            .collect()
    }

    fn comment_text(&self, c: Span) -> &'a str {
        self.emitted.borrow_mut().push(c.start);
        self.src[c.start..c.end].trim_end()
    }

    /// Writes the elements of an expanded `{ ... }` / `[ ... ]` block with their comments.
    /// `open_end` is the offset just after the opening bracket, `close` the closing bracket.
    fn block_elements(
        &self,
        out: &mut String,
        spans: &[Span],
        rendered: &[String],
        open_end: usize,
        close: usize,
        inner: &str,
    ) {
        let mut prev_end = open_end;
        for (i, (span, text)) in spans.iter().zip(rendered).enumerate() {
            // Leading comments on their own lines (trailing ones were taken by the previous element).
            let mut gap_from = prev_end;
            for c in self.comments_between(prev_end, span.start) {
                if self.emitted.borrow().contains(&c.start) {
                    gap_from = c.end;
                    continue;
                }
                if i > 0 && self.blank_gap(gap_from, c.start) {
                    out.push('\n');
                }
                out.push_str(inner);
                out.push_str(self.comment_text(c));
                out.push('\n');
                gap_from = c.end;
            }
            if i > 0 && self.blank_gap(gap_from, span.start) {
                out.push('\n');
            }
            out.push_str(inner);
            out.push_str(text);
            out.push(',');
            let next_start = spans.get(i + 1).map(|s| s.start).unwrap_or(close);
            if let Some(c) = self.comments_between(span.end, next_start).first().copied() {
                if !self.src[span.end..c.start].contains('\n') {
                    out.push_str("  ");
                    out.push_str(self.comment_text(c));
                }
            }
            out.push('\n');
            prev_end = span.end;
        }
        // Comments after the last element.
        let mut gap_from = prev_end;
        for c in self.comments_between(prev_end, close) {
            if self.emitted.borrow().contains(&c.start) {
                gap_from = c.end;
                continue;
            }
            if self.blank_gap(gap_from, c.start) {
                out.push('\n');
            }
            out.push_str(inner);
            out.push_str(self.comment_text(c));
            out.push('\n');
            gap_from = c.end;
        }
    }

    /// The single argument of a call written ML-style (`isolate arch.jq`, `shell { ... }`).
    fn juxtaposed<'e>(&self, callee: &Expr, args: &'e [Expr]) -> Option<&'e Expr> {
        if let Some(a) = juxtaposed_arg(args) {
            return Some(a);
        }
        let [a] = args else { return None };
        let simple = matches!(
            &a.kind,
            ExprKind::Var(_)
                | ExprKind::FieldAccess { .. }
                | ExprKind::Str(_)
                | ExprKind::Cmd(_)
                | ExprKind::Path(_)
                | ExprKind::Bool(_)
        ) || matches!(a.kind, ExprKind::Int(n) if n >= 0);
        let between = self.src.get(callee.span.end..a.span.start)?;
        (simple && !between.contains('(') && between.trim().is_empty()).then_some(a)
    }

    /// Whether the author padded this field's key to align its `=` (`boot   = [...]`).
    fn key_is_padded(&self, f: &RecordField) -> bool {
        if self.is_pun(f) || f.value.span.start < f.span.start {
            return false;
        }
        let head = &self.src[f.span.start..f.value.span.start];
        match head.rfind('=') {
            Some(i) => head[..i].ends_with("  "),
            None => false,
        }
    }

    /// Renders expanded record fields. Runs of single-line fields (not separated by a blank
    /// line or an own-line comment) keep their `=` aligned when the author aligned them.
    fn aligned_fields(&self, fields: &[RecordField], indent: usize, inner: &str) -> Vec<String> {
        // First pass: keys and values (values rendered as if unaligned).
        let parts: Vec<Option<(String, String)>> = fields
            .iter()
            .map(|f| {
                if self.is_pun(f) {
                    None
                } else {
                    let key = self.field_key(f);
                    let v = self.expr(&f.value, indent + 1, inner.len() + key.len() + 3);
                    Some((key, v))
                }
            })
            .collect();
        // Group consecutive alignable fields.
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for (i, f) in fields.iter().enumerate() {
            let alignable = matches!(&parts[i], Some((_, v)) if !v.contains('\n'));
            let breaks = i == 0
                || !alignable
                || parts[i - 1]
                    .as_ref()
                    .map(|(_, v)| v.contains('\n'))
                    .unwrap_or(true)
                || self.blank_gap(fields[i - 1].span.end, f.span.start)
                || self
                    .comments_between(fields[i - 1].span.end, f.span.start)
                    .iter()
                    .any(|c| self.src[fields[i - 1].span.end..c.start].contains('\n'));
            if alignable {
                if breaks || groups.is_empty() {
                    groups.push(vec![i]);
                } else {
                    groups.last_mut().unwrap().push(i);
                }
            } else {
                groups.push(Vec::new());
            }
        }
        let mut width = vec![0usize; fields.len()];
        for g in groups.iter().filter(|g| g.len() > 1) {
            if g.iter().any(|&i| self.key_is_padded(&fields[i])) {
                let w = g
                    .iter()
                    .map(|&i| {
                        parts[i]
                            .as_ref()
                            .map(|(k, _)| k.chars().count())
                            .unwrap_or(0)
                    })
                    .max()
                    .unwrap_or(0);
                for &i in g {
                    width[i] = w;
                }
            }
        }
        fields
            .iter()
            .enumerate()
            .map(|(i, f)| match &parts[i] {
                None => f.path[0].clone(),
                Some((k, v)) => {
                    let pad = width[i].saturating_sub(k.chars().count());
                    format!("{}{} = {}", k, " ".repeat(pad), v)
                }
            })
            .collect()
    }

    /// Byte spans of the field tokens of a projection `target.{ a, "b", c }` (the AST keeps
    /// only the names), plus the offset just after `{`.
    fn projection_field_spans(
        &self,
        from: usize,
        end: usize,
        n: usize,
    ) -> Option<(Vec<Span>, usize)> {
        use crate::lang::lexer::{Lexer, TokenKind};
        let tokens = Lexer::with_offset(&self.src[from..end], from)
            .tokenize()
            .ok()?;
        let open = tokens.iter().position(|t| t.kind == TokenKind::LBrace)?;
        let spans: Vec<Span> = tokens[open + 1..]
            .iter()
            .filter(|t| {
                matches!(
                    t.kind,
                    TokenKind::Ident(_)
                        | TokenKind::StringParts(_)
                        | TokenKind::CmdKw
                        | TokenKind::From
                )
            })
            .map(|t| t.span)
            .collect();
        (spans.len() == n).then(|| (spans, tokens[open].span.end))
    }

    fn blank_gap(&self, a: usize, b: usize) -> bool {
        a <= b && self.src[a..b].matches('\n').count() >= 2
    }

    /// A record / list / projection the author wrote across several lines stays expanded
    /// (and so does everything containing one).
    fn forced_break(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Record(fields) => {
                (!fields.is_empty() && self.slice(e.span).contains('\n'))
                    || self.has_comment_in(e.span)
                    || fields.iter().any(|f| self.forced_break(&f.value))
            }
            ExprKind::List(items) => {
                (!items.is_empty() && self.slice(e.span).contains('\n'))
                    || self.has_comment_in(e.span)
                    || items.iter().any(|i| self.forced_break(i))
            }
            ExprKind::ProjectList { target, fields } => {
                let body_start = self.src[target.span.end..e.span.end]
                    .find(".{")
                    .map(|i| target.span.end + i)
                    .unwrap_or(e.span.end);
                let body = Span::new(body_start, e.span.end);
                (!fields.is_empty() && self.slice(body).contains('\n'))
                    || self.has_comment_in(body)
                    || self.forced_break(target)
            }
            ExprKind::Call { callee, args } => {
                self.forced_break(callee) || args.iter().any(|a| self.forced_break(a))
            }
            ExprKind::FieldAccess { target, .. } => self.forced_break(target),
            ExprKind::Binary { left, right, .. } => {
                self.forced_break(left) || self.forced_break(right)
            }
            ExprKind::Lambda { body, .. } => self.forced_break(body),
            ExprKind::Let { value, body, .. } => {
                self.forced_break(value) || self.forced_break(body)
            }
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
                let rendered = self.aligned_fields(fields, indent, &inner);
                let spans: Vec<Span> = fields.iter().map(|f| f.span).collect();
                let mut s = String::from("{\n");
                self.block_elements(
                    &mut s,
                    &spans,
                    &rendered,
                    e.span.start + 1,
                    e.span.end - 1,
                    &inner,
                );
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::List(items) if !items.is_empty() => {
                let rendered: Vec<String> = items
                    .iter()
                    .map(|i| self.expr(i, indent + 1, inner.len()))
                    .collect();
                let spans: Vec<Span> = items.iter().map(|i| i.span).collect();
                let mut s = String::from("[\n");
                self.block_elements(
                    &mut s,
                    &spans,
                    &rendered,
                    e.span.start + 1,
                    e.span.end - 1,
                    &inner,
                );
                s.push_str(&pad);
                s.push(']');
                s
            }
            ExprKind::ProjectList { target, fields } if prec(target) >= PREC_POSTFIX => {
                let mut s = format!("{}.{{\n", self.flat(target));
                let rendered: Vec<String> = fields.iter().map(|f| name(f)).collect();
                match self.projection_field_spans(target.span.end, e.span.end, fields.len()) {
                    Some((spans, open_end)) => self.block_elements(
                        &mut s,
                        &spans,
                        &rendered,
                        open_end,
                        e.span.end - 1,
                        &inner,
                    ),
                    None => {
                        for r in &rendered {
                            s.push_str(&inner);
                            s.push_str(r);
                            s.push_str(",\n");
                        }
                    }
                }
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::Call { callee, args } if prec(callee) >= PREC_POSTFIX => {
                let head = self.flat(callee);
                if let Some(arg) = self.juxtaposed(callee, args) {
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
            ExprKind::Binary {
                op: BinaryOp::Pipe, ..
            } => {
                // One `|> stage` per line, indented under the pipeline's source.
                let mut stages = Vec::new();
                let mut source = e;
                while let ExprKind::Binary {
                    op: BinaryOp::Pipe,
                    left,
                    right,
                } = &source.kind
                {
                    stages.push(&**right);
                    source = left;
                }
                let mut s = if prec(source) < 2 {
                    format!("({})", self.flat(source))
                } else {
                    self.expr(source, indent, col)
                };
                for stage in stages.into_iter().rev() {
                    s.push('\n');
                    s.push_str(&inner);
                    s.push_str("|> ");
                    if prec(stage) < 2 {
                        s.push_str(&format!("({})", self.flat(stage)));
                    } else {
                        s.push_str(&self.expr(stage, indent + 1, inner.len() + 3));
                    }
                }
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
                let rcol = if l.contains('\n') {
                    last_line
                } else {
                    col + l.len()
                } + sym.len()
                    + 2;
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
                let mut s = format!("match {} {{\n", self.operand(scrutinee, 2));
                // Keep `->` aligned if the author aligned it (`"debug"   -> ...`).
                let aligned = arms.iter().any(|a| {
                    let head = &self.src[a.span.start..a.body.span.start.max(a.span.start)];
                    head.find("->")
                        .map(|i| head[..i].ends_with("  "))
                        .unwrap_or(false)
                });
                let w = if aligned {
                    arms.iter()
                        .map(|a| pattern(&a.pat).chars().count())
                        .max()
                        .unwrap_or(0)
                } else {
                    0
                };
                for a in arms {
                    let p = pattern(&a.pat);
                    let head = format!(
                        "{}{} -> ",
                        p,
                        " ".repeat(w.saturating_sub(p.chars().count()))
                    );
                    s.push_str(&inner);
                    s.push_str(&head);
                    s.push_str(&self.expr(&a.body, indent + 1, inner.len() + head.len()));
                    s.push_str(",\n");
                }
                s.push_str(&pad);
                s.push('}');
                s
            }
            ExprKind::Let {
                name: n,
                ty,
                value,
                body,
            } => {
                let t = ty
                    .as_ref()
                    .map(|t| format!(": {}", self.slice(t.span).trim()))
                    .unwrap_or_default();
                let head = format!("let {}{} = ", n, t);
                let v = self.expr(value, indent, col + head.len());
                format!(
                    "{}{} in\n{}{}",
                    head,
                    v,
                    pad,
                    self.expr(body, indent, pad.len())
                )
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

/// Line-based unified diff (3 lines of context) from `old` to `new`, `diff -u` style.
/// Returns an empty string when they are identical.
pub fn unified_diff(old: &str, new: &str, path: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // Trim the common prefix/suffix so the quadratic LCS only sees the changed middle.
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    if am.is_empty() && bm.is_empty() {
        return String::new();
    }
    let (n, m) = (am.len(), bm.len());
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if am[i] == bm[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    // Edit script over the whole file: (' ' | '-' | '+', old line no, new line no, text).
    let mut ops: Vec<(char, usize, usize, &str)> = Vec::new();
    for (k, line) in a[..pre].iter().enumerate() {
        ops.push((' ', k, k, line));
    }
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && am[i] == bm[j] {
            ops.push((' ', pre + i, pre + j, am[i]));
            i += 1;
            j += 1;
        } else if i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1]) {
            ops.push(('-', pre + i, pre + j, am[i]));
            i += 1;
        } else {
            ops.push(('+', pre + i, pre + j, bm[j]));
            j += 1;
        }
    }
    for k in 0..suf {
        ops.push((
            ' ',
            a.len() - suf + k,
            b.len() - suf + k,
            a[a.len() - suf + k],
        ));
    }

    const CTX: usize = 3;
    let mut out = format!("--- {}\n+++ {} (formatted)\n", path, path);
    let mut idx = 0;
    while idx < ops.len() {
        if ops[idx].0 == ' ' {
            idx += 1;
            continue;
        }
        // Grow a hunk until the next change is more than 2*CTX unchanged lines away.
        let start = idx.saturating_sub(CTX);
        let mut end = idx;
        let mut k = idx;
        while k < ops.len() {
            if ops[k].0 != ' ' {
                end = k;
            } else if k - end > 2 * CTX {
                break;
            }
            k += 1;
        }
        let stop = (end + CTX + 1).min(ops.len());
        let hunk = &ops[start..stop];
        let old_len = hunk.iter().filter(|o| o.0 != '+').count();
        let new_len = hunk.iter().filter(|o| o.0 != '-').count();
        let old_start = if old_len == 0 {
            hunk[0].1
        } else {
            hunk[0].1 + 1
        };
        let new_start = if new_len == 0 {
            hunk[0].2
        } else {
            hunk[0].2 + 1
        };
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start, old_len, new_start, new_len
        ));
        for (op, _, _, text) in hunk {
            out.push(*op);
            out.push_str(text);
            out.push('\n');
        }
        idx = stop;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{format_source, unified_diff};

    #[test]
    fn formats_layout_and_keeps_comments() {
        let src = "-- header\nimport debian from registry.debian {release=\"trixie\"}\n\n\nlet x={a=1,b=[1,2]}  -- trailing\nlet y = x.a+2*3\nlet keep = 1 + -- inner comment\n  2\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "-- header\nimport debian from registry.debian { release = \"trixie\" }\n\nlet x = { a = 1, b = [1, 2] }  -- trailing\nlet y = x.a + 2 * 3\nlet keep = 1 + -- inner comment\n  2\n"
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
    fn unified_diff_reports_hunks_with_context() {
        assert_eq!(unified_diff("a\nb\n", "a\nb\n", "f"), "");
        let old = "1\n2\n3\n4\nx=1\n5\n6\n7\n8\n";
        let new = "1\n2\n3\n4\nx = 1\n5\n6\n7\n8\n";
        assert_eq!(
            unified_diff(old, new, "f.graft"),
            "--- f.graft\n+++ f.graft (formatted)\n@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-x=1\n+x = 1\n 5\n 6\n 7\n"
        );
        // Far-apart changes become separate hunks; insertions at the end work.
        let old: String = (0..20).map(|i| format!("{}\n", i)).collect();
        let new = old.replacen("2\n", "two\n", 1) + "end\n";
        let d = unified_diff(&old, &new, "f");
        assert_eq!(d.matches("@@ -").count(), 2, "{}", d);
        assert!(d.ends_with(" 19\n+end\n"), "{}", d);
    }

    #[test]
    fn long_pipelines_break_one_stage_per_line() {
        let src = "let p = range(1, 100) |> filter(\\x -> x % 3 == 0 && x % 5 == 0) |> map(\\x -> toString x) |> join(\", \")\nlet q = (1 |> f) |> g\nlet r = [1] |> (if true then f else g)\n";
        let out = format_source(src).unwrap();
        assert!(
            out.starts_with("let p = range(1, 100)\n  |> filter(\\x -> x % 3 == 0 && x % 5 == 0)\n  |> map(\\x -> toString x)\n  |> join(\", \")\n"),
            "{}",
            out
        );
        assert!(out.contains("let q = 1 |> f |> g\n"), "{}", out);
        assert!(
            out.contains("let r = [1] |> (if true then f else g)\n"),
            "{}",
            out
        );
        assert_eq!(format_source(&out).unwrap(), out, "idempotent");
    }

    #[test]
    fn author_layout_is_respected() {
        let src =
            "let s = system {\n  a = 1,\n\n  b = [\n    1,\n  ],\n  f = fn(x: Int) -> x,\n}\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "let s = system {\n  a = 1,\n\n  b = [\n    1,\n  ],\n  f = fn(x: Int) -> x,\n}\n"
        );
    }

    #[test]
    fn comments_inside_records_and_lists_are_placed() {
        let src = "let s = system {\n  -- who\n  hostname=\"box\",   -- trailing\n\n  -- packages\n  pkgs=[\"a\",  # first\n    \"b\"],\n  -- end\n}\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "let s = system {\n  -- who\n  hostname = \"box\",  -- trailing\n\n  -- packages\n  pkgs = [\n    \"a\",  # first\n    \"b\",\n  ],\n  -- end\n}\n"
        );
        assert_eq!(format_source(&out).unwrap(), out);
        // A comment the printer cannot place keeps the item verbatim.
        let odd = "let x = 1 + -- why\n  2\n";
        assert_eq!(format_source(odd).unwrap(), odd);
    }

    #[test]
    fn comments_inside_projections_are_placed() {
        let src = "let base = compose debian.{\n  -- core\n  bash, coreutils,  -- tools\n\n  -- net\n  \"libfoo++\",\n}\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "let base = compose debian.{\n  -- core\n  bash,\n  coreutils,  -- tools\n\n  -- net\n  \"libfoo++\",\n}\n"
        );
        assert_eq!(format_source(&out).unwrap(), out);
    }

    #[test]
    fn author_alignment_and_ml_application_are_kept() {
        let src = "import debian   from registry.debian {}\nimport arch from registry.arch   {}\nlet v = {\n  A    = 1,\n  LONG = 2,\n\n  b = 3,\n  cc = 4,\n}\nlet apps = [\n  isolate arch.jq,\n  isolate(arch.fd),\n]\n";
        let out = format_source(src).unwrap();
        assert_eq!(
            out,
            "import debian from registry.debian {}\nimport arch   from registry.arch   {}\nlet v = {\n  A    = 1,\n  LONG = 2,\n\n  b = 3,\n  cc = 4,\n}\nlet apps = [\n  isolate arch.jq,\n  isolate(arch.fd),\n]\n"
        );
        assert_eq!(format_source(&out).unwrap(), out);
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
