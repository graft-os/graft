use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn merge(self, other: Span) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    LexError,
    ParseError,
    TypeError,
    EvalError,
    /// Semantic checks on an evaluated value (e.g. `graft-os check` system validation).
    ValidationError,
}

impl fmt::Display for DiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiagnosticKind::LexError => write!(f, "lex error"),
            DiagnosticKind::ParseError => write!(f, "parse error"),
            DiagnosticKind::TypeError => write!(f, "type error"),
            DiagnosticKind::EvalError => write!(f, "eval error"),
            DiagnosticKind::ValidationError => write!(f, "validation error"),
        }
    }
}

impl Diagnostic {
    pub fn new(kind: DiagnosticKind, message: impl Into<String>, span: Span) -> Self {
        Self {
            kind,
            message: message.into(),
            span,
            help: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// 1-based `(line, column, end_line, end_column)` of the span (columns count chars).
    pub fn line_range(&self, source: &str) -> (usize, usize, usize, usize) {
        let (line, col, _) = line_col_and_text(source, self.span.start);
        let (end_line, end_col, _) = line_col_and_text(source, self.span.end.max(self.span.start));
        (line, col, end_line, end_col)
    }

    /// Machine-readable diagnostic for editors and CI (`graft check --format json`).
    pub fn to_json(&self, filename: &str, source: &str) -> serde_json::Value {
        let (line, column, end_line, end_column) = self.line_range(source);
        serde_json::json!({
            "file": filename,
            "severity": "error",
            "kind": self.kind.to_string(),
            "message": self.message,
            "help": self.help,
            "line": line,
            "column": column,
            "end_line": end_line,
            "end_column": end_column,
            "offset": self.span.start,
            "end_offset": self.span.end,
        })
    }

    /// GitHub Actions workflow command, shown as an inline annotation on the PR diff.
    pub fn to_github_annotation(&self, filename: &str, source: &str) -> String {
        let (line, col, end_line, end_col) = self.line_range(source);
        let prop = |s: &str| {
            s.replace('%', "%25")
                .replace('\r', "%0D")
                .replace('\n', "%0A")
                .replace(':', "%3A")
                .replace(',', "%2C")
        };
        let mut msg = self.message.clone();
        if let Some(help) = &self.help {
            msg.push_str(&format!("\nhelp: {}", help));
        }
        let msg = msg
            .replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A");
        format!(
            "::error file={},line={},col={},endLine={},endColumn={},title={}::{}",
            prop(filename),
            line,
            col,
            end_line,
            end_col,
            prop(&format!("graft {}", self.kind)),
            msg
        )
    }

    /// Render an Elm/Rust-style rich diagnostic with line numbers and carets.
    pub fn render(&self, filename: &str, source: &str) -> String {
        let mut out = String::new();
        let (line, col, line_text) = line_col_and_text(source, self.span.start);

        out.push_str(&format!("error[{}]: {}\n", self.kind, self.message));
        out.push_str(&format!("  --> {}:{}:{}\n", filename, line, col));

        let gutter_width = line.to_string().len();
        let pad = " ".repeat(gutter_width);

        out.push_str(&format!("{} |\n", pad));
        out.push_str(&format!("{} | {}\n", line, line_text));

        let start = floor_char_boundary(source, self.span.start.min(source.len()));
        let caret_len = if self.span.end > start {
            let slice_end = floor_char_boundary(source, self.span.end.min(source.len()));
            let slice = if slice_end > start {
                &source[start..slice_end]
            } else {
                ""
            };
            let first_line_len = slice.split('\n').next().unwrap_or("").chars().count();
            first_line_len.max(1)
        } else {
            1
        };

        out.push_str(&format!(
            "{} | {}{}\n",
            pad,
            " ".repeat(col.saturating_sub(1)),
            "^".repeat(caret_len)
        ));

        if let Some(help) = &self.help {
            out.push_str(&format!("{} = help: {}\n", pad, help));
        }

        out
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn line_col_and_text(source: &str, offset: usize) -> (usize, usize, &str) {
    let clamped = floor_char_boundary(source, offset.min(source.len()));
    let mut line = 1usize;
    let mut line_start = 0usize;

    for (idx, ch) in source.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            line_start = idx + 1;
        }
    }

    let line_end = source[line_start..]
        .find('\n')
        .map(|rel| line_start + rel)
        .unwrap_or(source.len());

    let col = source[line_start..clamped].chars().count() + 1;
    (line, col, &source[line_start..line_end])
}

/// Returns up to `max_results` closest candidate names to `query` using Levenshtein edit distance.
pub fn suggest_similar<'a, I>(query: &str, candidates: I, max_results: usize) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    if query.is_empty() || max_results == 0 {
        return Vec::new();
    }
    let ql = query.to_lowercase();
    let max_dist = match ql.chars().count() {
        0..=2 => 1,
        3..=6 => 2,
        _ => 3,
    };
    let mut scored: Vec<(usize, &str)> = Vec::new();
    for cand in candidates {
        let cl = cand.to_lowercase();
        let len_diff = ql.len().abs_diff(cl.len());
        if len_diff > max_dist {
            continue;
        }
        let d = edit_distance(&ql, &cl);
        if d > 0 && d <= max_dist {
            scored.push((d, cand));
        }
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    scored
        .into_iter()
        .take(max_results)
        .map(|(_, s)| s.to_string())
        .collect()
}

pub(crate) fn edit_distance(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0usize; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = if ac == bc { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bv.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_handles_multibyte_utf8_without_panicking() {
        let src = "-- 한국어 주석\nlet x = 1\n";
        // Intentionally pass a byte offset inside a multi-byte UTF-8 character
        let d = Diagnostic::new(DiagnosticKind::TypeError, "bad", Span::new(4, 9));
        let rendered = d.render("test.graft", src);
        assert!(rendered.contains("error[type error]: bad"));
    }

    #[test]
    fn suggest_similar_finds_typos() {
        let cands = ["debian", "arch", "alpine", "ripgrep", "jq"];
        assert_eq!(suggest_similar("deban", cands, 2), vec!["debian"]);
        assert_eq!(suggest_similar("ripgrepp", cands, 2), vec!["ripgrep"]);
        assert!(suggest_similar("completely-unrelated", cands, 2).is_empty());
    }
}
