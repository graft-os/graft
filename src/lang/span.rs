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
}

impl fmt::Display for DiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiagnosticKind::LexError => write!(f, "lex error"),
            DiagnosticKind::ParseError => write!(f, "parse error"),
            DiagnosticKind::TypeError => write!(f, "type error"),
            DiagnosticKind::EvalError => write!(f, "eval error"),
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

        let caret_len = if self.span.end > self.span.start {
            let slice_end = self.span.end.min(source.len());
            let slice = &source[self.span.start..slice_end];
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

fn line_col_and_text(source: &str, offset: usize) -> (usize, usize, &str) {
    let clamped = offset.min(source.len());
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
