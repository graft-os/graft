use crate::lang::span::{Diagnostic, DiagnosticKind, Span};

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Keywords
    Import,
    From,
    Let,
    In,
    Fn,
    If,
    Then,
    Else,
    Match,
    True,
    False,
    SelfKw,
    SuperKw,
    CmdKw,

    // Identifiers & Literals
    Ident(String),
    Int(i64),
    Path(String),
    /// Raw string segments with interpolation markers:
    /// A full string literal is tokenized as StringStart, StrLit/Interp tokens, StringEnd
    /// For simplicity in the prototype, lexer emits a raw StringToken containing chunks.
    StringParts(Vec<RawStringChunk>),

    // Punctuation & Operators
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Semicolon,
    Dot,
    DotDot,
    Arrow,     // ->
    Backslash, // \
    Eq,        // =
    EqEq,      // ==
    BangEq,    // !=
    Lt,        // <
    Le,        // <=
    Gt,        // >
    Ge,        // >=
    Plus,      // +
    PlusPlus,  // ++
    Minus,     // -
    Star,      // *
    Slash,     // /
    Amp,       // &
    AmpAmp,    // &&
    PipePipe,  // ||
    PipeGt,    // |>
    Percent,   // %
    Bang,      // !

    Eof,
}

impl std::fmt::Display for TokenKind {
    /// Human-readable token for diagnostics (`found ']'`, `found identifier 'b'`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use TokenKind::*;
        let sym = match self {
            Ident(s) => return write!(f, "identifier '{}'", s),
            Int(n) => return write!(f, "number {}", n),
            Path(p) => return write!(f, "path {}", p),
            StringParts(_) => return write!(f, "string literal"),
            Eof => return write!(f, "end of file"),
            Import => "import",
            From => "from",
            Let => "let",
            In => "in",
            Fn => "fn",
            If => "if",
            Then => "then",
            Else => "else",
            Match => "match",
            True => "true",
            False => "false",
            SelfKw => "self",
            SuperKw => "super",
            CmdKw => "cmd",
            LParen => "(",
            RParen => ")",
            LBrace => "{",
            RBrace => "}",
            LBracket => "[",
            RBracket => "]",
            Comma => ",",
            Colon => ":",
            Semicolon => ";",
            Dot => ".",
            DotDot => "..",
            Arrow => "->",
            Backslash => "\\",
            Eq => "=",
            EqEq => "==",
            BangEq => "!=",
            Lt => "<",
            Le => "<=",
            Gt => ">",
            Ge => ">=",
            Plus => "+",
            PlusPlus => "++",
            Minus => "-",
            Star => "*",
            Slash => "/",
            Percent => "%",
            Amp => "&",
            AmpAmp => "&&",
            PipePipe => "||",
            PipeGt => "|>",
            Bang => "!",
        };
        write!(f, "'{}'", sym)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum RawStringChunk {
    Lit(String),
    /// Source substring & byte offset of `${ ... }`
    Interp(String, usize),
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    base_offset: usize,
    /// Byte spans of every comment seen (used by `graft fmt`).
    comments: Vec<Span>,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self::with_offset(src, 0)
    }

    pub fn with_offset(src: &'a str, base_offset: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            base_offset,
            comments: Vec::new(),
        }
    }

    /// Tokenizes and also returns the spans of all comments, in source order.
    pub fn tokenize_with_comments(mut self) -> Result<(Vec<Token>, Vec<Span>), Diagnostic> {
        let tokens = self.tokenize_inner()?;
        Ok((tokens, self.comments))
    }

    pub fn tokenize(mut self) -> Result<Vec<Token>, Diagnostic> {
        self.tokenize_inner()
    }

    fn tokenize_inner(&mut self) -> Result<Vec<Token>, Diagnostic> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            let start = self.pos;
            if self.pos >= self.bytes.len() {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span: Span::new(self.base_offset + start, self.base_offset + start),
                });
                break;
            }

            let ch = self.peek().unwrap();
            let kind = match ch {
                '(' => {
                    self.pos += 1;
                    TokenKind::LParen
                }
                ')' => {
                    self.pos += 1;
                    TokenKind::RParen
                }
                '{' => {
                    self.pos += 1;
                    TokenKind::LBrace
                }
                '}' => {
                    self.pos += 1;
                    TokenKind::RBrace
                }
                '[' => {
                    self.pos += 1;
                    TokenKind::LBracket
                }
                ']' => {
                    self.pos += 1;
                    TokenKind::RBracket
                }
                ',' => {
                    self.pos += 1;
                    TokenKind::Comma
                }
                ':' => {
                    self.pos += 1;
                    TokenKind::Colon
                }
                ';' => {
                    self.pos += 1;
                    TokenKind::Semicolon
                }
                '\\' => {
                    self.pos += 1;
                    TokenKind::Backslash
                }
                '*' => {
                    self.pos += 1;
                    TokenKind::Star
                }
                '%' => {
                    self.pos += 1;
                    TokenKind::Percent
                }
                '.' => {
                    if self.peek_at(1) == Some('/')
                        || (self.peek_at(1) == Some('.') && self.peek_at(2) == Some('/'))
                    {
                        self.lex_path()
                    } else if self.peek_at(1) == Some('.') {
                        self.pos += 2;
                        TokenKind::DotDot
                    } else {
                        self.pos += 1;
                        TokenKind::Dot
                    }
                }
                '/' => {
                    self.pos += 1;
                    TokenKind::Slash
                }
                '+' => {
                    if self.peek_at(1) == Some('+') {
                        self.pos += 2;
                        TokenKind::PlusPlus
                    } else {
                        self.pos += 1;
                        TokenKind::Plus
                    }
                }
                '-' => {
                    if self.peek_at(1) == Some('>') {
                        self.pos += 2;
                        TokenKind::Arrow
                    } else {
                        self.pos += 1;
                        TokenKind::Minus
                    }
                }
                '=' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        TokenKind::EqEq
                    } else {
                        self.pos += 1;
                        TokenKind::Eq
                    }
                }
                '!' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        TokenKind::BangEq
                    } else {
                        self.pos += 1;
                        TokenKind::Bang
                    }
                }
                '<' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        TokenKind::Le
                    } else {
                        self.pos += 1;
                        TokenKind::Lt
                    }
                }
                '>' => {
                    if self.peek_at(1) == Some('=') {
                        self.pos += 2;
                        TokenKind::Ge
                    } else {
                        self.pos += 1;
                        TokenKind::Gt
                    }
                }
                '&' => {
                    if self.peek_at(1) == Some('&') {
                        self.pos += 2;
                        TokenKind::AmpAmp
                    } else {
                        self.pos += 1;
                        TokenKind::Amp
                    }
                }
                '|' => {
                    if self.peek_at(1) == Some('|') {
                        self.pos += 2;
                        TokenKind::PipePipe
                    } else if self.peek_at(1) == Some('>') {
                        self.pos += 2;
                        TokenKind::PipeGt
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::LexError,
                            "unexpected character '|' (did you mean '||' or '|>'?)",
                            Span::new(self.base_offset + start, self.base_offset + start + 1),
                        ));
                    }
                }
                '"' => {
                    if self.src[self.pos..].starts_with("\"\"\"") {
                        self.lex_multiline_string()?
                    } else {
                        self.lex_string()?
                    }
                }
                c if c.is_ascii_digit() => self.lex_int()?,
                c if is_ident_start(c) => self.lex_ident_or_kw(),
                other => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::LexError,
                        format!("unexpected character '{}'", other),
                        Span::new(self.base_offset + start, self.base_offset + start + 1),
                    ));
                }
            };

            let end = self.pos;
            tokens.push(Token {
                kind,
                span: Span::new(self.base_offset + start, self.base_offset + end),
            });
        }
        Ok(tokens)
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn peek_at(&self, byte_offset: usize) -> Option<char> {
        let idx = self.pos + byte_offset;
        if idx < self.bytes.len() {
            self.src[idx..].chars().next()
        } else {
            None
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), Diagnostic> {
        loop {
            while let Some(c) = self.peek() {
                if c.is_whitespace() {
                    self.pos += c.len_utf8();
                } else {
                    break;
                }
            }
            // `--` line comment
            if self.src[self.pos..].starts_with("--") {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.pos += c.len_utf8();
                }
                self.comments.push(Span::new(
                    self.base_offset + start,
                    self.base_offset + self.pos,
                ));
                continue;
            }
            // `#` line comment (also convenient!)
            if self.src[self.pos..].starts_with('#') {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.pos += c.len_utf8();
                }
                self.comments.push(Span::new(
                    self.base_offset + start,
                    self.base_offset + self.pos,
                ));
                continue;
            }
            // `/* ... */` block comment
            if self.src[self.pos..].starts_with("/*") {
                let start = self.pos;
                self.pos += 2;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.src[self.pos..].starts_with("*/") {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += self.peek().map(|c| c.len_utf8()).unwrap_or(1);
                }
                if !closed {
                    return Err(Diagnostic::new(
                        DiagnosticKind::LexError,
                        "unterminated block comment",
                        Span::new(self.base_offset + start, self.base_offset + self.pos),
                    ));
                }
                self.comments.push(Span::new(
                    self.base_offset + start,
                    self.base_offset + self.pos,
                ));
                continue;
            }
            break;
        }
        Ok(())
    }

    fn lex_path(&mut self) -> TokenKind {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+') {
                self.pos += 1;
            } else {
                break;
            }
        }
        TokenKind::Path(self.src[start..self.pos].to_string())
    }

    fn lex_int(&mut self) -> Result<TokenKind, Diagnostic> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = self.src[start..self.pos].replace('_', "");
        let val = raw.parse::<i64>().map_err(|_| {
            Diagnostic::new(
                DiagnosticKind::LexError,
                format!("invalid integer literal '{}'", raw),
                Span::new(self.base_offset + start, self.base_offset + self.pos),
            )
        })?;
        Ok(TokenKind::Int(val))
    }

    fn lex_ident_or_kw(&mut self) -> TokenKind {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if is_ident_continue(c) {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        let text = &self.src[start..self.pos];
        match text {
            "import" => TokenKind::Import,
            "from" => TokenKind::From,
            "let" => TokenKind::Let,
            "in" => TokenKind::In,
            "fn" => TokenKind::Fn,
            "if" => TokenKind::If,
            "then" => TokenKind::Then,
            "else" => TokenKind::Else,
            "match" => TokenKind::Match,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "self" => TokenKind::SelfKw,
            "super" => TokenKind::SuperKw,
            "cmd" => TokenKind::CmdKw,
            _ => TokenKind::Ident(text.to_string()),
        }
    }

    fn lex_string(&mut self) -> Result<TokenKind, Diagnostic> {
        let start = self.pos;
        self.pos += 1; // opening '"'
        let mut chunks = Vec::new();
        let mut current = String::new();

        while self.pos < self.bytes.len() {
            let c = self.peek().unwrap();
            if c == '"' {
                self.pos += 1;
                if !current.is_empty() || chunks.is_empty() {
                    chunks.push(RawStringChunk::Lit(current));
                }
                return Ok(TokenKind::StringParts(chunks));
            }
            if c == '\\' {
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::LexError,
                        "unterminated escape sequence",
                        Span::new(self.base_offset + start, self.base_offset + self.pos),
                    )
                })?;
                self.pos += esc.len_utf8();
                match esc {
                    'n' => current.push('\n'),
                    'r' => current.push('\r'),
                    't' => current.push('\t'),
                    '"' => current.push('"'),
                    '\\' => current.push('\\'),
                    '$' => current.push('$'),
                    other => {
                        current.push('\\');
                        current.push(other);
                    }
                }
                continue;
            }
            if c == '$' && self.peek_at(1) == Some('{') {
                if !current.is_empty() {
                    chunks.push(RawStringChunk::Lit(std::mem::take(&mut current)));
                }
                self.pos += 2; // skip `${`
                let interp_start = self.pos;
                let mut depth = 1usize;
                let mut in_str = false;
                while self.pos < self.bytes.len() && depth > 0 {
                    let ic = self.peek().unwrap();
                    if in_str && ic == '\\' {
                        self.pos += 1;
                        if let Some(esc) = self.peek() {
                            self.pos += esc.len_utf8();
                        }
                    } else if ic == '"' {
                        in_str = !in_str;
                        self.pos += 1;
                    } else if !in_str && ic == '{' {
                        depth += 1;
                        self.pos += 1;
                    } else if !in_str && ic == '}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        self.pos += 1;
                    } else {
                        self.pos += ic.len_utf8();
                    }
                }
                if depth != 0 {
                    return Err(Diagnostic::new(
                        DiagnosticKind::LexError,
                        "unterminated string interpolation '${...}'",
                        Span::new(self.base_offset + interp_start, self.base_offset + self.pos),
                    ));
                }
                let expr_src = self.src[interp_start..self.pos].to_string();
                chunks.push(RawStringChunk::Interp(
                    expr_src,
                    self.base_offset + interp_start,
                ));
                self.pos += 1; // closing `}`
                continue;
            }
            current.push(c);
            self.pos += c.len_utf8();
        }

        Err(Diagnostic::new(
            DiagnosticKind::LexError,
            "unterminated string literal",
            Span::new(self.base_offset + start, self.base_offset + self.pos),
        ))
    }

    /// Triple-quoted raw/indented multiline string (`"""..."""`), designed for clean shell
    /// scripts (`cmd """..."""`) and dotfiles (`home.files`):
    /// - Single `"` and `""` need no escaping
    /// - Backslashes are preserved verbatim (so bash `\n`, `\t`, `sed` patterns work naturally),
    ///   except `\${` -> literal `${` and `\"""` -> literal `"""`
    /// - Supports `${...}` interpolation
    /// - Strips an immediately following newline after opening `"""` and dedents common leading
    ///   indentation across non-empty lines
    fn lex_multiline_string(&mut self) -> Result<TokenKind, Diagnostic> {
        let start = self.pos;
        self.pos += 3; // opening `"""`
        if self.src[self.pos..].starts_with("\r\n") {
            self.pos += 2;
        } else if self.src[self.pos..].starts_with('\n') {
            self.pos += 1;
        }

        let mut chunks = Vec::new();
        let mut current = String::new();

        while self.pos < self.bytes.len() {
            if self.src[self.pos..].starts_with("\"\"\"") {
                self.pos += 3;
                if !current.is_empty() || chunks.is_empty() {
                    chunks.push(RawStringChunk::Lit(current));
                }
                return Ok(TokenKind::StringParts(dedent_string_chunks(chunks)));
            }
            if self.src[self.pos..].starts_with("\\${") {
                current.push_str("${");
                self.pos += 3;
                continue;
            }
            if self.src[self.pos..].starts_with("\\\"\"\"") {
                current.push_str("\"\"\"");
                self.pos += 4;
                continue;
            }
            if self.src[self.pos..].starts_with("${") {
                if !current.is_empty() {
                    chunks.push(RawStringChunk::Lit(std::mem::take(&mut current)));
                }
                self.pos += 2; // skip `${`
                let interp_start = self.pos;
                let mut depth = 1usize;
                let mut in_str = false;
                while self.pos < self.bytes.len() && depth > 0 {
                    let ic = self.peek().unwrap();
                    if in_str && ic == '\\' {
                        self.pos += 1;
                        if let Some(esc) = self.peek() {
                            self.pos += esc.len_utf8();
                        }
                    } else if ic == '"' {
                        in_str = !in_str;
                        self.pos += 1;
                    } else if !in_str && ic == '{' {
                        depth += 1;
                        self.pos += 1;
                    } else if !in_str && ic == '}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        self.pos += 1;
                    } else {
                        self.pos += ic.len_utf8();
                    }
                }
                if depth != 0 {
                    return Err(Diagnostic::new(
                        DiagnosticKind::LexError,
                        "unterminated string interpolation '${...}'",
                        Span::new(self.base_offset + interp_start, self.base_offset + self.pos),
                    ));
                }
                let expr_src = self.src[interp_start..self.pos].to_string();
                chunks.push(RawStringChunk::Interp(
                    expr_src,
                    self.base_offset + interp_start,
                ));
                self.pos += 1; // closing `}`
                continue;
            }
            let c = self.peek().unwrap();
            current.push(c);
            self.pos += c.len_utf8();
        }

        Err(Diagnostic::new(
            DiagnosticKind::LexError,
            "unterminated multiline string literal `\"\"\"`",
            Span::new(self.base_offset + start, self.base_offset + self.pos),
        ))
    }
}

fn dedent_string_chunks(mut chunks: Vec<RawStringChunk>) -> Vec<RawStringChunk> {
    // Strip trailing indentation on the closing `"""` line (spaces/tabs after final `\n`)
    if let Some(RawStringChunk::Lit(last)) = chunks.last_mut() {
        if let Some(nl_idx) = last.rfind('\n') {
            if last[nl_idx + 1..].chars().all(|c| c == ' ' || c == '\t') {
                last.truncate(nl_idx + 1);
            }
        }
    }

    // Pass 1: find minimum leading space/tab count across all non-empty lines
    let mut min_indent: Option<usize> = None;
    let mut at_line_start = true;
    let mut cur_indent = 0usize;
    let mut line_has_content = false;

    for chunk in &chunks {
        match chunk {
            RawStringChunk::Lit(s) => {
                for c in s.chars() {
                    if c == '\n' {
                        if line_has_content {
                            min_indent = Some(min_indent.map_or(cur_indent, |m| m.min(cur_indent)));
                        }
                        at_line_start = true;
                        cur_indent = 0;
                        line_has_content = false;
                    } else if at_line_start && (c == ' ' || c == '\t') {
                        cur_indent += 1;
                    } else {
                        at_line_start = false;
                        if c != '\r' {
                            line_has_content = true;
                        }
                    }
                }
            }
            RawStringChunk::Interp(_, _) => {
                at_line_start = false;
                line_has_content = true;
            }
        }
    }
    if line_has_content {
        min_indent = Some(min_indent.map_or(cur_indent, |m| m.min(cur_indent)));
    }

    let indent = min_indent.unwrap_or(0);
    if indent == 0 {
        return chunks;
    }

    // Pass 2: strip up to `indent` leading spaces/tabs from each line start
    let mut out = Vec::with_capacity(chunks.len());
    let mut remaining_strip = indent;
    let mut at_start = true;

    for chunk in chunks {
        match chunk {
            RawStringChunk::Lit(s) => {
                let mut stripped = String::with_capacity(s.len());
                for c in s.chars() {
                    if c == '\n' {
                        stripped.push('\n');
                        at_start = true;
                        remaining_strip = indent;
                    } else if at_start && remaining_strip > 0 && (c == ' ' || c == '\t') {
                        remaining_strip -= 1;
                    } else {
                        at_start = false;
                        stripped.push(c);
                    }
                }
                out.push(RawStringChunk::Lit(stripped));
            }
            RawStringChunk::Interp(expr, off) => {
                at_start = false;
                out.push(RawStringChunk::Interp(expr, off));
            }
        }
    }

    out
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_comment_handles_multibyte_utf8() {
        let toks = Lexer::new("/* 한국어 블록 주석 🚀 */ let x = 1")
            .tokenize()
            .expect("multibyte block comment must not panic");
        assert!(matches!(toks[0].kind, TokenKind::Let));
    }

    #[test]
    fn multiline_string_dedents_and_preserves_shell_escapes() {
        let src =
            "let s = \"\"\"\n    echo \"hi ${name}\"\n    echo \"\\${HOME:-/tmp}\\n\"\n  \"\"\"";
        let toks = Lexer::new(src).tokenize().expect("should lex multiline");
        let parts = match &toks[3].kind {
            TokenKind::StringParts(p) => p,
            other => panic!("expected StringParts, got {:?}", other),
        };
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], RawStringChunk::Lit("echo \"hi ".into()));
        assert!(matches!(&parts[1], RawStringChunk::Interp(e, _) if e == "name"));
        assert_eq!(
            parts[2],
            RawStringChunk::Lit("\"\necho \"${HOME:-/tmp}\\n\"\n".into())
        );
    }
}
