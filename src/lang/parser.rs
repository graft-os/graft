use crate::lang::ast::*;
use crate::lang::lexer::{Lexer, RawStringChunk, Token, TokenKind};
use crate::lang::span::{Diagnostic, DiagnosticKind, Span};

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    allow_brace_call: bool,
    /// Exact byte extent (first token start, last token end) of each top-level item.
    item_extents: Vec<(usize, usize)>,
    /// `starts_line[i]`: a line break separates token `i` from the token before it.
    starts_line: Vec<bool>,
}

/// A parsed file plus the layout facts `graft fmt` needs.
pub struct SourceLayout {
    pub program: Program,
    pub item_extents: Vec<(usize, usize)>,
    pub comments: Vec<Span>,
}

impl Parser {
    fn from_tokens(tokens: Vec<Token>, src: &str, base_offset: usize) -> Self {
        let mut starts_line = Vec::with_capacity(tokens.len());
        let mut prev_end = base_offset;
        for (i, t) in tokens.iter().enumerate() {
            let gap = src
                .get(prev_end.saturating_sub(base_offset)..t.span.start.saturating_sub(base_offset))
                .unwrap_or("");
            starts_line.push(i > 0 && gap.contains('\n'));
            prev_end = t.span.end.max(prev_end);
        }
        Self {
            tokens,
            pos: 0,
            allow_brace_call: true,
            item_extents: Vec::new(),
            starts_line,
        }
    }

    /// The next token is a `let` / `import` at the beginning of a line (error recovery point).
    fn at_item_start(&self) -> bool {
        self.at_line_start() && matches!(self.peek().kind, TokenKind::Let | TokenKind::Import)
    }

    /// The next token starts a new line (juxtaposed arguments must not).
    fn at_line_start(&self) -> bool {
        self.starts_line.get(self.pos).copied().unwrap_or(false)
    }

    /// Like [`Parser::parse_source`] but reports every syntax error (lex errors stay fatal).
    pub fn parse_source_all(src: &str) -> Result<Program, Vec<Diagnostic>> {
        let tokens = Lexer::new(src).tokenize().map_err(|d| vec![d])?;
        let mut p = Self::from_tokens(tokens, src, 0);
        let (program, diags) = p.parse_program_recovering();
        if diags.is_empty() {
            Ok(program)
        } else {
            Err(diags)
        }
    }

    pub fn parse_source(src: &str) -> Result<Program, Diagnostic> {
        let tokens = Lexer::new(src).tokenize()?;
        let mut p = Self::from_tokens(tokens, src, 0);
        p.parse_program()
    }

    /// Parses `src`, also returning top-level item extents and comment spans.
    pub fn parse_layout(src: &str) -> Result<SourceLayout, Diagnostic> {
        let (tokens, comments) = Lexer::new(src).tokenize_with_comments()?;
        let mut p = Self::from_tokens(tokens, src, 0);
        let program = p.parse_program()?;
        Ok(SourceLayout {
            program,
            item_extents: p.item_extents,
            comments,
        })
    }

    pub fn parse_expr_from_str(src: &str, base_offset: usize) -> Result<Expr, Diagnostic> {
        let tokens = Lexer::with_offset(src, base_offset).tokenize()?;
        let mut p = Self::from_tokens(tokens, src, base_offset);
        let expr = p.parse_expr()?;
        if !p.is_eof() {
            let tok = p.peek().clone();
            return Err(Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("unexpected trailing token {}", tok.kind),
                tok.span,
            ));
        }
        Ok(expr)
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_next(&self) -> &Token {
        &self.tokens[(self.pos + 1).min(self.tokens.len() - 1)]
    }

    fn is_eof(&self) -> bool {
        matches!(self.peek().kind, TokenKind::Eof)
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> Result<Token, Diagnostic> {
        let tok = self.peek().clone();
        if tok.kind == expected {
            Ok(self.bump())
        } else {
            let mut d = Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("expected {}, found {}", label, tok.kind),
                tok.span,
            );
            if matches!(
                expected,
                TokenKind::RBracket | TokenKind::RBrace | TokenKind::RParen
            ) && self.at_line_start()
                && tok.kind != TokenKind::Eof
            {
                d = d.with_help("is a ',' missing at the end of the previous line?");
            }
            Err(d)
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<(String, Span), Diagnostic> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(s) => Ok((s, tok.span)),
            // Allow some keywords as field names after `.` or in records if needed
            TokenKind::CmdKw => Ok(("cmd".to_string(), tok.span)),
            TokenKind::From => Ok(("from".to_string(), tok.span)),
            other => Err(Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("expected {}, found {}", label, other),
                tok.span,
            )),
        }
    }

    /// A field / package name after `.`: an identifier, or a plain string literal for names that
    /// aren't valid identifiers (`arch."wlroots0.20"`, `debian.{ "libstdc++6", gcc }`).
    fn expect_field_name(&mut self, label: &str) -> Result<(String, Span), Diagnostic> {
        if let TokenKind::StringParts(parts) = &self.peek().kind {
            let mut lit = String::new();
            let mut plain = true;
            for p in parts {
                match p {
                    RawStringChunk::Lit(s) => lit.push_str(s),
                    _ => plain = false,
                }
            }
            if plain {
                let tok = self.bump();
                return Ok((lit, tok.span));
            }
        }
        self.expect_ident(label)
    }

    fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let (program, mut diags) = self.parse_program_recovering();
        if diags.is_empty() {
            Ok(program)
        } else {
            Err(diags.remove(0))
        }
    }

    /// Parses every top-level item; after a syntax error, skips to the next `let` /
    /// `import` that begins a line and keeps going, so all errors are reported at once.
    fn parse_program_recovering(&mut self) -> (Program, Vec<Diagnostic>) {
        let mut items = Vec::new();
        let mut diags = Vec::new();
        while !self.is_eof() {
            // Skip optional semicolons between top-level items
            while matches!(self.peek().kind, TokenKind::Semicolon) {
                self.bump();
            }
            if self.is_eof() {
                break;
            }
            let first_tok = self.pos;
            let before = items.len();
            if let Err(d) = self.parse_item(&mut items) {
                diags.push(d);
                items.truncate(before);
                if self.pos == first_tok {
                    self.bump();
                }
                while !self.is_eof() && !self.at_item_start() {
                    self.bump();
                }
                continue;
            }
            if items.len() > before && self.pos > first_tok {
                let start = self.tokens[first_tok].span.start;
                let end = self.tokens[self.pos - 1].span.end;
                self.item_extents.push((start, end));
            }
        }
        (Program { items }, diags)
    }

    fn parse_item(&mut self, items: &mut Vec<Item>) -> Result<(), Diagnostic> {
        match &self.peek().kind {
            TokenKind::Import => items.push(self.parse_import()?),
            TokenKind::Let => {
                // Distinguish top-level `let x = e` vs expression `let x = e in body`
                let saved = self.pos;
                let start = self.bump().span;
                let (name, _) = self.expect_ident("variable name")?;
                let ty = if matches!(self.peek().kind, TokenKind::Colon) {
                    self.bump();
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                self.expect(TokenKind::Eq, "'='")?;
                let value = self.parse_expr()?;
                if matches!(self.peek().kind, TokenKind::In) {
                    // Backtrack and parse as expression
                    self.pos = saved;
                    items.push(Item::Expr(self.parse_expr()?));
                } else {
                    let span = start.merge(value.span);
                    items.push(Item::Let {
                        name,
                        ty,
                        value,
                        span,
                    });
                }
            }
            _ => items.push(Item::Expr(self.parse_expr()?)),
        }
        Ok(())
    }

    /// `import alpine from registry.alpine { release = "3.21", arch = "x86_64" }`
    /// OR `import common from "./common.graft"` / `import common from ./common.graft`
    fn parse_import(&mut self) -> Result<Item, Diagnostic> {
        let start = self.expect(TokenKind::Import, "'import'")?.span;
        let (alias, _) = self.expect_ident("import alias")?;
        self.expect(TokenKind::From, "'from'")?;

        match self.peek().kind.clone() {
            TokenKind::Path(p) => {
                let tok = self.bump();
                Ok(Item::ImportFile {
                    alias,
                    path: p,
                    span: start.merge(tok.span),
                })
            }
            TokenKind::StringParts(chunks) => {
                let tok = self.bump();
                if chunks.len() == 1 {
                    if let RawStringChunk::Lit(p) = &chunks[0] {
                        return Ok(Item::ImportFile {
                            alias,
                            path: p.clone(),
                            span: start.merge(tok.span),
                        });
                    }
                }
                Err(Diagnostic::new(
                    DiagnosticKind::ParseError,
                    "module import path must be a plain string literal (no interpolation)",
                    tok.span,
                ))
            }
            _ => {
                let (reg_kw, reg_span) = self.expect_ident("'registry' or file path")?;
                if reg_kw != "registry" {
                    return Err(Diagnostic::new(
                        DiagnosticKind::ParseError,
                        format!(
                            "expected 'registry.<provider>' or a file path, found '{}'",
                            reg_kw
                        ),
                        reg_span,
                    ));
                }
                self.expect(TokenKind::Dot, "'.'")?;
                let (provider, _) =
                    self.expect_ident("registry provider name (e.g. alpine, debian, arch)")?;
                let config = self.parse_record()?;
                let span = start.merge(config.span);
                Ok(Item::ImportRegistry {
                    alias,
                    provider,
                    config,
                    span,
                })
            }
        }
    }

    fn parse_type_expr(&mut self) -> Result<TypeExpr, Diagnostic> {
        let start = self.peek().span;
        match self.peek().kind.clone() {
            TokenKind::LBrace => {
                self.bump();
                let mut fields = Vec::new();
                let mut open = false;
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    if matches!(self.peek().kind, TokenKind::DotDot) {
                        self.bump();
                        open = true;
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.bump();
                        }
                        break;
                    }
                    let (fname, _) = self.expect_ident("field name")?;
                    self.expect(TokenKind::Colon, "':'")?;
                    let fty = self.parse_type_expr()?;
                    fields.push((fname, fty));
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                let end = self.expect(TokenKind::RBrace, "'}'")?.span;
                Ok(TypeExpr {
                    kind: TypeExprKind::Record { fields, open },
                    span: start.merge(end),
                })
            }
            TokenKind::Fn => {
                self.bump();
                self.expect(TokenKind::LParen, "'('")?;
                let mut params = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                    params.push(self.parse_type_expr()?);
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RParen, "')'")?;
                self.expect(TokenKind::Arrow, "'->'")?;
                let ret = self.parse_type_expr()?;
                let span = start.merge(ret.span);
                Ok(TypeExpr {
                    kind: TypeExprKind::Fn(params, Box::new(ret)),
                    span,
                })
            }
            TokenKind::Ident(name) => {
                let tok = self.bump();
                if matches!(self.peek().kind, TokenKind::Lt) {
                    self.bump();
                    let mut args = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::Gt | TokenKind::Eof) {
                        args.push(self.parse_type_expr()?);
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let end = self.expect(TokenKind::Gt, "'>'")?.span;
                    if name == "List" && args.len() == 1 {
                        Ok(TypeExpr {
                            kind: TypeExprKind::List(Box::new(args.remove(0))),
                            span: start.merge(end),
                        })
                    } else {
                        Ok(TypeExpr {
                            kind: TypeExprKind::App(name, args),
                            span: start.merge(end),
                        })
                    }
                } else {
                    Ok(TypeExpr {
                        kind: TypeExprKind::Named(name),
                        span: tok.span,
                    })
                }
            }
            other => Err(Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("expected type expression, found {}", other),
                start,
            )),
        }
    }

    pub fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        match &self.peek().kind {
            TokenKind::Let => self.parse_let_expr(),
            TokenKind::If => self.parse_if_expr(),
            TokenKind::Match => self.parse_match_expr(),
            TokenKind::Fn | TokenKind::Backslash => self.parse_lambda(),
            _ => self.parse_pipe(),
        }
    }

    fn parse_match_expr(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.expect(TokenKind::Match, "'match'")?.span;
        let prev_allow = self.allow_brace_call;
        self.allow_brace_call = false;
        let scrutinee = self.parse_or();
        self.allow_brace_call = prev_allow;
        let scrutinee = scrutinee?;
        self.expect(TokenKind::LBrace, "'{'")?;
        let mut arms = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let astart = self.peek().span;
            let pat = self.parse_pattern()?;
            self.expect(TokenKind::Arrow, "'->'")?;
            let body = self.parse_expr()?;
            let aspan = astart.merge(body.span);
            arms.push(MatchArm {
                pat,
                body,
                span: aspan,
            });
            if matches!(self.peek().kind, TokenKind::Comma | TokenKind::Semicolon) {
                self.bump();
            } else {
                break;
            }
        }
        let end = self.expect(TokenKind::RBrace, "'}'")?.span;
        Ok(Expr::new(
            ExprKind::Match {
                scrutinee: Box::new(scrutinee),
                arms,
            },
            start.merge(end),
        ))
    }

    fn parse_pattern(&mut self) -> Result<Pattern, Diagnostic> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(s) if s == "_" => Ok(Pattern::Wildcard),
            TokenKind::Ident(s) => Ok(Pattern::Var(s)),
            TokenKind::Int(n) => Ok(Pattern::Int(n)),
            TokenKind::Minus => {
                let next = self.bump();
                match next.kind {
                    TokenKind::Int(n) => Ok(Pattern::Int(-n)),
                    other => Err(Diagnostic::new(
                        DiagnosticKind::ParseError,
                        format!("expected integer after '-' in pattern, found {}", other),
                        next.span,
                    )),
                }
            }
            TokenKind::True => Ok(Pattern::Bool(true)),
            TokenKind::False => Ok(Pattern::Bool(false)),
            TokenKind::StringParts(chunks) => {
                if chunks.len() == 1 {
                    if let RawStringChunk::Lit(s) = &chunks[0] {
                        return Ok(Pattern::Str(s.clone()));
                    }
                }
                Err(Diagnostic::new(
                    DiagnosticKind::ParseError,
                    "match string pattern cannot contain interpolation",
                    tok.span,
                ))
            }
            other => Err(Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("expected pattern, found {}", other),
                tok.span,
            )),
        }
    }

    fn parse_let_expr(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.expect(TokenKind::Let, "'let'")?.span;
        let (name, _) = self.expect_ident("variable name")?;
        let ty = if matches!(self.peek().kind, TokenKind::Colon) {
            self.bump();
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        self.expect(TokenKind::Eq, "'='")?;
        let value = self.parse_expr()?;
        self.expect(TokenKind::In, "'in'")?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            ExprKind::Let {
                name,
                ty,
                value: Box::new(value),
                body: Box::new(body),
            },
            span,
        ))
    }

    fn parse_if_expr(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.expect(TokenKind::If, "'if'")?.span;
        let cond = self.parse_expr()?;
        self.expect(TokenKind::Then, "'then'")?;
        let then_branch = self.parse_expr()?;
        self.expect(TokenKind::Else, "'else'")?;
        let else_branch = self.parse_expr()?;
        let span = start.merge(else_branch.span);
        Ok(Expr::new(
            ExprKind::If {
                cond: Box::new(cond),
                then_branch: Box::new(then_branch),
                else_branch: Box::new(else_branch),
            },
            span,
        ))
    }

    fn parse_lambda(&mut self) -> Result<Expr, Diagnostic> {
        let tok = self.bump();
        let start = tok.span;
        let mut params = Vec::new();
        if tok.kind == TokenKind::Backslash {
            // `\x -> body` or `\x, y -> body`
            loop {
                let (name, _) = self.expect_ident("parameter name")?;
                let ty = if matches!(self.peek().kind, TokenKind::Colon) {
                    self.bump();
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                params.push((name, ty));
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
        } else {
            // `fn(x: Int, y) -> body`
            self.expect(TokenKind::LParen, "'('")?;
            while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                let (name, _) = self.expect_ident("parameter name")?;
                let ty = if matches!(self.peek().kind, TokenKind::Colon) {
                    self.bump();
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                params.push((name, ty));
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RParen, "')'")?;
        }
        self.expect(TokenKind::Arrow, "'->'")?;
        let body = self.parse_expr()?;
        let span = start.merge(body.span);
        Ok(Expr::new(
            ExprKind::Lambda {
                params,
                body: Box::new(body),
            },
            span,
        ))
    }

    /// `|>` pipeline (lowest binary precedence, left-associative)
    fn parse_pipe(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_or()?;
        while matches!(self.peek().kind, TokenKind::PipeGt) {
            self.bump();
            let right = self.parse_or()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op: BinaryOp::Pipe,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::PipePipe) {
            self.bump();
            let right = self.parse_and()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op: BinaryOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_eq()?;
        while matches!(self.peek().kind, TokenKind::AmpAmp) {
            self.bump();
            let right = self.parse_eq()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op: BinaryOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_eq(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_cmp()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::BangEq => BinaryOp::Neq,
                _ => break,
            };
            self.bump();
            let right = self.parse_cmp()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_merge()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => BinaryOp::Lt,
                TokenKind::Le => BinaryOp::Le,
                TokenKind::Gt => BinaryOp::Gt,
                TokenKind::Ge => BinaryOp::Ge,
                _ => break,
            };
            self.bump();
            let right = self.parse_merge()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    /// `&` algebraic record merge / override (left-associative)
    fn parse_merge(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_add()?;
        while matches!(self.peek().kind, TokenKind::Amp) {
            self.bump();
            let right = self.parse_add()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op: BinaryOp::Merge,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                TokenKind::PlusPlus => BinaryOp::Concat,
                _ => break,
            };
            self.bump();
            let right = self.parse_mul()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.bump();
            let right = self.parse_unary()?;
            let span = left.span.merge(right.span);
            left = Expr::new(
                ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            );
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, Diagnostic> {
        match self.peek().kind {
            TokenKind::Minus => {
                let start = self.bump().span;
                let expr = self.parse_unary()?;
                let span = start.merge(expr.span);
                Ok(Expr::new(
                    ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr),
                    },
                    span,
                ))
            }
            TokenKind::Bang => {
                let start = self.bump().span;
                let expr = self.parse_unary()?;
                let span = start.merge(expr.span);
                Ok(Expr::new(
                    ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(expr),
                    },
                    span,
                ))
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    self.bump();
                    if matches!(self.peek().kind, TokenKind::LBrace) {
                        // `alpine.{ jq, curl, busybox }`
                        self.bump();
                        let mut fields = Vec::new();
                        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                            let (f, _) = self.expect_field_name("field name")?;
                            fields.push(f);
                            if matches!(self.peek().kind, TokenKind::Comma) {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        let end = self.expect(TokenKind::RBrace, "'}'")?.span;
                        let span = expr.span.merge(end);
                        expr = Expr::new(
                            ExprKind::ProjectList {
                                target: Box::new(expr),
                                fields,
                            },
                            span,
                        );
                    } else {
                        let (field, fspan) = self.expect_field_name("field name")?;
                        let span = expr.span.merge(fspan);
                        expr = Expr::new(
                            ExprKind::FieldAccess {
                                target: Box::new(expr),
                                field,
                            },
                            span,
                        );
                    }
                }
                TokenKind::LParen => {
                    self.bump();
                    let mut args = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                        args.push(self.parse_expr()?);
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let end = self.expect(TokenKind::RParen, "')'")?.span;
                    let span = expr.span.merge(end);
                    expr = Expr::new(
                        ExprKind::Call {
                            callee: Box::new(expr),
                            args,
                        },
                        span,
                    );
                }
                // Ergonomic ML-style single-argument application:
                // e.g. `shell { env = ... }`, `compose [ alpine.jq ]`,
                // `compose alpine.{ busybox, jq }`, `isolate arch.neovim`
                TokenKind::LBrace
                    if self.allow_brace_call
                        && is_callable_head(&expr)
                        && !self.at_line_start() =>
                {
                    let arg = self.parse_record()?;
                    let span = expr.span.merge(arg.span);
                    expr = Expr::new(
                        ExprKind::Call {
                            callee: Box::new(expr),
                            args: vec![arg],
                        },
                        span,
                    );
                }
                TokenKind::LBracket if is_callable_head(&expr) && !self.at_line_start() => {
                    let arg = self.parse_list()?;
                    let span = expr.span.merge(arg.span);
                    expr = Expr::new(
                        ExprKind::Call {
                            callee: Box::new(expr),
                            args: vec![arg],
                        },
                        span,
                    );
                }
                // Literal arguments: `f "s"`, `f 3`, `f true`, `f ./path`, `f cmd "..."`
                TokenKind::StringParts(_)
                | TokenKind::Int(_)
                | TokenKind::Path(_)
                | TokenKind::True
                | TokenKind::False
                | TokenKind::CmdKw
                    if is_callable_head(&expr) && !self.at_line_start() =>
                {
                    let arg = self.parse_primary()?;
                    let span = expr.span.merge(arg.span);
                    expr = Expr::new(
                        ExprKind::Call {
                            callee: Box::new(expr),
                            args: vec![arg],
                        },
                        span,
                    );
                }
                TokenKind::Ident(_)
                    if is_callable_head(&expr)
                        && !self.at_line_start()
                        && !matches!(self.peek_next().kind, TokenKind::Eq) =>
                {
                    let arg = self.parse_postfix()?;
                    let span = expr.span.merge(arg.span);
                    expr = Expr::new(
                        ExprKind::Call {
                            callee: Box::new(expr),
                            args: vec![arg],
                        },
                        span,
                    );
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.bump();
                Ok(Expr::new(ExprKind::Int(n), tok.span))
            }
            TokenKind::True => {
                self.bump();
                Ok(Expr::new(ExprKind::Bool(true), tok.span))
            }
            TokenKind::False => {
                self.bump();
                Ok(Expr::new(ExprKind::Bool(false), tok.span))
            }
            TokenKind::Path(p) => {
                self.bump();
                Ok(Expr::new(ExprKind::Path(p), tok.span))
            }
            TokenKind::SelfKw => {
                self.bump();
                Ok(Expr::new(ExprKind::SelfRef, tok.span))
            }
            TokenKind::SuperKw => {
                self.bump();
                Ok(Expr::new(ExprKind::SuperRef, tok.span))
            }
            TokenKind::Ident(s) => {
                self.bump();
                Ok(Expr::new(ExprKind::Var(s), tok.span))
            }
            TokenKind::StringParts(chunks) => {
                self.bump();
                let parts = self.parse_string_chunks(chunks)?;
                Ok(Expr::new(ExprKind::Str(parts), tok.span))
            }
            TokenKind::CmdKw => {
                let start = self.bump().span;
                let str_tok = self.bump();
                match str_tok.kind {
                    TokenKind::StringParts(chunks) => {
                        let parts = self.parse_string_chunks(chunks)?;
                        Ok(Expr::new(ExprKind::Cmd(parts), start.merge(str_tok.span)))
                    }
                    other => Err(Diagnostic::new(
                        DiagnosticKind::ParseError,
                        format!("expected string literal after 'cmd', found {}", other),
                        str_tok.span,
                    )),
                }
            }
            TokenKind::LBracket => self.parse_list(),
            TokenKind::LBrace => self.parse_record(),
            TokenKind::LParen => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            other => Err(Diagnostic::new(
                DiagnosticKind::ParseError,
                format!("expected an expression, found {}", other),
                tok.span,
            )),
        }
    }

    fn parse_string_chunks(
        &self,
        chunks: Vec<RawStringChunk>,
    ) -> Result<Vec<StringPart>, Diagnostic> {
        let mut parts = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            match chunk {
                RawStringChunk::Lit(s) => parts.push(StringPart::Literal(s)),
                RawStringChunk::Interp(src, offset) => {
                    let expr = Parser::parse_expr_from_str(&src, offset)?;
                    parts.push(StringPart::Interp(expr));
                }
            }
        }
        Ok(parts)
    }

    fn parse_list(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.expect(TokenKind::LBracket, "'['")?.span;
        let mut items = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
            items.push(self.parse_expr()?);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        let end = self.expect(TokenKind::RBracket, "']'")?.span;
        Ok(Expr::new(ExprKind::List(items), start.merge(end)))
    }

    fn parse_record(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.expect(TokenKind::LBrace, "'{'")?.span;
        let mut fields = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let fstart = self.peek().span;
            let mut path = Vec::new();
            // Support quoted string keys (e.g. `"/etc/motd" = "..."`) as well as identifier paths!
            if let TokenKind::StringParts(chunks) = self.peek().kind.clone() {
                let tok = self.bump();
                if chunks.len() == 1 {
                    if let RawStringChunk::Lit(s) = &chunks[0] {
                        path.push(s.clone());
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::ParseError,
                            "record string key cannot contain interpolation",
                            tok.span,
                        ));
                    }
                } else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::ParseError,
                        "record string key cannot contain interpolation",
                        tok.span,
                    ));
                }
            } else {
                let (first, _) = self.expect_ident("record field name")?;
                path.push(first);
                while matches!(self.peek().kind, TokenKind::Dot) {
                    self.bump();
                    let (seg, _) = self.expect_ident("nested field name")?;
                    path.push(seg);
                }
            }
            // Field punning: `{ a, b }` -> `{ a = a, b = b }`
            let value = if matches!(self.peek().kind, TokenKind::Eq) {
                self.bump();
                self.parse_expr()?
            } else if path.len() == 1
                && matches!(self.peek().kind, TokenKind::Comma | TokenKind::RBrace)
            {
                Expr::new(ExprKind::Var(path[0].clone()), fstart)
            } else {
                return Err(Diagnostic::new(
                    DiagnosticKind::ParseError,
                    "expected '=' after record field name",
                    self.peek().span,
                ));
            };
            let fspan = fstart.merge(value.span);
            fields.push(RecordField {
                path,
                value,
                span: fspan,
            });
            if matches!(self.peek().kind, TokenKind::Comma | TokenKind::Semicolon) {
                self.bump();
            } else {
                break;
            }
        }
        let end = self.expect(TokenKind::RBrace, "'}'")?.span;
        Ok(Expr::new(ExprKind::Record(fields), start.merge(end)))
    }
}

fn is_callable_head(expr: &Expr) -> bool {
    matches!(
        expr.kind,
        ExprKind::Var(_)
            | ExprKind::FieldAccess { .. }
            | ExprKind::Call { .. }
            // Only reachable as a parenthesised `(\x -> ...)` (a bare lambda body is greedy).
            | ExprKind::Lambda { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::Parser;
    use crate::lang::ast::{ExprKind, Item};

    #[test]
    fn juxtaposition_does_not_cross_line_breaks() {
        // Same line: `isolate alpine.jq` is a call.
        let p = Parser::parse_source("let a = [isolate alpine.jq, f x]").unwrap();
        let Item::Let { value, .. } = &p.items[0] else {
            panic!()
        };
        let ExprKind::List(items) = &value.kind else {
            panic!()
        };
        assert!(items
            .iter()
            .all(|i| matches!(i.kind, ExprKind::Call { .. })));

        // Missing comma between lines: an error with a hint instead of `alpine.jq(isolate ...)`.
        let err = Parser::parse_source("let a = [\n  isolate alpine.jq\n  isolate alpine.curl\n]")
            .unwrap_err();
        assert_eq!(err.message, "expected ']', found identifier 'isolate'");
        assert_eq!(
            err.help.as_deref(),
            Some("is a ',' missing at the end of the previous line?")
        );
        let err = Parser::parse_source("let r = {\n  a = f\n  b = 2\n}").unwrap_err();
        assert!(
            err.message.contains("found identifier 'b'"),
            "{}",
            err.message
        );
        assert!(err.help.is_some());

        // A bare expression on the next line is a new item, not an argument.
        let p = Parser::parse_source("let xs = range(1, 5)\nxs").unwrap();
        assert_eq!(p.items.len(), 2);
        // Multi-line arguments that *start* on the callee's line still work.
        assert!(Parser::parse_source("let s = shell {\n  vars = {},\n}").is_ok());
    }

    #[test]
    fn recovers_to_report_every_syntax_error() {
        let src = "let a = [\n  1\n  2\n]\nlet ok = 3\nlet r = {\n  x = 1\n  y = 2\n}\nlet b = (1 +\nlet c = 4\n";
        let errs = Parser::parse_source_all(src).unwrap_err();
        let lines: Vec<usize> = errs
            .iter()
            .map(|d| src[..d.span.start].matches('\n').count() + 1)
            .collect();
        assert_eq!(lines, vec![3, 8, 11], "{:?}", errs);
        assert_eq!(errs[2].message, "expected an expression, found 'let'");
        // The first error is still what parse_source reports.
        assert_eq!(
            Parser::parse_source(src).unwrap_err().message,
            errs[0].message
        );
        assert!(Parser::parse_source_all("let a = 1\nlet b = a").is_ok());
    }
}
