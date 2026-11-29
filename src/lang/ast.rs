use crate::lang::span::Span;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Program {
    pub items: Vec<Item>,
}

#[derive(Debug, Clone)]
pub enum Item {
    /// `import alpine from registry.alpine { release = "3.21", arch = "x86_64" }`
    ImportRegistry {
        alias: String,
        provider: String,
        config: Expr,
        span: Span,
    },
    /// `import common from "./common.graft"`
    ImportFile {
        alias: String,
        path: String,
        span: Span,
    },
    /// `let name [: Type] = expr`
    Let {
        name: String,
        ty: Option<TypeExpr>,
        value: Expr,
        span: Span,
    },
    /// Bare trailing expression (for REPL / quick evaluation)
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub struct TypeExpr {
    pub kind: TypeExprKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum TypeExprKind {
    Named(String),
    List(Box<TypeExpr>),
    Record {
        fields: Vec<(String, TypeExpr)>,
        open: bool,
    },
    Fn(Vec<TypeExpr>, Box<TypeExpr>),
    /// Parameterized type like `Pkg<Alpine>` or `Env<D>`
    App(String, Vec<TypeExpr>),
}

#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    Int(i64),
    Bool(bool),
    Str(Vec<StringPart>),
    /// First-class typed command template: `cmd "gcc -O2 ${src}/main.c"`
    Cmd(Vec<StringPart>),
    Path(String),
    Var(String),
    SelfRef,
    SuperRef,
    List(Vec<Expr>),
    Record(Vec<RecordField>),
    /// `expr.field`
    FieldAccess {
        target: Box<Expr>,
        field: String,
    },
    /// `expr.{ a, b, c }` -> static projection into a list of values (replaces Nix `with`)
    ProjectList {
        target: Box<Expr>,
        fields: Vec<String>,
    },
    /// `fn(x: Int, y) -> body` or `\x -> body`
    Lambda {
        params: Vec<(String, Option<TypeExpr>)>,
        body: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
    Let {
        name: String,
        ty: Option<TypeExpr>,
        value: Box<Expr>,
        body: Box<Expr>,
    },
    If {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pat: Pattern,
    pub body: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Wildcard,
    Var(String),
    Int(i64),
    Bool(bool),
    Str(String),
}

#[derive(Debug, Clone)]
pub enum StringPart {
    Literal(String),
    Interp(Expr),
}

#[derive(Debug, Clone)]
pub struct RecordField {
    /// Supports nested path shorthand like `src.hash = "..."` -> `["src", "hash"]`
    pub path: Vec<String>,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat, // ++
    Merge,  // & (algebraic deep record override)
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    /// `x |> f(a)` == `f(a, x)`; `x |> f` == `f(x)` (data-last, like `map(fn, list)`)
    Pipe,
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Self {
        Self { kind, span }
    }

    /// Desugars `left |> right` into a call: `x |> f(a, b)` becomes `f(a, b, x)` and
    /// `x |> f` becomes `f(x)`.
    pub fn pipe_call(left: &Expr, right: &Expr, span: Span) -> Expr {
        let (callee, mut args) = match &right.kind {
            ExprKind::Call { callee, args } => ((**callee).clone(), args.clone()),
            _ => (right.clone(), Vec::new()),
        };
        args.push(left.clone());
        Expr::new(
            ExprKind::Call {
                callee: Box::new(callee),
                args,
            },
            span,
        )
    }

    /// Compute a Unison-style canonical AST hash using De Bruijn indices.
    /// Comments, formatting, spans, and local bound parameter names do NOT affect the hash!
    pub fn canonical_hash(&self) -> String {
        let mut hasher = Sha256::new();
        let mut env = Vec::new();
        hash_expr(self, &mut env, &mut hasher);
        hex::encode(hasher.finalize())
    }
}

fn hash_expr(expr: &Expr, env: &mut Vec<String>, hasher: &mut Sha256) {
    match &expr.kind {
        ExprKind::Int(n) => {
            hasher.update(b"INT:");
            hasher.update(n.to_le_bytes());
        }
        ExprKind::Bool(b) => {
            hasher.update(if *b { b"BOOL:1" } else { b"BOOL:0" });
        }
        ExprKind::Str(parts) => {
            hasher.update(b"STR:[");
            for p in parts {
                match p {
                    StringPart::Literal(s) => {
                        hasher.update(b"L:");
                        hasher.update(s.as_bytes());
                    }
                    StringPart::Interp(e) => {
                        hasher.update(b"I:");
                        hash_expr(e, env, hasher);
                    }
                }
            }
            hasher.update(b"]");
        }
        ExprKind::Cmd(parts) => {
            hasher.update(b"CMD:[");
            for p in parts {
                match p {
                    StringPart::Literal(s) => {
                        hasher.update(b"L:");
                        hasher.update(s.as_bytes());
                    }
                    StringPart::Interp(e) => {
                        hasher.update(b"I:");
                        hash_expr(e, env, hasher);
                    }
                }
            }
            hasher.update(b"]");
        }
        ExprKind::Path(p) => {
            hasher.update(b"PATH:");
            hasher.update(p.as_bytes());
        }
        ExprKind::Var(name) => {
            if let Some(pos) = env.iter().rev().position(|n| n == name) {
                hasher.update(b"BVAR:");
                hasher.update((pos as u64).to_le_bytes());
            } else {
                hasher.update(b"FVAR:");
                hasher.update(name.as_bytes());
            }
        }
        ExprKind::SelfRef => hasher.update(b"SELF"),
        ExprKind::SuperRef => hasher.update(b"SUPER"),
        ExprKind::List(items) => {
            hasher.update(b"LIST:[");
            for item in items {
                hash_expr(item, env, hasher);
                hasher.update(b",");
            }
            hasher.update(b"]");
        }
        ExprKind::Record(fields) => {
            // Canonicalize field order by sorting path keys!
            let mut sorted: Vec<&RecordField> = fields.iter().collect();
            sorted.sort_by(|a, b| a.path.cmp(&b.path));
            hasher.update(b"REC:{");
            for f in sorted {
                for seg in &f.path {
                    hasher.update(seg.as_bytes());
                    hasher.update(b".");
                }
                hasher.update(b"=");
                hash_expr(&f.value, env, hasher);
                hasher.update(b";");
            }
            hasher.update(b"}");
        }
        ExprKind::FieldAccess { target, field } => {
            hasher.update(b"GET:");
            hash_expr(target, env, hasher);
            hasher.update(b".");
            hasher.update(field.as_bytes());
        }
        ExprKind::ProjectList { target, fields } => {
            hasher.update(b"PROJ:");
            hash_expr(target, env, hasher);
            hasher.update(b".{");
            for f in fields {
                hasher.update(f.as_bytes());
                hasher.update(b",");
            }
            hasher.update(b"}");
        }
        ExprKind::Lambda { params, body } => {
            hasher.update(b"LAM:");
            hasher.update((params.len() as u64).to_le_bytes());
            for (name, _) in params {
                env.push(name.clone());
            }
            hash_expr(body, env, hasher);
            for _ in params {
                env.pop();
            }
        }
        ExprKind::Call { callee, args } => {
            hasher.update(b"CALL:");
            hash_expr(callee, env, hasher);
            hasher.update(b"(");
            for a in args {
                hash_expr(a, env, hasher);
                hasher.update(b",");
            }
            hasher.update(b")");
        }
        ExprKind::Let {
            name, value, body, ..
        } => {
            hasher.update(b"LET:");
            hash_expr(value, env, hasher);
            env.push(name.clone());
            hasher.update(b"IN:");
            hash_expr(body, env, hasher);
            env.pop();
        }
        ExprKind::If {
            cond,
            then_branch,
            else_branch,
        } => {
            hasher.update(b"IF:");
            hash_expr(cond, env, hasher);
            hasher.update(b"THEN:");
            hash_expr(then_branch, env, hasher);
            hasher.update(b"ELSE:");
            hash_expr(else_branch, env, hasher);
        }
        ExprKind::Match { scrutinee, arms } => {
            hasher.update(b"MATCH:");
            hash_expr(scrutinee, env, hasher);
            hasher.update(b"{");
            for arm in arms {
                match &arm.pat {
                    Pattern::Wildcard => hasher.update(b"P_:"),
                    Pattern::Int(n) => {
                        hasher.update(b"PI:");
                        hasher.update(n.to_le_bytes());
                    }
                    Pattern::Bool(b) => hasher.update(if *b { b"PB:1" } else { b"PB:0" }),
                    Pattern::Str(s) => {
                        hasher.update(b"PS:");
                        hasher.update(s.as_bytes());
                    }
                    Pattern::Var(name) => {
                        hasher.update(b"PV:");
                        env.push(name.clone());
                    }
                }
                hash_expr(&arm.body, env, hasher);
                if matches!(arm.pat, Pattern::Var(_)) {
                    env.pop();
                }
                hasher.update(b";");
            }
            hasher.update(b"}");
        }
        ExprKind::Unary { op, expr } => {
            hasher.update(format!("UN:{:?}:", op).as_bytes());
            hash_expr(expr, env, hasher);
        }
        ExprKind::Binary {
            op: BinaryOp::Pipe,
            left,
            right,
        } => hash_expr(&Expr::pipe_call(left, right, expr.span), env, hasher),
        ExprKind::Binary { op, left, right } => {
            hasher.update(format!("BIN:{:?}:", op).as_bytes());
            hash_expr(left, env, hasher);
            hasher.update(b",");
            hash_expr(right, env, hasher);
        }
    }
}
