use crate::lang::ast::*;
use crate::lang::parser::Parser;
use crate::lang::span::{Diagnostic, DiagnosticKind, Span};
use crate::lang::types::{default_arch, resolve_import_path, AbiDomain};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// A lazy open record layer supporting `self` (final fixed point) and `super` (previous layer).
/// Algebraic merge (`a & b`) stacks layers without prematurely evaluating `self`-dependent fields!
#[derive(Debug, Clone)]
pub struct OpenRecord {
    pub layers: Vec<RecordLayer>,
}

#[derive(Debug, Clone)]
pub struct RecordLayer {
    pub fields: BTreeMap<String, Expr>,
    pub closure_env: Env,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PkgRef {
    pub domain: AbiDomain,
    pub name: String,
    pub version_req: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnvSpec {
    pub domain: AbiDomain,
    pub packages: Vec<PkgRef>,
}

#[derive(Debug, Clone)]
pub struct AppSpec {
    pub env: EnvSpec,
    /// Optional binary name filter; if None, expose all binaries from the top-level package(s)
    pub primary_pkg: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ShellSpec {
    pub env: Option<EnvSpec>,
    pub tools: Vec<AppSpec>,
    pub vars: BTreeMap<String, String>,
    pub hook: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CmdSpec {
    pub rendered: String,
    pub referenced_pkgs: Vec<PkgRef>,
    pub referenced_paths: Vec<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct BuildSpec {
    pub name: String,
    pub toolchain: Option<EnvSpec>,
    pub src: Option<String>,
    pub run: CmdSpec,
    pub main: Option<String>,
}

/// Declarative OS service definition inside `system { services = { ... } }`
#[derive(Debug, Clone)]
pub struct ServiceSpec {
    pub name: String,
    pub description: String,
    pub exec: String,
    pub restart: String, // "no" | "on-failure" | "always"
    pub after: Vec<String>,
    pub enabled: bool,
}

/// First-class declarative OS configuration (`system { hostname, kernel, base, apps, files, vars, services }`)
#[derive(Debug, Clone)]
pub struct SystemSpec {
    pub hostname: String,
    pub kernel: Option<PkgRef>,
    pub base: EnvSpec,
    pub apps: Vec<AppSpec>,
    pub files: BTreeMap<String, String>,
    pub vars: BTreeMap<String, String>,
    pub services: BTreeMap<String, ServiceSpec>,
}

#[derive(Debug, Clone)]
pub enum Value {
    Int(i64),
    Bool(bool),
    Str(String),
    Path(String),
    Cmd(CmdSpec),
    List(Vec<Value>),
    /// Open lazy self-referential record
    Record(OpenRecord),
    /// Imported local `.graft` module
    Module(BTreeMap<String, Value>),
    /// Materialized registry provider
    Registry(AbiDomain),
    Pkg(PkgRef),
    Env(EnvSpec),
    App(AppSpec),
    Shell(ShellSpec),
    Build(BuildSpec),
    System(SystemSpec),
    Closure {
        params: Vec<String>,
        body: Expr,
        env: Env,
    },
    Builtin(String),
}

pub type Env = BTreeMap<String, Value>;

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{}", n),
            Value::Bool(b) => write!(f, "{}", b),
            Value::Str(s) => write!(f, "\"{}\"", s),
            Value::Path(p) => write!(f, "{}", p),
            Value::Cmd(c) => write!(f, "cmd \"{}\"", c.rendered),
            Value::List(items) => {
                write!(f, "[")?;
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}", it)?;
                }
                write!(f, "]")
            }
            Value::Record(rec) => {
                let eval = Evaluator::new();
                match eval.force_record_to_map(rec) {
                    Ok(map) => {
                        write!(f, "{{ ")?;
                        for (i, (k, v)) in map.iter().enumerate() {
                            if i > 0 {
                                write!(f, ", ")?;
                            }
                            write!(f, "{} = {}", k, v)?;
                        }
                        write!(f, " }}")
                    }
                    Err(_) => write!(f, "<record>"),
                }
            }
            Value::Module(m) => {
                let keys: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
                write!(f, "<module {{ {} }}>", keys.join(", "))
            }
            Value::Registry(d) => write!(f, "<registry {}>", d),
            Value::Pkg(p) => write!(f, "Pkg<{}>({})", p.domain, p.name),
            Value::Env(e) => {
                let names: Vec<&str> = e.packages.iter().map(|p| p.name.as_str()).collect();
                write!(f, "Env<{}>([{}])", e.domain, names.join(", "))
            }
            Value::App(a) => {
                let names: Vec<&str> = a.env.packages.iter().map(|p| p.name.as_str()).collect();
                write!(f, "App<{}>([{}])", a.env.domain, names.join(", "))
            }
            Value::Shell(s) => {
                let env_str = s
                    .env
                    .as_ref()
                    .map(|e| format!("{}", Value::Env(e.clone())))
                    .unwrap_or_else(|| "none".into());
                write!(
                    f,
                    "Shell {{ env = {}, tools = {} app(s), vars = {} }}",
                    env_str,
                    s.tools.len(),
                    s.vars.len()
                )
            }
            Value::Build(b) => write!(f, "Build {{ name = \"{}\", run = cmd \"{}\" }}", b.name, b.run.rendered),
            Value::System(s) => write!(
                f,
                "System {{ hostname = \"{}\", base = {}, apps = {} isolated, services = {}, files = {} }}",
                s.hostname,
                Value::Env(s.base.clone()),
                s.apps.len(),
                s.services.len(),
                s.files.len()
            ),
            Value::Closure { params, .. } => write!(f, "<fn({})>", params.join(", ")),
            Value::Builtin(name) => write!(f, "<builtin {}>", name),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvalOutput {
    pub bindings: BTreeMap<String, Value>,
    pub ast_hashes: BTreeMap<String, String>,
}

pub struct Evaluator {
    pub globals: Env,
    pub base_dir: Option<PathBuf>,
}

impl Evaluator {
    pub fn new() -> Self {
        Self::with_base_dir(None)
    }

    pub fn with_base_dir(base_dir: Option<PathBuf>) -> Self {
        let mut globals = BTreeMap::new();
        for name in [
            "compose", "isolate", "shell", "build", "system", "map", "len", "toString",
        ] {
            globals.insert(name.to_string(), Value::Builtin(name.to_string()));
        }
        Self { globals, base_dir }
    }

    pub fn eval_program(&mut self, program: &Program) -> Result<EvalOutput, Diagnostic> {
        let mut bindings = BTreeMap::new();
        let mut ast_hashes = BTreeMap::new();

        for item in &program.items {
            match item {
                Item::ImportRegistry {
                    alias,
                    provider,
                    config,
                    span,
                } => {
                    let cfg_val = self.eval_expr(config, &self.globals, None, None)?;
                    let domain = self.build_domain(provider, &cfg_val, *span)?;
                    let val = Value::Registry(domain);
                    self.globals.insert(alias.clone(), val.clone());
                    bindings.insert(alias.clone(), val);
                }
                Item::ImportFile { alias, path, span } => {
                    let mod_path = resolve_import_path(self.base_dir.as_deref(), path);
                    let src = fs::read_to_string(&mod_path).map_err(|e| {
                        Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("failed loading module '{}': {}", mod_path.display(), e),
                            *span,
                        )
                    })?;
                    let sub_prog = Parser::parse_source(&src)?;
                    let mut sub_eval =
                        Evaluator::with_base_dir(mod_path.parent().map(Path::to_path_buf));
                    let sub_out = sub_eval.eval_program(&sub_prog)?;
                    let val = Value::Module(sub_out.bindings);
                    self.globals.insert(alias.clone(), val.clone());
                    bindings.insert(alias.clone(), val);
                }
                Item::Let { name, value, .. } => {
                    let hash = value.canonical_hash();
                    let val = self.eval_expr(value, &self.globals, None, None)?;
                    self.globals.insert(name.clone(), val.clone());
                    bindings.insert(name.clone(), val);
                    ast_hashes.insert(name.clone(), hash);
                }
                Item::Expr(expr) => {
                    let hash = expr.canonical_hash();
                    let val = self.eval_expr(expr, &self.globals, None, None)?;
                    bindings.insert("_".to_string(), val);
                    ast_hashes.insert("_".to_string(), hash);
                }
            }
        }

        Ok(EvalOutput {
            bindings,
            ast_hashes,
        })
    }

    fn build_domain(
        &self,
        provider: &str,
        cfg: &Value,
        span: Span,
    ) -> Result<AbiDomain, Diagnostic> {
        let rec = match cfg {
            Value::Record(r) => self.force_record_to_map(r)?,
            _ => {
                return Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "registry config must be a record",
                    span,
                ))
            }
        };
        let release = rec
            .get("release")
            .or_else(|| rec.get("snapshot"))
            .and_then(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "3.21".to_string());
        let arch = rec
            .get("arch")
            .and_then(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| default_arch().to_string());
        Ok(AbiDomain {
            provider: provider.to_string(),
            release,
            arch,
        })
    }

    pub fn force_record_to_map(&self, rec: &OpenRecord) -> Result<BTreeMap<String, Value>, Diagnostic> {
        let mut keys = Vec::new();
        for layer in &rec.layers {
            for k in layer.fields.keys() {
                if !keys.contains(k) {
                    keys.push(k.clone());
                }
            }
        }
        let mut out = BTreeMap::new();
        for k in keys {
            let val = self.eval_record_field(rec, &k, Span::default())?;
            out.insert(k, val);
        }
        Ok(out)
    }

    /// Evaluate a single field of an `OpenRecord` with true lazy fixed-point semantics:
    /// - `self` points to the FULL merged `OpenRecord`
    /// - `super` points to the prefix of layers BEFORE the layer that defined this field
    /// - If multiple layers define the same field as records, they recursively deep-merge!
    pub fn eval_record_field(
        &self,
        rec: &OpenRecord,
        field: &str,
        span: Span,
    ) -> Result<Value, Diagnostic> {
        let mut matching_indices = Vec::new();
        for (idx, layer) in rec.layers.iter().enumerate() {
            if layer.fields.contains_key(field) {
                matching_indices.push(idx);
            }
        }
        if matching_indices.is_empty() {
            return Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("record has no field '{}'", field),
                span,
            ));
        }

        let self_val = Rc::new(rec.clone());
        let mut acc: Option<Value> = None;

        for idx in matching_indices {
            let layer = &rec.layers[idx];
            let expr = &layer.fields[field];
            let super_rec = if idx > 0 {
                Some(Rc::new(OpenRecord {
                    layers: rec.layers[..idx].to_vec(),
                }))
            } else {
                None
            };
            let val = self.eval_expr(expr, &layer.closure_env, Some(&self_val), super_rec.as_ref())?;
            acc = Some(match (acc, val) {
                (Some(Value::Record(mut prev)), Value::Record(next)) => {
                    prev.layers.extend(next.layers);
                    Value::Record(prev)
                }
                (_, next) => next,
            });
        }

        Ok(acc.unwrap())
    }

    pub fn eval_expr(
        &self,
        expr: &Expr,
        env: &Env,
        self_rec: Option<&Rc<OpenRecord>>,
        super_rec: Option<&Rc<OpenRecord>>,
    ) -> Result<Value, Diagnostic> {
        match &expr.kind {
            ExprKind::Int(n) => Ok(Value::Int(*n)),
            ExprKind::Bool(b) => Ok(Value::Bool(*b)),
            ExprKind::Path(p) => Ok(Value::Path(p.clone())),
            ExprKind::Str(parts) => {
                let mut out = String::new();
                for p in parts {
                    match p {
                        StringPart::Literal(s) => out.push_str(s),
                        StringPart::Interp(e) => {
                            let v = self.eval_expr(e, env, self_rec, super_rec)?;
                            out.push_str(&value_to_plain_string(&v));
                        }
                    }
                }
                Ok(Value::Str(out))
            }
            ExprKind::Cmd(parts) => {
                let mut rendered = String::new();
                let mut referenced_pkgs = Vec::new();
                let mut referenced_paths = Vec::new();
                for p in parts {
                    match p {
                        StringPart::Literal(s) => rendered.push_str(s),
                        StringPart::Interp(e) => {
                            let v = self.eval_expr(e, env, self_rec, super_rec)?;
                            match v {
                                Value::Pkg(pkg) => {
                                    rendered.push_str(&format!("/usr/bin/{}", pkg.name));
                                    referenced_pkgs.push(pkg);
                                }
                                Value::Path(path) => {
                                    rendered.push_str(&path);
                                    referenced_paths.push(path);
                                }
                                other => rendered.push_str(&value_to_plain_string(&other)),
                            }
                        }
                    }
                }
                Ok(Value::Cmd(CmdSpec {
                    rendered,
                    referenced_pkgs,
                    referenced_paths,
                }))
            }
            ExprKind::Var(name) => env.get(name).cloned().ok_or_else(|| {
                Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("undefined variable '{}'", name),
                    expr.span,
                )
            }),
            ExprKind::SelfRef => self_rec
                .map(|r| Value::Record((**r).clone()))
                .ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "'self' can only be used inside a record",
                        expr.span,
                    )
                }),
            ExprKind::SuperRef => super_rec
                .map(|r| Value::Record((**r).clone()))
                .ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "'super' is not available (no base record layer)",
                        expr.span,
                    )
                }),
            ExprKind::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    out.push(self.eval_expr(it, env, self_rec, super_rec)?);
                }
                Ok(Value::List(out))
            }
            ExprKind::Record(fields) => {
                let mut map: BTreeMap<String, Expr> = BTreeMap::new();
                for f in fields {
                    insert_nested_expr(&mut map, &f.path, f.value.clone(), f.span);
                }
                Ok(Value::Record(OpenRecord {
                    layers: vec![RecordLayer {
                        fields: map,
                        closure_env: env.clone(),
                    }],
                }))
            }
            ExprKind::FieldAccess { target, field } => {
                let tv = self.eval_expr(target, env, self_rec, super_rec)?;
                match tv {
                    Value::Registry(domain) => Ok(Value::Pkg(PkgRef {
                        domain,
                        // Allow underscore as shorthand for hyphen if needed; Alpine uses both `-` and `_`,
                        // and our lexer allows `-` in identifiers too!
                        name: field.clone(),
                        version_req: None,
                    })),
                    Value::Record(rec) => self.eval_record_field(&rec, field, expr.span),
                    Value::Module(m) => m.get(field).cloned().ok_or_else(|| {
                        Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("module has no exported binding '{}'", field),
                            expr.span,
                        )
                    }),
                    other => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("cannot access field '{}' on {}", field, other),
                        expr.span,
                    )),
                }
            }
            ExprKind::ProjectList { target, fields } => {
                let tv = self.eval_expr(target, env, self_rec, super_rec)?;
                let mut out = Vec::with_capacity(fields.len());
                match tv {
                    Value::Registry(domain) => {
                        for f in fields {
                            out.push(Value::Pkg(PkgRef {
                                domain: domain.clone(),
                                name: f.clone(),
                                version_req: None,
                            }));
                        }
                        Ok(Value::List(out))
                    }
                    Value::Record(rec) => {
                        for f in fields {
                            out.push(self.eval_record_field(&rec, f, expr.span)?);
                        }
                        Ok(Value::List(out))
                    }
                    Value::Module(m) => {
                        for f in fields {
                            let v = m.get(f).cloned().ok_or_else(|| {
                                Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("module has no exported binding '{}'", f),
                                    expr.span,
                                )
                            })?;
                            out.push(v);
                        }
                        Ok(Value::List(out))
                    }
                    other => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("cannot project fields from {}", other),
                        expr.span,
                    )),
                }
            }
            ExprKind::Lambda { params, body } => Ok(Value::Closure {
                params: params.iter().map(|(n, _)| n.clone()).collect(),
                body: (**body).clone(),
                env: env.clone(),
            }),
            ExprKind::Let {
                name, value, body, ..
            } => {
                let v = self.eval_expr(value, env, self_rec, super_rec)?;
                let mut next_env = env.clone();
                next_env.insert(name.clone(), v);
                self.eval_expr(body, &next_env, self_rec, super_rec)
            }
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => match self.eval_expr(cond, env, self_rec, super_rec)? {
                Value::Bool(true) => self.eval_expr(then_branch, env, self_rec, super_rec),
                Value::Bool(false) => self.eval_expr(else_branch, env, self_rec, super_rec),
                other => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("if condition evaluated to non-bool {}", other),
                    cond.span,
                )),
            },
            ExprKind::Match { scrutinee, arms } => {
                let val = self.eval_expr(scrutinee, env, self_rec, super_rec)?;
                for arm in arms {
                    match (&arm.pat, &val) {
                        (Pattern::Wildcard, _) => {
                            return self.eval_expr(&arm.body, env, self_rec, super_rec);
                        }
                        (Pattern::Var(name), _) => {
                            let mut next_env = env.clone();
                            next_env.insert(name.clone(), val);
                            return self.eval_expr(&arm.body, &next_env, self_rec, super_rec);
                        }
                        (Pattern::Int(p), Value::Int(v)) if p == v => {
                            return self.eval_expr(&arm.body, env, self_rec, super_rec);
                        }
                        (Pattern::Bool(p), Value::Bool(v)) if p == v => {
                            return self.eval_expr(&arm.body, env, self_rec, super_rec);
                        }
                        (Pattern::Str(p), Value::Str(v)) if p == v => {
                            return self.eval_expr(&arm.body, env, self_rec, super_rec);
                        }
                        _ => {}
                    }
                }
                Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("non-exhaustive match: no arm matched value {}", val),
                    expr.span,
                ))
            }
            ExprKind::Unary { op, expr: inner } => {
                let v = self.eval_expr(inner, env, self_rec, super_rec)?;
                match (op, v) {
                    (UnaryOp::Neg, Value::Int(n)) => Ok(Value::Int(-n)),
                    (UnaryOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "invalid unary operand",
                        expr.span,
                    )),
                }
            }
            ExprKind::Binary { op, left, right } => {
                // Short-circuit booleans
                if *op == BinaryOp::And {
                    let lv = self.eval_expr(left, env, self_rec, super_rec)?;
                    return match lv {
                        Value::Bool(false) => Ok(Value::Bool(false)),
                        Value::Bool(true) => self.eval_expr(right, env, self_rec, super_rec),
                        _ => Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "&& expects Bool",
                            left.span,
                        )),
                    };
                }
                if *op == BinaryOp::Or {
                    let lv = self.eval_expr(left, env, self_rec, super_rec)?;
                    return match lv {
                        Value::Bool(true) => Ok(Value::Bool(true)),
                        Value::Bool(false) => self.eval_expr(right, env, self_rec, super_rec),
                        _ => Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "|| expects Bool",
                            left.span,
                        )),
                    };
                }

                let lv = self.eval_expr(left, env, self_rec, super_rec)?;
                let rv = self.eval_expr(right, env, self_rec, super_rec)?;
                self.eval_binary(*op, lv, rv, expr.span)
            }
            ExprKind::Call { callee, args } => {
                let cv = self.eval_expr(callee, env, self_rec, super_rec)?;
                let mut avs = Vec::with_capacity(args.len());
                for a in args {
                    avs.push(self.eval_expr(a, env, self_rec, super_rec)?);
                }
                self.apply(cv, avs, expr.span)
            }
        }
    }

    fn eval_binary(
        &self,
        op: BinaryOp,
        left: Value,
        right: Value,
        span: Span,
    ) -> Result<Value, Diagnostic> {
        match (op, left, right) {
            (BinaryOp::Add, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a + b)),
            (BinaryOp::Sub, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a - b)),
            (BinaryOp::Mul, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a * b)),
            (BinaryOp::Div, Value::Int(a), Value::Int(b)) => {
                if b == 0 {
                    Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "division by zero",
                        span,
                    ))
                } else {
                    Ok(Value::Int(a / b))
                }
            }
            (BinaryOp::Concat, Value::Str(a), Value::Str(b)) => Ok(Value::Str(a + &b)),
            (BinaryOp::Concat, Value::List(mut a), Value::List(b)) => {
                a.extend(b);
                Ok(Value::List(a))
            }
            (BinaryOp::Merge, Value::Record(mut a), Value::Record(b)) => {
                a.layers.extend(b.layers);
                Ok(Value::Record(a))
            }
            (BinaryOp::Merge, Value::Shell(mut sh), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                if let Some(Value::Env(e)) = map.get("env") {
                    sh.env = Some(e.clone());
                }
                if let Some(Value::List(tools)) = map.get("tools") {
                    for t in tools {
                        if let Value::App(a) = t {
                            sh.tools.push(a.clone());
                        }
                    }
                }
                if let Some(Value::Record(vr)) = map.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        sh.vars.insert(k, value_to_plain_string(&v));
                    }
                }
                if let Some(hook_val) = map.get("hook").or_else(|| map.get("shellHook")) {
                    let next_hook = match hook_val {
                        Value::Cmd(c) => c.rendered.clone(),
                        other => value_to_plain_string(other),
                    };
                    sh.hook = match sh.hook {
                        Some(prev) if !prev.is_empty() && !next_hook.is_empty() => {
                            Some(format!("{}\n{}", prev, next_hook))
                        }
                        _ => Some(next_hook),
                    };
                }
                Ok(Value::Shell(sh))
            }
            (BinaryOp::Merge, Value::Build(mut b), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                if let Some(v) = map.get("name") {
                    b.name = value_to_plain_string(v);
                }
                if let Some(Value::Env(e)) = map.get("toolchain") {
                    b.toolchain = Some(e.clone());
                }
                if let Some(v) = map.get("src") {
                    b.src = Some(value_to_plain_string(v));
                }
                if let Some(Value::Cmd(c)) = map.get("run") {
                    b.run = c.clone();
                }
                if let Some(v) = map.get("main") {
                    b.main = Some(value_to_plain_string(v));
                }
                Ok(Value::Build(b))
            }
            (BinaryOp::Merge, Value::System(mut sys), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                if let Some(v) = map.get("hostname") {
                    sys.hostname = value_to_plain_string(v);
                }
                if let Some(Value::Pkg(k)) = map.get("kernel") {
                    sys.kernel = Some(k.clone());
                }
                if let Some(Value::Env(e)) = map.get("base") {
                    sys.base = e.clone();
                }
                if let Some(Value::List(apps)) = map.get("apps") {
                    for a in apps {
                        if let Value::App(app) = a {
                            sys.apps.push(app.clone());
                        }
                    }
                }
                if let Some(Value::Record(fr)) = map.get("files") {
                    for (k, v) in self.force_record_to_map(fr)? {
                        sys.files.insert(k, value_to_plain_string(&v));
                    }
                }
                if let Some(Value::Record(vr)) = map.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        sys.vars.insert(k, value_to_plain_string(&v));
                    }
                }
                if let Some(Value::Record(sr)) = map.get("services") {
                    for (svc_name, svc_val) in self.force_record_to_map(sr)? {
                        if let Value::Record(svc_rec) = svc_val {
                            let fields = self.force_record_to_map(&svc_rec)?;
                            let prev = sys.services.get(&svc_name).cloned();
                            let merged = parse_service_spec(&svc_name, &fields, prev.as_ref());
                            sys.services.insert(svc_name, merged);
                        }
                    }
                }
                Ok(Value::System(sys))
            }
            (BinaryOp::Eq, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a == b)),
            (BinaryOp::Eq, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a == b)),
            (BinaryOp::Eq, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a == b)),
            (BinaryOp::Neq, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a != b)),
            (BinaryOp::Neq, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a != b)),
            (BinaryOp::Neq, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a != b)),
            (BinaryOp::Lt, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a < b)),
            (BinaryOp::Le, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a <= b)),
            (BinaryOp::Gt, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a > b)),
            (BinaryOp::Ge, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a >= b)),
            (op, l, r) => Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("cannot apply {:?} to {} and {}", op, l, r),
                span,
            )),
        }
    }

    fn apply(&self, callee: Value, args: Vec<Value>, span: Span) -> Result<Value, Diagnostic> {
        match callee {
            Value::Closure { params, body, env } => {
                if params.len() != args.len() {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("expected {} args, got {}", params.len(), args.len()),
                        span,
                    ));
                }
                let mut call_env = env;
                for (p, a) in params.into_iter().zip(args.into_iter()) {
                    call_env.insert(p, a);
                }
                self.eval_expr(&body, &call_env, None, None)
            }
            Value::Builtin(name) => self.eval_builtin(&name, args, span),
            other => Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("cannot call {}", other),
                span,
            )),
        }
    }

    fn eval_builtin(&self, name: &str, args: Vec<Value>, span: Span) -> Result<Value, Diagnostic> {
        match name {
            "compose" => {
                let list = match args.into_iter().next() {
                    Some(Value::List(items)) => items,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "compose expects a list of packages",
                            span,
                        ))
                    }
                };
                let mut pkgs = Vec::new();
                let mut domain: Option<AbiDomain> = None;
                for item in list {
                    match item {
                        Value::Pkg(p) => {
                            if let Some(d) = &domain {
                                if d != &p.domain {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::EvalError,
                                        format!(
                                            "ABI domain mismatch in compose: {} vs {}",
                                            d, p.domain
                                        ),
                                        span,
                                    ));
                                }
                            } else {
                                domain = Some(p.domain.clone());
                            }
                            pkgs.push(p);
                        }
                        other => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!("compose list item must be Pkg, got {}", other),
                                span,
                            ))
                        }
                    }
                }
                let dom = domain.ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "compose requires at least one package",
                        span,
                    )
                })?;
                Ok(Value::Env(EnvSpec {
                    domain: dom,
                    packages: pkgs,
                }))
            }
            "isolate" => match args.into_iter().next() {
                Some(Value::Pkg(p)) => {
                    let pname = p.name.clone();
                    let dom = p.domain.clone();
                    Ok(Value::App(AppSpec {
                        env: EnvSpec {
                            domain: dom,
                            packages: vec![p],
                        },
                        primary_pkg: Some(pname),
                    }))
                }
                Some(Value::Env(e)) => Ok(Value::App(AppSpec {
                    env: e,
                    primary_pkg: None,
                })),
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "isolate expects Pkg or Env",
                    span,
                )),
            },
            "shell" => {
                let rec = match args.into_iter().next() {
                    Some(Value::Record(r)) => self.force_record_to_map(&r)?,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "shell expects a record",
                            span,
                        ))
                    }
                };
                let env = match rec.get("env") {
                    Some(Value::Env(e)) => Some(e.clone()),
                    None => None,
                    Some(other) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("shell.env must be Env, got {}", other),
                            span,
                        ))
                    }
                };
                let mut tools = Vec::new();
                if let Some(Value::List(items)) = rec.get("tools") {
                    for it in items {
                        match it {
                            Value::App(a) => tools.push(a.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("shell.tools item must be App, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let mut vars = BTreeMap::new();
                if let Some(Value::Record(vr)) = rec.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        vars.insert(k, value_to_plain_string(&v));
                    }
                }
                let hook = rec
                    .get("hook")
                    .or_else(|| rec.get("shellHook"))
                    .map(|v| match v {
                        Value::Cmd(c) => c.rendered.clone(),
                        other => value_to_plain_string(other),
                    });
                Ok(Value::Shell(ShellSpec {
                    env,
                    tools,
                    vars,
                    hook,
                }))
            }
            "build" => {
                let rec = match args.into_iter().next() {
                    Some(Value::Record(r)) => self.force_record_to_map(&r)?,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "build expects a record",
                            span,
                        ))
                    }
                };
                let name = rec
                    .get("name")
                    .map(value_to_plain_string)
                    .unwrap_or_else(|| "unnamed".to_string());
                let toolchain = match rec.get("toolchain") {
                    Some(Value::Env(e)) => Some(e.clone()),
                    _ => None,
                };
                let src = rec.get("src").map(value_to_plain_string);
                let main = rec.get("main").map(value_to_plain_string);
                let run = match rec.get("run") {
                    Some(Value::Cmd(c)) => c.clone(),
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "build.run must be a cmd \"...\" expression",
                            span,
                        ))
                    }
                };
                Ok(Value::Build(BuildSpec {
                    name,
                    toolchain,
                    src,
                    run,
                    main,
                }))
            }
            "system" => {
                let rec = match args.into_iter().next() {
                    Some(Value::Record(r)) => self.force_record_to_map(&r)?,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "system expects a record",
                            span,
                        ))
                    }
                };
                let hostname = rec
                    .get("hostname")
                    .map(value_to_plain_string)
                    .unwrap_or_else(|| "graftos".to_string());
                let kernel = match rec.get("kernel") {
                    Some(Value::Pkg(p)) => Some(p.clone()),
                    None => None,
                    Some(other) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("system.kernel must be Pkg, got {}", other),
                            span,
                        ))
                    }
                };
                let base = match rec.get("base") {
                    Some(Value::Env(e)) => e.clone(),
                    Some(other) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("system.base must be Env, got {}", other),
                            span,
                        ))
                    }
                    None => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "system.base is required (use `compose ...`)",
                            span,
                        ))
                    }
                };
                let mut apps = Vec::new();
                if let Some(Value::List(items)) = rec.get("apps") {
                    for it in items {
                        match it {
                            Value::App(a) => apps.push(a.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("system.apps item must be App, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let mut files = BTreeMap::new();
                if let Some(Value::Record(fr)) = rec.get("files") {
                    for (k, v) in self.force_record_to_map(fr)? {
                        files.insert(k, value_to_plain_string(&v));
                    }
                }
                let mut vars = BTreeMap::new();
                if let Some(Value::Record(vr)) = rec.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        vars.insert(k, value_to_plain_string(&v));
                    }
                }
                let mut services = BTreeMap::new();
                if let Some(Value::Record(sr)) = rec.get("services") {
                    for (svc_name, svc_val) in self.force_record_to_map(sr)? {
                        if let Value::Record(svc_rec) = svc_val {
                            let fields = self.force_record_to_map(&svc_rec)?;
                            services.insert(
                                svc_name.clone(),
                                parse_service_spec(&svc_name, &fields, None),
                            );
                        }
                    }
                }
                Ok(Value::System(SystemSpec {
                    hostname,
                    kernel,
                    base,
                    apps,
                    files,
                    vars,
                    services,
                }))
            }
            "map" => {
                let mut it = args.into_iter();
                let func = it.next().unwrap();
                let list = match it.next() {
                    Some(Value::List(items)) => items,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "map expects a list",
                            span,
                        ))
                    }
                };
                let mut out = Vec::with_capacity(list.len());
                for item in list {
                    out.push(self.apply(func.clone(), vec![item], span)?);
                }
                Ok(Value::List(out))
            }
            "len" => match args.into_iter().next() {
                Some(Value::List(l)) => Ok(Value::Int(l.len() as i64)),
                Some(Value::Str(s)) => Ok(Value::Int(s.chars().count() as i64)),
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "len expects a list or string",
                    span,
                )),
            },
            "toString" => match args.into_iter().next() {
                Some(v) => Ok(Value::Str(value_to_plain_string(&v))),
                None => Ok(Value::Str(String::new())),
            },
            other => Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("unknown builtin '{}'", other),
                span,
            )),
        }
    }
}

fn parse_service_spec(
    name: &str,
    fields: &BTreeMap<String, Value>,
    base: Option<&ServiceSpec>,
) -> ServiceSpec {
    let description = fields
        .get("description")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.description.clone()))
        .unwrap_or_else(|| format!("GraftOS service {}", name));
    let exec = fields
        .get("exec")
        .map(|v| match v {
            Value::Cmd(c) => c.rendered.clone(),
            other => value_to_plain_string(other),
        })
        .or_else(|| base.map(|b| b.exec.clone()))
        .unwrap_or_default();
    let restart = fields
        .get("restart")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.restart.clone()))
        .unwrap_or_else(|| "no".to_string());
    let after = match fields.get("after") {
        Some(Value::List(items)) => items.iter().map(value_to_plain_string).collect(),
        _ => base.map(|b| b.after.clone()).unwrap_or_default(),
    };
    let enabled = match fields.get("enabled") {
        Some(Value::Bool(b)) => *b,
        _ => base.map(|b| b.enabled).unwrap_or(true),
    };
    ServiceSpec {
        name: name.to_string(),
        description,
        exec,
        restart,
        after,
        enabled,
    }
}

fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Path(p) => p.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => format!("{}", other),
    }
}

fn insert_nested_expr(
    map: &mut BTreeMap<String, Expr>,
    path: &[String],
    value: Expr,
    span: Span,
) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        map.insert(path[0].clone(), value);
        return;
    }
    let sub_field = RecordField {
        path: path[1..].to_vec(),
        value,
        span,
    };
    if let Some(existing) = map.get_mut(&path[0]) {
        if let ExprKind::Record(fields) = &mut existing.kind {
            fields.push(sub_field);
            return;
        }
    }
    map.insert(
        path[0].clone(),
        Expr::new(ExprKind::Record(vec![sub_field]), span),
    );
}
