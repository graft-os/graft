use crate::lang::ast::*;
use crate::lang::parser::Parser;
use crate::lang::span::{suggest_similar, Diagnostic, DiagnosticKind, Span};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Static ABI domain tag carried at the type level (`Pkg<Domain>`, `Env<Domain>`).
/// Prevents silently mixing incompatible libc/ABI ecosystems (e.g., Alpine musl + Debian glibc)
/// in the same virtual FHS environment!
///
/// `repos` lists extra upstream repositories layered onto the provider (third-party apt
/// repositories, Arch-derivative pacman repositories, ...). They change *which packages exist*,
/// not the ABI, so they are deliberately ignored by equality/hashing: `compose` of a package from
/// `registry.debian { repos = [docker] }` and one from plain `registry.debian {}` is well-typed and
/// the resulting environment resolves against the union of both repository sets.
#[derive(Debug, Clone, Default)]
pub struct AbiDomain {
    pub provider: String,
    pub release: String,
    pub arch: String,
    /// Behind an `Arc` so the (very common) repo-less domain stays one pointer wide: `Type`
    /// embeds `AbiDomain`, and its size directly drives the type checker's recursion depth budget.
    pub repos: std::sync::Arc<Vec<RepoSource>>,
}

/// An extra upstream repository attached to a registry import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RepoSource {
    /// Short identifier, used in cache file names and diagnostics (`docker`, `chaotic-aur`).
    pub name: String,
    /// Base URL. apt: the repository root (`https://download.docker.com/linux/debian`).
    /// pacman: a server template where `$repo` and `$arch` are substituted, like `pacman.conf`.
    pub url: String,
    /// apt only: distribution suite (`trixie`, `noble`, `stable`).
    pub suite: String,
    /// apt only: components (`main`, `stable`, ...). Empty means `["main"]`.
    pub components: Vec<String>,
    /// apt / RPM-MD only: absolute path of the OpenPGP key (`.asc` armored or binary `.gpg`)
    /// that signs this repository's `InRelease` (apt) or `repodata/repomd.xml.asc` (Fedora,
    /// openSUSE). When set, a bad or missing signature is fatal.
    pub key: Option<String>,
}

impl AbiDomain {
    pub fn new(
        provider: impl Into<String>,
        release: impl Into<String>,
        arch: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into(),
            release: release.into(),
            arch: arch.into(),
            repos: Default::default(),
        }
    }

    /// Adds every repository of `other` that this domain does not list yet.
    pub fn merge_repos(&mut self, other: &AbiDomain) {
        for r in other.repos.iter() {
            if !self.repos.contains(r) {
                std::sync::Arc::make_mut(&mut self.repos).push(r.clone());
            }
        }
    }

    /// Identity of the *package universe* (ABI domain + extra repositories), for index caches.
    pub fn index_key(&self) -> String {
        if self.repos.is_empty() {
            return self.to_string();
        }
        let mut names: Vec<String> = self
            .repos
            .iter()
            .map(|r| {
                format!(
                    "{}={}|{}|{}",
                    r.name,
                    r.url,
                    r.suite,
                    r.components.join(",")
                )
            })
            .collect();
        names.sort();
        format!("{}+{}", self, names.join("+"))
    }
}

impl PartialEq for AbiDomain {
    fn eq(&self, other: &Self) -> bool {
        self.provider == other.provider && self.release == other.release && self.arch == other.arch
    }
}

impl Eq for AbiDomain {}

impl std::hash::Hash for AbiDomain {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.provider.hash(state);
        self.release.hash(state);
        self.arch.hash(state);
    }
}

impl fmt::Display for AbiDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.provider, self.release, self.arch)
    }
}

/// Registry providers graft knows how to load.
pub const SUPPORTED_PROVIDERS: &[&str] = &[
    "debian", "ubuntu", "arch", "cachyos", "alpine", "fedora", "opensuse", "void", "nix",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Int,
    Bool,
    Str,
    Path,
    Cmd,
    App,
    Shell,
    Build,
    System,
    Home,
    /// Package belonging to a specific ABI domain (`Pkg<alpine:3.21:x86_64>`)
    Pkg(AbiDomain),
    /// Composed FHS environment belonging to a specific ABI domain (`Env<alpine:3.21:x86_64>`)
    Env(AbiDomain),
    /// Lazy registry package set producing `Pkg<Domain>` on field access
    Registry(AbiDomain),
    List(Box<Type>),
    Record {
        fields: BTreeMap<String, Type>,
        open: bool,
    },
    Fn(Vec<Type>, Box<Type>),
    /// Polymorphic / inferred placeholder
    Any,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::Int => write!(f, "Int"),
            Type::Bool => write!(f, "Bool"),
            Type::Str => write!(f, "String"),
            Type::Path => write!(f, "Path"),
            Type::Cmd => write!(f, "Cmd"),
            Type::App => write!(f, "App"),
            Type::Shell => write!(f, "Shell"),
            Type::Build => write!(f, "Build"),
            Type::System => write!(f, "System"),
            Type::Home => write!(f, "Home"),
            Type::Pkg(d) => write!(f, "Pkg<{}>", d),
            Type::Env(d) => write!(f, "Env<{}>", d),
            Type::Registry(d) => write!(f, "Registry<{}>", d),
            Type::List(inner) => write!(f, "List<{}>", inner),
            Type::Record { fields, open } => {
                write!(f, "{{ ")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}: {}", k, v)?;
                }
                if *open {
                    if !fields.is_empty() {
                        write!(f, ", ")?;
                    }
                    write!(f, "..")?;
                }
                write!(f, " }}")
            }
            Type::Fn(params, ret) => {
                write!(f, "fn(")?;
                for (i, p) in params.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}", p)?;
                }
                write!(f, ") -> {}", ret)
            }
            Type::Any => write!(f, "Any"),
        }
    }
}

pub struct TypeChecker {
    env: BTreeMap<String, Type>,
    /// Named lambdas in scope, re-checked at each call site with the concrete argument
    /// types of unannotated parameters (catches `f "s"` for `f = \a -> a + 1` statically).
    lambdas: BTreeMap<String, std::rc::Rc<LambdaDef>>,
    specialize_depth: usize,
    /// (lambda definition address, argument types) -> specialized result type. The entry owns
    /// the definition so its address can never be reused by another lambda.
    specialize_cache: std::collections::HashMap<(usize, String), (std::rc::Rc<LambdaDef>, Type)>,
    base_dir: Option<PathBuf>,
    loading: Vec<PathBuf>,
}

/// A lambda bound to a name, with the scope it was defined in.
#[derive(Debug)]
struct LambdaDef {
    params: Vec<(String, Option<crate::lang::ast::TypeExpr>)>,
    body: Expr,
    env: BTreeMap<String, Type>,
    lambdas: BTreeMap<String, std::rc::Rc<LambdaDef>>,
}

const MAX_SPECIALIZE_DEPTH: usize = 12;

impl Default for TypeChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl TypeChecker {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::with_base_dir(None)
    }

    pub fn with_base_dir(base_dir: Option<PathBuf>) -> Self {
        let mut env = BTreeMap::new();
        // Built-in functions (special-cased in check_call for polymorphism)
        env.insert("compose".to_string(), Type::Any);
        env.insert("isolate".to_string(), Type::Any);
        env.insert("sandbox".to_string(), Type::Any);
        env.insert("shell".to_string(), Type::Any);
        env.insert("build".to_string(), Type::Any);
        env.insert("pkgbuild".to_string(), Type::Any);
        env.insert("archive".to_string(), Type::Any);
        env.insert("github".to_string(), Type::Any);
        env.insert("system".to_string(), Type::Any);
        env.insert("hostArch".to_string(), Type::Str);
        env.insert("home".to_string(), Type::Any);
        env.insert("map".to_string(), Type::Any);
        env.insert("filter".to_string(), Type::Any);
        env.insert("any".to_string(), Type::Any);
        env.insert("all".to_string(), Type::Any);
        env.insert("values".to_string(), Type::Any);
        env.insert("fromEntries".to_string(), Type::Any);
        env.insert("mapValues".to_string(), Type::Any);
        env.insert("contains".to_string(), Type::Any);
        env.insert("len".to_string(), Type::Any);
        env.insert("keys".to_string(), Type::Any);
        env.insert("unique".to_string(), Type::Any);
        env.insert("flatten".to_string(), Type::Any);
        for poly in [
            "foldl",
            "optionals",
            "has",
            "getOr",
            "sort",
            "reverse",
            "head",
            "tail",
        ] {
            env.insert(poly.to_string(), Type::Any);
        }
        env.insert(
            "range".to_string(),
            Type::Fn(
                vec![Type::Int, Type::Int],
                Box::new(Type::List(Box::new(Type::Int))),
            ),
        );
        for case in ["upper", "lower"] {
            env.insert(
                case.to_string(),
                Type::Fn(vec![Type::Str], Box::new(Type::Str)),
            );
        }
        env.insert(
            "assert".to_string(),
            Type::Fn(vec![Type::Bool, Type::Str], Box::new(Type::Bool)),
        );
        env.insert(
            "toString".to_string(),
            Type::Fn(vec![Type::Any], Box::new(Type::Str)),
        );
        env.insert(
            "split".to_string(),
            Type::Fn(
                vec![Type::Str, Type::Str],
                Box::new(Type::List(Box::new(Type::Str))),
            ),
        );
        env.insert(
            "join".to_string(),
            Type::Fn(
                vec![Type::Str, Type::List(Box::new(Type::Str))],
                Box::new(Type::Str),
            ),
        );
        env.insert(
            "replace".to_string(),
            Type::Fn(vec![Type::Str, Type::Str, Type::Str], Box::new(Type::Str)),
        );
        env.insert(
            "trim".to_string(),
            Type::Fn(vec![Type::Str], Box::new(Type::Str)),
        );
        env.insert(
            "startsWith".to_string(),
            Type::Fn(vec![Type::Str, Type::Str], Box::new(Type::Bool)),
        );
        env.insert(
            "endsWith".to_string(),
            Type::Fn(vec![Type::Str, Type::Str], Box::new(Type::Bool)),
        );
        Self {
            env,
            lambdas: BTreeMap::new(),
            specialize_depth: 0,
            specialize_cache: std::collections::HashMap::new(),
            base_dir,
            loading: Vec::new(),
        }
    }

    /// Remember `name = <lambda>` so calls can be specialized; any other binding shadows it.
    fn bind_lambda(&mut self, name: &str, value: &Expr) {
        if let ExprKind::Lambda { params, body } = &value.kind {
            let def = LambdaDef {
                params: params.clone(),
                body: (**body).clone(),
                env: self.env.clone(),
                lambdas: self.lambdas.clone(),
            };
            self.lambdas.insert(name.to_string(), std::rc::Rc::new(def));
        } else {
            self.lambdas.remove(name);
        }
    }

    /// Re-check a named lambda's body with the concrete types of the call's arguments.
    /// Returns `Ok(None)` when specialization adds nothing (no unannotated, typed args).
    fn specialize_call(
        &mut self,
        name: &str,
        arg_tys: &[Type],
        span: Span,
    ) -> Result<Option<Type>, Diagnostic> {
        let Some(def) = self.lambdas.get(name).cloned() else {
            return Ok(None);
        };
        self.specialize_def(def, name, arg_tys, span)
    }

    /// Specializes a function-valued argument: a named lambda or an inline `\x -> ...`.
    fn specialize_fn_arg(
        &mut self,
        fexpr: &Expr,
        arg_tys: &[Type],
        span: Span,
    ) -> Result<Option<Type>, Diagnostic> {
        match &fexpr.kind {
            ExprKind::Var(name) => self.specialize_call(name, arg_tys, span),
            ExprKind::Lambda { params, body } => {
                if expr_uses_self(body) {
                    return Ok(None);
                }
                let def = std::rc::Rc::new(LambdaDef {
                    params: params.clone(),
                    body: (**body).clone(),
                    env: self.env.clone(),
                    lambdas: self.lambdas.clone(),
                });
                self.specialize_def(def, "<lambda>", arg_tys, span)
            }
            _ => Ok(None),
        }
    }

    fn specialize_def(
        &mut self,
        def: std::rc::Rc<LambdaDef>,
        name: &str,
        arg_tys: &[Type],
        span: Span,
    ) -> Result<Option<Type>, Diagnostic> {
        if def.params.len() != arg_tys.len()
            || self.specialize_depth >= MAX_SPECIALIZE_DEPTH
            || !def
                .params
                .iter()
                .zip(arg_tys)
                .any(|((_, annot), at)| annot.is_none() && !matches!(at, Type::Any))
        {
            return Ok(None);
        }
        // A named lambda's scope is fixed at definition, so the result only depends on the
        // argument types: memoize to keep mutually calling helpers from blowing up.
        let key = (
            std::rc::Rc::as_ptr(&def) as usize,
            arg_tys
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some((_, t)) = self.specialize_cache.get(&key) {
            return Ok(Some(t.clone()));
        }
        let keep_alive = def.clone();
        let saved_env = std::mem::replace(&mut self.env, def.env.clone());
        let saved_lambdas = std::mem::replace(&mut self.lambdas, def.lambdas.clone());
        self.specialize_depth += 1;
        let mut result = Ok(());
        for ((pname, annot), at) in def.params.iter().zip(arg_tys) {
            let pt = match annot {
                Some(a) => match self.resolve_type_expr(a) {
                    Ok(t) => t,
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                },
                None => at.clone(),
            };
            self.env.insert(pname.clone(), pt);
            self.lambdas.remove(pname);
        }
        let ret = result.and_then(|_| self.check_expr(&def.body, None, None));
        self.specialize_depth -= 1;
        self.env = saved_env;
        self.lambdas = saved_lambdas;
        match ret {
            Ok(t) => {
                self.specialize_cache.insert(key, (keep_alive, t.clone()));
                Ok(Some(t))
            }
            Err(d) => {
                let sig = arg_tys
                    .iter()
                    .map(|t| t.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                // Report at the call site: that is where the offending argument was written.
                let (what, whose) = if name == "<lambda>" {
                    ("lambda applied to".to_string(), "this lambda".to_string())
                } else {
                    (
                        format!("calling '{}' with", name),
                        format!("the body of '{}'", name),
                    )
                };
                let mut diag =
                    Diagnostic::new(d.kind, format!("{} ({}): {}", what, sig, d.message), span);
                diag.help = Some(match d.help {
                    Some(h) => h,
                    None => format!(
                        "{} does not accept these argument types; annotate its parameters (e.g. `\\x: Int -> ...`) to document the expected types",
                        whose
                    ),
                });
                Err(diag)
            }
        }
    }

    pub fn check_program(
        &mut self,
        program: &Program,
    ) -> Result<BTreeMap<String, Type>, Diagnostic> {
        let mut exported = BTreeMap::new();
        for item in &program.items {
            self.check_item(item, &mut exported)?;
        }
        Ok(exported)
    }

    /// Checks every top-level item, collecting all diagnostics instead of stopping at the
    /// first. A binding that fails to check is treated as `Any` so later items do not
    /// cascade into spurious "undefined variable" errors.
    pub fn check_program_all(
        &mut self,
        program: &Program,
    ) -> (BTreeMap<String, Type>, Vec<Diagnostic>) {
        let mut exported = BTreeMap::new();
        let mut diags = Vec::new();
        for item in &program.items {
            if let Err(d) = self.check_item(item, &mut exported) {
                diags.push(d);
                let name = match item {
                    Item::Let { name, .. } => Some(name),
                    Item::ImportRegistry { alias, .. } | Item::ImportFile { alias, .. } => {
                        Some(alias)
                    }
                    Item::Expr(_) => None,
                };
                if let Some(n) = name {
                    self.lambdas.remove(n);
                    self.env.insert(n.clone(), Type::Any);
                    exported.insert(n.clone(), Type::Any);
                }
            }
        }
        (exported, diags)
    }

    fn check_item(
        &mut self,
        item: &Item,
        exported: &mut BTreeMap<String, Type>,
    ) -> Result<(), Diagnostic> {
        {
            match item {
                Item::ImportRegistry {
                    alias,
                    provider,
                    config,
                    span,
                } => {
                    let domain = self.extract_domain(provider, config, *span)?;
                    let ty = Type::Registry(domain);
                    self.lambdas.remove(alias);
                    self.env.insert(alias.clone(), ty.clone());
                    exported.insert(alias.clone(), ty);
                }
                Item::ImportFile { alias, path, span } => {
                    let mod_path = resolve_import_path(self.base_dir.as_deref(), path);
                    let canon = fs::canonicalize(&mod_path).unwrap_or_else(|_| mod_path.clone());
                    if self.loading.contains(&canon) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("cyclic module import detected: '{}'", path),
                            *span,
                        ));
                    }
                    let src = fs::read_to_string(&mod_path).map_err(|e| {
                        Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("failed importing module '{}': {}", mod_path.display(), e),
                            *span,
                        )
                    })?;
                    let sub_prog = Parser::parse_source(&src).map_err(|d| {
                        Diagnostic::new(
                            d.kind,
                            format!("in imported module '{}': {}", path, d.message),
                            *span,
                        )
                    })?;
                    let mut sub =
                        TypeChecker::with_base_dir(mod_path.parent().map(Path::to_path_buf));
                    sub.loading = self.loading.clone();
                    sub.loading.push(canon);
                    let sub_types = sub.check_program(&sub_prog).map_err(|d| {
                        Diagnostic::new(
                            d.kind,
                            format!("in imported module '{}': {}", path, d.message),
                            *span,
                        )
                    })?;
                    let ty = Type::Record {
                        fields: sub_types,
                        open: false,
                    };
                    self.lambdas.remove(alias);
                    self.env.insert(alias.clone(), ty.clone());
                    exported.insert(alias.clone(), ty);
                }
                Item::Let {
                    name,
                    ty,
                    value,
                    span,
                } => {
                    let mut inferred = self.check_expr(value, None, None)?;
                    if let Some(annot) = ty {
                        let expected = self.resolve_type_expr(annot)?;
                        inferred = self.check_against_fn_annotation(value, inferred, &expected)?;
                        if !is_assignable(&inferred, &expected) {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!(
                                    "binding '{}' has type {}, but annotation expects {}",
                                    name, inferred, expected
                                ),
                                *span,
                            ));
                        }
                    }
                    self.bind_lambda(name, value);
                    self.env.insert(name.clone(), inferred.clone());
                    exported.insert(name.clone(), inferred);
                }
                Item::Expr(expr) => {
                    let t = self.check_expr(expr, None, None)?;
                    exported.insert("_".to_string(), t);
                }
            }
        }
        Ok(())
    }

    /// `let f: fn(Int, Int) -> Int = \\a, b -> ...`: re-check an unannotated lambda's body
    /// with the annotated parameter types, so the body is verified (and the binding gets the
    /// declared type) instead of comparing `fn(Any, Any) -> ...` against the annotation.
    fn check_against_fn_annotation(
        &mut self,
        value: &Expr,
        inferred: Type,
        expected: &Type,
    ) -> Result<Type, Diagnostic> {
        if let (
            Type::Fn(params, _),
            ExprKind::Lambda {
                params: lparams, ..
            },
        ) = (expected, &value.kind)
        {
            if params.len() == lparams.len() {
                if let Some(ret) = self.specialize_fn_arg(value, params, value.span)? {
                    return Ok(Type::Fn(params.clone(), Box::new(ret)));
                }
            }
        }
        Ok(inferred)
    }

    fn extract_domain(
        &mut self,
        provider: &str,
        config: &Expr,
        span: Span,
    ) -> Result<AbiDomain, Diagnostic> {
        if !SUPPORTED_PROVIDERS.contains(&provider) {
            let mut d = Diagnostic::new(
                DiagnosticKind::TypeError,
                format!(
                    "unknown registry provider 'registry.{}' (supported: {})",
                    provider,
                    SUPPORTED_PROVIDERS.join(", ")
                ),
                span,
            );
            if let Some(s) =
                suggest_similar(provider, SUPPORTED_PROVIDERS.iter().copied(), 2).first()
            {
                d = d.with_help(format!("did you mean `registry.{}`?", s));
            }
            return Err(d);
        }
        let mut release = default_release_for_provider(provider).to_string();
        let mut arch = default_arch().to_string();
        if let ExprKind::Record(fields) = &config.kind {
            for f in fields {
                let _ = self.check_expr(&f.value, None, None)?;
                if f.path.len() == 1 {
                    if let ExprKind::Str(parts) = &f.value.kind {
                        if parts.len() == 1 {
                            if let StringPart::Literal(s) = &parts[0] {
                                match f.path[0].as_str() {
                                    "release" | "snapshot" => release = s.clone(),
                                    "arch" => arch = s.clone(),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            Ok(AbiDomain {
                provider: provider.to_string(),
                release,
                arch,
                repos: Default::default(),
            })
        } else {
            Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                "registry import configuration must be a record",
                span,
            ))
        }
    }

    fn resolve_type_expr(&self, t: &TypeExpr) -> Result<Type, Diagnostic> {
        match &t.kind {
            TypeExprKind::Named(n) => match n.as_str() {
                "Int" => Ok(Type::Int),
                "Bool" => Ok(Type::Bool),
                "String" => Ok(Type::Str),
                "Path" => Ok(Type::Path),
                "Cmd" => Ok(Type::Cmd),
                "App" => Ok(Type::App),
                "Shell" => Ok(Type::Shell),
                "Build" => Ok(Type::Build),
                "System" => Ok(Type::System),
                "Home" => Ok(Type::Home),
                "Any" => Ok(Type::Any),
                other => Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("unknown type '{}'", other),
                    t.span,
                )),
            },
            TypeExprKind::List(inner) => Ok(Type::List(Box::new(self.resolve_type_expr(inner)?))),
            TypeExprKind::Record { fields, open } => {
                let mut map = BTreeMap::new();
                for (k, v) in fields {
                    map.insert(k.clone(), self.resolve_type_expr(v)?);
                }
                Ok(Type::Record {
                    fields: map,
                    open: *open,
                })
            }
            TypeExprKind::Fn(params, ret) => {
                let mut ps = Vec::new();
                for p in params {
                    ps.push(self.resolve_type_expr(p)?);
                }
                Ok(Type::Fn(ps, Box::new(self.resolve_type_expr(ret)?)))
            }
            TypeExprKind::App(name, _args) => match name.as_str() {
                "Pkg" | "Env" => Ok(Type::Any),
                other => Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("unknown parameterized type '{}'", other),
                    t.span,
                )),
            },
        }
    }

    fn check_expr(
        &mut self,
        expr: &Expr,
        self_ty: Option<&Type>,
        super_ty: Option<&Type>,
    ) -> Result<Type, Diagnostic> {
        match &expr.kind {
            ExprKind::Int(_) => Ok(Type::Int),
            ExprKind::Bool(_) => Ok(Type::Bool),
            ExprKind::Path(_) => Ok(Type::Path),
            ExprKind::Str(parts) => {
                for p in parts {
                    if let StringPart::Interp(e) = p {
                        let t = self.check_expr(e, self_ty, super_ty)?;
                        if !matches!(
                            t,
                            Type::Str
                                | Type::Int
                                | Type::Bool
                                | Type::Path
                                | Type::Pkg(_)
                                | Type::Build
                                | Type::Any
                        ) {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("cannot interpolate {} into a plain String", t),
                                e.span,
                            )
                            .with_help(
                                "Use `cmd \"...\"` for command templates that reference packages or environments",
                            ));
                        }
                    }
                }
                Ok(Type::Str)
            }
            ExprKind::Cmd(parts) => {
                for p in parts {
                    if let StringPart::Interp(e) = p {
                        let t = self.check_expr(e, self_ty, super_ty)?;
                        if !matches!(
                            t,
                            Type::Str
                                | Type::Int
                                | Type::Path
                                | Type::Pkg(_)
                                | Type::Env(_)
                                | Type::App
                                | Type::Build
                                | Type::Any
                        ) {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("cannot interpolate {} into a cmd template", t),
                                e.span,
                            ));
                        }
                    }
                }
                Ok(Type::Cmd)
            }
            ExprKind::Var(name) => self.env.get(name).cloned().ok_or_else(|| {
                let mut diag = Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("undefined variable '{}'", name),
                    expr.span,
                );
                let hints = suggest_similar(name, self.env.keys().map(String::as_str), 2);
                if !hints.is_empty() {
                    diag = diag.with_help(format!("did you mean '{}'?", hints.join("' or '")));
                }
                diag
            }),
            ExprKind::SelfRef => Ok(self_ty.cloned().unwrap_or(Type::Record {
                fields: BTreeMap::new(),
                open: true,
            })),
            ExprKind::SuperRef => Ok(super_ty.cloned().unwrap_or(Type::Record {
                fields: BTreeMap::new(),
                open: true,
            })),
            ExprKind::List(items) => {
                if items.is_empty() {
                    return Ok(Type::List(Box::new(Type::Any)));
                }
                let first_ty = self.check_expr(&items[0], self_ty, super_ty)?;
                let mut acc = first_ty;
                for item in &items[1..] {
                    let t = self.check_expr(item, self_ty, super_ty)?;
                    acc = unify_list_elem(&acc, &t, item.span)?;
                }
                Ok(Type::List(Box::new(acc)))
            }
            ExprKind::Record(fields) => {
                // Two-pass inference: infer concrete types for sibling fields without `self` first
                // so `self.field` references get accurate static types (not just `Any`).
                let mut map = BTreeMap::new();
                for f in fields {
                    if f.path.len() == 1 {
                        map.insert(f.path[0].clone(), Type::Any);
                    }
                }
                let mut known = map.clone();
                for f in fields {
                    if !expr_uses_self(&f.value) {
                        let fty = self.check_expr(&f.value, None, super_ty)?;
                        insert_nested_type(&mut known, &f.path, fty);
                    }
                }
                let preliminary = Type::Record {
                    fields: known.clone(),
                    open: true,
                };
                for f in fields {
                    let fty = if expr_uses_self(&f.value) {
                        self.check_expr(&f.value, Some(&preliminary), super_ty)?
                    } else if f.path.len() == 1 {
                        known.get(&f.path[0]).cloned().unwrap_or(Type::Any)
                    } else {
                        self.check_expr(&f.value, Some(&preliminary), super_ty)?
                    };
                    insert_nested_type(&mut map, &f.path, fty);
                }
                Ok(Type::Record {
                    fields: map,
                    open: false,
                })
            }
            ExprKind::FieldAccess { target, field } => {
                let tty = self.check_expr(target, self_ty, super_ty)?;
                match tty {
                    Type::Registry(domain) => Ok(Type::Pkg(domain)),
                    Type::Record { fields, open } => {
                        if let Some(ft) = fields.get(field) {
                            Ok(ft.clone())
                        } else if open {
                            Ok(Type::Any)
                        } else {
                            let mut diag = Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("record has no field '{}'", field),
                                expr.span,
                            );
                            let hints =
                                suggest_similar(field, fields.keys().map(String::as_str), 2);
                            if !hints.is_empty() {
                                diag = diag
                                    .with_help(format!("did you mean '{}'?", hints.join("' or '")));
                            }
                            Err(diag)
                        }
                    }
                    Type::Any => Ok(Type::Any),
                    other => Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("cannot access field '{}' on value of type {}", field, other),
                        expr.span,
                    )),
                }
            }
            ExprKind::ProjectList { target, fields } => {
                let tty = self.check_expr(target, self_ty, super_ty)?;
                match tty {
                    Type::Registry(domain) => Ok(Type::List(Box::new(Type::Pkg(domain)))),
                    Type::Record {
                        fields: rfields,
                        open,
                    } => {
                        let mut acc: Option<Type> = None;
                        for f in fields {
                            let ft = match rfields.get(f) {
                                Some(t) => t.clone(),
                                None if open => Type::Any,
                                None => {
                                    let mut diag = Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!("record has no field '{}'", f),
                                        expr.span,
                                    );
                                    let hints =
                                        suggest_similar(f, rfields.keys().map(String::as_str), 2);
                                    if !hints.is_empty() {
                                        diag = diag.with_help(format!(
                                            "did you mean '{}'?",
                                            hints.join("' or '")
                                        ));
                                    }
                                    return Err(diag);
                                }
                            };
                            acc = Some(match acc {
                                None => ft,
                                Some(prev) => unify_list_elem(&prev, &ft, expr.span)?,
                            });
                        }
                        Ok(Type::List(Box::new(acc.unwrap_or(Type::Any))))
                    }
                    Type::Any => Ok(Type::List(Box::new(Type::Any))),
                    other => Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("cannot project fields from type {}", other),
                        expr.span,
                    )),
                }
            }
            ExprKind::Lambda { params, body } => {
                let saved = self.env.clone();
                let saved_lambdas = self.lambdas.clone();
                let mut ptypes = Vec::new();
                for (name, annot) in params {
                    let pt = match annot {
                        Some(a) => self.resolve_type_expr(a)?,
                        None => Type::Any,
                    };
                    self.env.insert(name.clone(), pt.clone());
                    self.lambdas.remove(name);
                    ptypes.push(pt);
                }
                let ret = self.check_expr(body, self_ty, super_ty);
                self.env = saved;
                self.lambdas = saved_lambdas;
                let ret = ret?;
                Ok(Type::Fn(ptypes, Box::new(ret)))
            }
            ExprKind::Let {
                name,
                ty,
                value,
                body,
            } => {
                let mut vty = self.check_expr(value, self_ty, super_ty)?;
                if let Some(annot) = ty {
                    let expected = self.resolve_type_expr(annot)?;
                    vty = self.check_against_fn_annotation(value, vty, &expected)?;
                    if !is_assignable(&vty, &expected) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "let binding '{}' has type {}, expected {}",
                                name, vty, expected
                            ),
                            value.span,
                        ));
                    }
                }
                let saved_lambdas = self.lambdas.clone();
                self.bind_lambda(name, value);
                let saved = self.env.insert(name.clone(), vty);
                let res = self.check_expr(body, self_ty, super_ty);
                self.lambdas = saved_lambdas;
                match saved {
                    Some(prev) => {
                        self.env.insert(name.clone(), prev);
                    }
                    None => {
                        self.env.remove(name);
                    }
                }
                res
            }
            ExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let ct = self.check_expr(cond, self_ty, super_ty)?;
                if !matches!(ct, Type::Bool | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("if condition must be Bool, found {}", ct),
                        cond.span,
                    ));
                }
                let tt = self.check_expr(then_branch, self_ty, super_ty)?;
                let et = self.check_expr(else_branch, self_ty, super_ty)?;
                if is_assignable(&tt, &et) {
                    Ok(et)
                } else if is_assignable(&et, &tt) {
                    Ok(tt)
                } else {
                    Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("if branches have incompatible types: {} vs {}", tt, et),
                        expr.span,
                    ))
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                let st = self.check_expr(scrutinee, self_ty, super_ty)?;
                if arms.is_empty() {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        "match expression must have at least one arm",
                        expr.span,
                    ));
                }
                let mut res_ty: Option<Type> = None;
                for arm in arms {
                    let saved = self.env.clone();
                    let saved_lambdas = self.lambdas.clone();
                    match &arm.pat {
                        Pattern::Int(_) if !matches!(st, Type::Int | Type::Any) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("integer pattern cannot match scrutinee of type {}", st),
                                arm.span,
                            ));
                        }
                        Pattern::Bool(_) if !matches!(st, Type::Bool | Type::Any) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("boolean pattern cannot match scrutinee of type {}", st),
                                arm.span,
                            ));
                        }
                        Pattern::Str(_) if !matches!(st, Type::Str | Type::Any) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("string pattern cannot match scrutinee of type {}", st),
                                arm.span,
                            ));
                        }
                        Pattern::Var(name) => {
                            self.env.insert(name.clone(), st.clone());
                            self.lambdas.remove(name);
                        }
                        _ => {}
                    }
                    let arm_ty = self.check_expr(&arm.body, self_ty, super_ty);
                    self.env = saved;
                    self.lambdas = saved_lambdas;
                    let arm_ty = arm_ty?;
                    res_ty = Some(match res_ty {
                        None => arm_ty,
                        Some(prev) => {
                            if is_assignable(&arm_ty, &prev) {
                                prev
                            } else if is_assignable(&prev, &arm_ty) {
                                arm_ty
                            } else {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "match arm has incompatible type {} (previous arms have {})",
                                        arm_ty, prev
                                    ),
                                    arm.body.span,
                                ));
                            }
                        }
                    });
                }
                Ok(res_ty.unwrap_or(Type::Any))
            }
            ExprKind::Unary { op, expr: inner } => {
                let t = self.check_expr(inner, self_ty, super_ty)?;
                match op {
                    UnaryOp::Neg => {
                        if matches!(t, Type::Int | Type::Any) {
                            Ok(Type::Int)
                        } else {
                            Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("cannot negate type {}", t),
                                inner.span,
                            ))
                        }
                    }
                    UnaryOp::Not => {
                        if matches!(t, Type::Bool | Type::Any) {
                            Ok(Type::Bool)
                        } else {
                            Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("cannot apply '!' to type {}", t),
                                inner.span,
                            ))
                        }
                    }
                }
            }
            ExprKind::Binary {
                op: BinaryOp::Pipe,
                left,
                right,
            } => self.check_expr(&Expr::pipe_call(left, right, expr.span), self_ty, super_ty),
            ExprKind::Binary { op, left, right } => {
                let lt = self.check_expr(left, self_ty, super_ty)?;
                let rt = if *op == BinaryOp::Merge {
                    self.check_expr(right, Some(&lt), Some(&lt))?
                } else {
                    self.check_expr(right, self_ty, super_ty)?
                };
                match op {
                    BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                        if matches!(lt, Type::Int | Type::Any)
                            && matches!(rt, Type::Int | Type::Any)
                        {
                            Ok(Type::Int)
                        } else {
                            Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("arithmetic operator requires Int, found {} and {}", lt, rt),
                                expr.span,
                            ))
                        }
                    }
                    BinaryOp::Concat => match (&lt, &rt) {
                        (Type::Str, Type::Str) => Ok(Type::Str),
                        (Type::List(a), Type::List(b)) => {
                            let elem = unify_list_elem(a, b, expr.span)?;
                            Ok(Type::List(Box::new(elem)))
                        }
                        (Type::Any, other) | (other, Type::Any) => Ok(other.clone()),
                        _ => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("cannot concatenate {} and {}", lt, rt),
                            expr.span,
                        )),
                    },
                    BinaryOp::Merge => match (&lt, &rt) {
                        (
                            Type::Record {
                                fields: lf,
                                open: lo,
                            },
                            Type::Record {
                                fields: rf,
                                open: ro,
                            },
                        ) => {
                            let mut merged = lf.clone();
                            for (k, v) in rf {
                                let entry = match merged.get(k) {
                                    Some(prev) => merge_types(prev, v),
                                    None => v.clone(),
                                };
                                merged.insert(k.clone(), entry);
                            }
                            Ok(Type::Record {
                                fields: merged,
                                open: *lo || *ro,
                            })
                        }
                        (Type::Env(d1), Type::Env(d2)) if d1 == d2 => Ok(Type::Env(d1.clone())),
                        (Type::Env(d1), Type::Env(d2)) => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "ABI domain mismatch: cannot merge (&) Env<{}> with Env<{}>",
                                d1, d2
                            ),
                            expr.span,
                        )
                        .with_help(format!(
                            "Environments from '{}' and '{}' have incompatible libc/ABI trees. Keep separate ABI domains in `isolate(...)` tools instead.",
                            d1, d2
                        ))),
                        (Type::Shell, Type::Record { .. }) => Ok(Type::Shell),
                        (Type::Build, Type::Record { .. }) => Ok(Type::Build),
                        (Type::System, Type::Record { .. }) => Ok(Type::System),
                        (Type::Home, Type::Record { .. }) => Ok(Type::Home),
                        (Type::Any, _) | (_, Type::Any) => Ok(Type::Any),
                        _ => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("cannot merge (&) {} with {}", lt, rt),
                            expr.span,
                        )),
                    },
                    BinaryOp::Eq | BinaryOp::Neq => Ok(Type::Bool),
                    BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => match (&lt, &rt) {
                        (Type::Int, Type::Int)
                        | (Type::Str, Type::Str)
                        | (Type::Any, Type::Int | Type::Str | Type::Any)
                        | (Type::Int | Type::Str, Type::Any) => Ok(Type::Bool),
                        _ => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("cannot compare {} and {}", lt, rt),
                            expr.span,
                        )),
                    },
                    BinaryOp::Pipe => unreachable!("pipe is desugared above"),
                    BinaryOp::And | BinaryOp::Or => {
                        if matches!(lt, Type::Bool | Type::Any)
                            && matches!(rt, Type::Bool | Type::Any)
                        {
                            Ok(Type::Bool)
                        } else {
                            Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("logical operator requires Bool, found {} and {}", lt, rt),
                                expr.span,
                            ))
                        }
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                self.check_call(callee, args, expr.span, self_ty, super_ty)
            }
        }
    }

    /// Static types for the polymorphic list/record helpers.
    fn check_list_record_builtin(
        &mut self,
        name: &str,
        args: &[Expr],
        span: Span,
        self_ty: Option<&Type>,
        super_ty: Option<&Type>,
    ) -> Result<Type, Diagnostic> {
        let (arity, usage) = match name {
            "sort" | "reverse" | "head" | "tail" => (1, "(list)"),
            "optionals" => (2, "(cond: Bool, list)"),
            "has" => (2, "(record, \"field\")"),
            "getOr" => (3, "(record, \"field\", default)"),
            _ => (3, "(fn(acc, x), init, list)"),
        };
        if args.len() != arity {
            return Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                format!("{} expects {} argument(s): {}", name, arity, usage),
                span,
            ));
        }
        let mut tys = Vec::with_capacity(args.len());
        for a in args {
            tys.push(self.check_expr(a, self_ty, super_ty)?);
        }
        let list_elem = |t: &Type, idx: usize| -> Result<Type, Diagnostic> {
            match t {
                Type::List(e) => Ok((**e).clone()),
                Type::Any => Ok(Type::Any),
                other => Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{} expects a List, found {}", name, other),
                    args[idx].span,
                )),
            }
        };
        let expect_record_and_key = |tys: &[Type]| -> Result<(), Diagnostic> {
            if !matches!(tys[0], Type::Record { .. } | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{} expects a Record, found {}", name, tys[0]),
                    args[0].span,
                ));
            }
            if !matches!(tys[1], Type::Str | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{} expects a String field name, found {}", name, tys[1]),
                    args[1].span,
                ));
            }
            Ok(())
        };
        match name {
            "sort" => {
                let elem = list_elem(&tys[0], 0)?;
                if !matches!(elem, Type::Int | Type::Str | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!(
                            "sort expects List<Int> or List<String>, found List<{}>",
                            elem
                        ),
                        args[0].span,
                    ));
                }
                Ok(Type::List(Box::new(elem)))
            }
            "reverse" | "tail" => Ok(Type::List(Box::new(list_elem(&tys[0], 0)?))),
            "head" => list_elem(&tys[0], 0),
            "optionals" => {
                if !matches!(tys[0], Type::Bool | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("optionals condition must be Bool, found {}", tys[0]),
                        args[0].span,
                    ));
                }
                Ok(Type::List(Box::new(list_elem(&tys[1], 1)?)))
            }
            "has" => {
                expect_record_and_key(&tys)?;
                Ok(Type::Bool)
            }
            "getOr" => {
                expect_record_and_key(&tys)?;
                // A literal key that the (closed or open) record type declares: use its type.
                if let (Type::Record { fields, .. }, ExprKind::Str(parts)) =
                    (&tys[0], &args[1].kind)
                {
                    if let [StringPart::Literal(key)] = parts.as_slice() {
                        if let Some(ft) = fields.get(key) {
                            if !is_assignable(&tys[2], ft) && !matches!(tys[2], Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "getOr default has type {}, but field '{}' is {}",
                                        tys[2], key, ft
                                    ),
                                    args[2].span,
                                ));
                            }
                            return Ok(ft.clone());
                        }
                    }
                }
                Ok(tys[2].clone())
            }
            _ => {
                // foldl
                let elem = list_elem(&tys[2], 2)?;
                match &tys[0] {
                    Type::Fn(params, ret) => {
                        if params.len() != 2 {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!(
                                    "foldl function must take 2 parameters (acc, x), found {}",
                                    params.len()
                                ),
                                args[0].span,
                            ));
                        }
                        if let Some(t) =
                            self.specialize_fn_arg(&args[0], &[tys[1].clone(), elem], args[0].span)?
                        {
                            return Ok(t);
                        }
                        Ok(if matches!(**ret, Type::Any) {
                            tys[1].clone()
                        } else {
                            (**ret).clone()
                        })
                    }
                    Type::Any => Ok(tys[1].clone()),
                    other => Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!(
                            "foldl expects a function as first argument, found {}",
                            other
                        ),
                        args[0].span,
                    )),
                }
            }
        }
    }

    fn check_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        span: Span,
        self_ty: Option<&Type>,
        super_ty: Option<&Type>,
    ) -> Result<Type, Diagnostic> {
        // Built-in domain-aware primitives!
        if let ExprKind::Var(name) = &callee.kind {
            match name.as_str() {
                "compose" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "compose expects 1 argument: List<Pkg<Domain>>",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::List(inner) => match *inner {
                            Type::Pkg(domain) => Ok(Type::Env(domain)),
                            Type::Any => Ok(Type::Env(AbiDomain {
                                provider: "any".into(),
                                release: "any".into(),
                                arch: default_arch().into(),
                                repos: Default::default(),
                            })),
                            other => Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("compose expects List<Pkg<Domain>>, found List<{}>", other),
                                args[0].span,
                            )),
                        },
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("compose expects a list of packages, found {}", other),
                            args[0].span,
                        )),
                    };
                }
                "isolate" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "isolate expects 1 argument: Pkg<Domain> or Env<Domain>",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::Pkg(_) | Type::Env(_) | Type::Any => Ok(Type::App),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "isolate expects Pkg<Domain> or Env<Domain>, found {}",
                                other
                            ),
                            args[0].span,
                        )),
                    };
                }
                "sandbox" => {
                    let check_sandbox_opts = |fields: &BTreeMap<String, Type>,
                                              opt_span: Span|
                     -> Result<(), Diagnostic> {
                        if let Some(gpu_ty) = fields.get("gpu") {
                            if !matches!(gpu_ty, Type::Bool | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("sandbox.gpu must be Bool, found {}", gpu_ty),
                                    opt_span,
                                ));
                            }
                        }
                        if let Some(hs_ty) = fields.get("host_shell") {
                            if !matches!(hs_ty, Type::Bool | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("sandbox.host_shell must be Bool, found {}", hs_ty),
                                    opt_span,
                                ));
                            }
                        }
                        if let Some(args_ty) = fields.get("host_shell_args") {
                            match args_ty {
                                Type::List(inner) if matches!(**inner, Type::Str | Type::Any) => {}
                                Type::Any => {}
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "sandbox.host_shell_args must be List<String>, found {}",
                                            other
                                        ),
                                        opt_span,
                                    ));
                                }
                            }
                        }
                        Ok(())
                    };
                    match args.len() {
                        1 => {
                            let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                            match arg_ty {
                                Type::Pkg(_) | Type::Env(_) | Type::Any => return Ok(Type::App),
                                Type::Record { fields, .. } => {
                                    let target_ty = fields.get("pkg").or_else(|| fields.get("env"));
                                    match target_ty {
                                        Some(Type::Pkg(_) | Type::Env(_) | Type::Any) => {}
                                        Some(other) => {
                                            return Err(Diagnostic::new(
                                                DiagnosticKind::TypeError,
                                                format!(
                                                    "sandbox record `pkg`/`env` must be Pkg<Domain> or Env<Domain>, found {}",
                                                    other
                                                ),
                                                args[0].span,
                                            ));
                                        }
                                        None => {
                                            return Err(Diagnostic::new(
                                                DiagnosticKind::TypeError,
                                                "sandbox record must specify `pkg` or `env`",
                                                args[0].span,
                                            ));
                                        }
                                    }
                                    check_sandbox_opts(&fields, args[0].span)?;
                                    return Ok(Type::App);
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "sandbox expects Pkg<Domain>, Env<Domain>, or {{ pkg, ... }}, found {}",
                                            other
                                        ),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        2 => {
                            let target_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                            if !matches!(target_ty, Type::Pkg(_) | Type::Env(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "sandbox first argument must be Pkg<Domain> or Env<Domain>, found {}",
                                        target_ty
                                    ),
                                    args[0].span,
                                ));
                            }
                            let opts_ty = self.check_expr(&args[1], self_ty, super_ty)?;
                            match opts_ty {
                                Type::Record { fields, .. } => {
                                    check_sandbox_opts(&fields, args[1].span)?;
                                    return Ok(Type::App);
                                }
                                Type::Any => return Ok(Type::App),
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "sandbox options must be a record {{ gpu?, host_shell?, host_shell_args? }}, found {}",
                                            other
                                        ),
                                        args[1].span,
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                "sandbox expects 1 or 2 arguments: sandbox(pkg), sandbox(pkg, opts), or sandbox { pkg, ... }",
                                span,
                            ));
                        }
                    }
                }
                "shell" => {
                    return self.check_shell_call(args, self_ty, super_ty, span);
                }
                "archive" | "github" => {
                    return self.check_archive_call(name, args, self_ty, super_ty, span);
                }
                "pkgbuild" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "pkgbuild expects 1 record argument: { src, registry, extra?, exclude?, check?, main? }",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let Type::Record { fields, .. } = arg_ty else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("pkgbuild expects a record, found {}", arg_ty),
                            args[0].span,
                        ));
                    };
                    match fields.get("registry") {
                        Some(Type::Registry(d)) if matches!(d.provider.as_str(), "arch" | "cachyos") => {}
                        Some(Type::Any) => {}
                        Some(other) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("pkgbuild.registry must be an Arch-family Registry (arch, cachyos), found {}", other),
                                args[0].span,
                            ))
                        }
                        None => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                "pkgbuild.registry is required (e.g. `registry = arch`)",
                                args[0].span,
                            ))
                        }
                    }
                    match fields.get("src") {
                        Some(Type::Path | Type::Str | Type::Any) => {}
                        Some(other) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("pkgbuild.src must be a Path, found {}", other),
                                args[0].span,
                            ))
                        }
                        None => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                "pkgbuild.src is required (a vendored recipe directory, see `graft pkgbuild fetch`)",
                                args[0].span,
                            ))
                        }
                    }
                    if let Some(c) = fields.get("check") {
                        if !matches!(c, Type::Bool | Type::Any) {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("pkgbuild.check must be Bool, found {}", c),
                                args[0].span,
                            ));
                        }
                    }
                    return Ok(Type::Build);
                }
                "build" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "build expects 1 record argument: { name, toolchain, run, src?, main? }",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    if let Type::Record { fields, .. } = arg_ty {
                        if let Some(tc) = fields.get("toolchain") {
                            if !matches!(tc, Type::Env(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("build.toolchain must be Env<Domain>, found {}", tc),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(run_ty) = fields.get("run") {
                            if !matches!(run_ty, Type::Cmd | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("build.run must be a typed Cmd (use `cmd \"...\"`), found {}", run_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(main_ty) = fields.get("main") {
                            if !matches!(main_ty, Type::Str | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("build.main must be String, found {}", main_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(inputs_ty) = fields.get("inputs") {
                            match inputs_ty {
                                Type::List(inner) if matches!(**inner, Type::Build | Type::Any) => {
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "build.inputs must be List<Build>, found {}",
                                            other
                                        ),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        return Ok(Type::Build);
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("build expects a record, found {}", arg_ty),
                            args[0].span,
                        ));
                    }
                }
                "system" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "system expects 1 record argument: { hostname, kernel?, base, apps?, files?, vars? }",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    if let Type::Record { fields, .. } = arg_ty {
                        if let Some(base_ty) = fields.get("base") {
                            if !matches!(base_ty, Type::Env(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("system.base must be Env<Domain>, found {}", base_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(kernel_ty) = fields.get("kernel") {
                            if !matches!(kernel_ty, Type::Pkg(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "system.kernel must be Pkg<Domain>, found {}",
                                        kernel_ty
                                    ),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(apps_ty) = fields.get("apps") {
                            match apps_ty {
                                Type::List(inner) if matches!(**inner, Type::App | Type::Any) => {}
                                Type::List(inner) if matches!(**inner, Type::Pkg(_)) => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "system.apps expects List<App>, found List<{}>",
                                            inner
                                        ),
                                        args[0].span,
                                    )
                                    .with_help(
                                        "Wrap cross-distro OS apps with `isolate(pkg)` so they run in isolated FHS namespaces without clobbering the base OS libc",
                                    ));
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!("system.apps must be List<App>, found {}", other),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        if let Some(builds_ty) = fields.get("builds") {
                            match builds_ty {
                                Type::List(inner) if matches!(**inner, Type::Build | Type::Any) => {
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "system.builds must be List<Build>, found {}",
                                            other
                                        ),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        if let Some(fw_ty) = fields.get("firmware") {
                            if !matches!(fw_ty, Type::Env(_) | Type::List(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "system.firmware must be Env<Domain> or List<Pkg<Domain>>, found {}",
                                        fw_ty
                                    ),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(im_ty) = fields.get("input_method") {
                            if !matches!(im_ty, Type::Str | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("system.input_method must be String, found {}", im_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        return Ok(Type::System);
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("system expects a record, found {}", arg_ty),
                            args[0].span,
                        ));
                    }
                }
                "home" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "home expects 1 record argument: { username, home_dir?, env?, packages?, builds?, files?, vars? }",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    if let Type::Record { fields, .. } = arg_ty {
                        if let Some(env_ty) = fields.get("env") {
                            if !matches!(env_ty, Type::Env(_) | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("home.env must be Env<Domain>, found {}", env_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        if let Some(pkgs_ty) = fields.get("packages") {
                            match pkgs_ty {
                                Type::List(inner)
                                    if matches!(**inner, Type::App | Type::Pkg(_) | Type::Any) => {}
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "home.packages must be List<App> or List<Pkg<Domain>>, found {}",
                                            other
                                        ),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        if let Some(builds_ty) = fields.get("builds") {
                            match builds_ty {
                                Type::List(inner) if matches!(**inner, Type::Build | Type::Any) => {
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!("home.builds must be List<Build>, found {}", other),
                                        args[0].span,
                                    ));
                                }
                            }
                        }
                        if let Some(im_ty) = fields.get("input_method") {
                            if !matches!(im_ty, Type::Str | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!("home.input_method must be String, found {}", im_ty),
                                    args[0].span,
                                ));
                            }
                        }
                        return Ok(Type::Home);
                    } else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("home expects a record, found {}", arg_ty),
                            args[0].span,
                        ));
                    }
                }
                "map" => {
                    if args.len() != 2 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "map expects 2 arguments: (fn, list)",
                            span,
                        ));
                    }
                    let fty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let lty = self.check_expr(&args[1], self_ty, super_ty)?;
                    if let (Type::Fn(..), Type::List(elem)) = (&fty, &lty) {
                        let elem = (**elem).clone();
                        if let Some(t) = self.specialize_fn_arg(&args[0], &[elem], args[0].span)? {
                            return Ok(Type::List(Box::new(t)));
                        }
                    }
                    return match (fty, lty) {
                        (Type::Fn(_, ret), Type::List(_)) => Ok(Type::List(ret)),
                        (_, Type::List(_)) => Ok(Type::List(Box::new(Type::Any))),
                        (_, other) => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("map expects a List as second argument, found {}", other),
                            args[1].span,
                        )),
                    };
                }
                "sort" | "reverse" | "head" | "tail" | "optionals" | "foldl" | "has" | "getOr" => {
                    return self.check_list_record_builtin(name, args, span, self_ty, super_ty);
                }
                "filter" | "any" | "all" => {
                    if args.len() != 2 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("{} expects 2 arguments: (predicate, list)", name),
                            span,
                        ));
                    }
                    let fty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let lty = self.check_expr(&args[1], self_ty, super_ty)?;
                    let mut fty = fty;
                    if let (Type::Fn(ps, _), Type::List(elem)) = (&fty, &lty) {
                        let ps = ps.clone();
                        let elem = (**elem).clone();
                        if let Some(t) = self.specialize_fn_arg(&args[0], &[elem], args[0].span)? {
                            fty = Type::Fn(ps, Box::new(t));
                        }
                    }
                    match &fty {
                        Type::Fn(_, ret) if !matches!(**ret, Type::Bool | Type::Any) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("{} predicate must return Bool, found {}", name, ret),
                                args[0].span,
                            ));
                        }
                        Type::Fn(_, _) | Type::Any => {}
                        other => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!(
                                    "{} expects a function as first argument, found {}",
                                    name, other
                                ),
                                args[0].span,
                            ));
                        }
                    }
                    let is_filter = name == "filter";
                    return match lty {
                        Type::List(_) | Type::Any if !is_filter => Ok(Type::Bool),
                        Type::List(elem) => Ok(Type::List(elem)),
                        Type::Any => Ok(Type::List(Box::new(Type::Any))),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "{} expects a List as second argument, found {}",
                                name, other
                            ),
                            args[1].span,
                        )),
                    };
                }
                "contains" => {
                    if args.len() != 2 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "contains expects 2 arguments: (list_or_string, item)",
                            span,
                        ));
                    }
                    let hty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let _ = self.check_expr(&args[1], self_ty, super_ty)?;
                    return match hty {
                        Type::List(_) | Type::Str | Type::Any => Ok(Type::Bool),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "contains expects a List or String as first argument, found {}",
                                other
                            ),
                            args[0].span,
                        )),
                    };
                }
                "len" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "len expects 1 argument",
                            span,
                        ));
                    }
                    let _ = self.check_expr(&args[0], self_ty, super_ty)?;
                    return Ok(Type::Int);
                }
                "keys" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "keys expects 1 record argument",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::Record { .. } | Type::Any => Ok(Type::List(Box::new(Type::Str))),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("keys expects a Record, found {}", other),
                            args[0].span,
                        )),
                    };
                }
                "fromEntries" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "fromEntries expects 1 argument: (list of { name, value })",
                            span,
                        ));
                    }
                    let lty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let entry_ok = |t: &Type| match t {
                        Type::Record { fields, .. } => {
                            matches!(fields.get("name"), Some(Type::Str | Type::Any))
                                && fields.contains_key("value")
                        }
                        Type::Any => true,
                        _ => false,
                    };
                    return match &lty {
                        Type::List(elem) if entry_ok(elem) => {
                            // Keys are only known at evaluation time: an open record.
                            Ok(Type::Record {
                                fields: BTreeMap::new(),
                                open: true,
                            })
                        }
                        Type::Any => Ok(Type::Record {
                            fields: BTreeMap::new(),
                            open: true,
                        }),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "fromEntries expects List<{{ name: String, value: T }}>, found {}",
                                other
                            ),
                            args[0].span,
                        )),
                    };
                }
                "mapValues" => {
                    if args.len() != 2 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "mapValues expects 2 arguments: (fn(name, value), record)",
                            span,
                        ));
                    }
                    let fty = self.check_expr(&args[0], self_ty, super_ty)?;
                    let rty = self.check_expr(&args[1], self_ty, super_ty)?;
                    if let Type::Fn(ps, _) = &fty {
                        if ps.len() != 2 {
                            return Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!(
                                    "mapValues function must take 2 parameters (name, value), found {}",
                                    ps.len()
                                ),
                                args[0].span,
                            ));
                        }
                    }
                    let ret = match &fty {
                        Type::Fn(_, ret) => (**ret).clone(),
                        _ => Type::Any,
                    };
                    return match rty {
                        Type::Record { fields, open } => {
                            let mut out = BTreeMap::new();
                            for (k, ft) in fields {
                                let t = match self.specialize_fn_arg(
                                    &args[0],
                                    &[Type::Str, ft],
                                    args[0].span,
                                )? {
                                    Some(t) => t,
                                    None => ret.clone(),
                                };
                                out.insert(k, t);
                            }
                            Ok(Type::Record { fields: out, open })
                        }
                        Type::Any => Ok(Type::Record {
                            fields: BTreeMap::new(),
                            open: true,
                        }),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "mapValues expects a Record as second argument, found {}",
                                other
                            ),
                            args[1].span,
                        )),
                    };
                }
                "values" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "values expects 1 record argument",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::Record { fields, open } => {
                            // A closed record whose fields share one type yields List<T>.
                            let mut tys = fields.values();
                            let elem = match tys.next() {
                                Some(first) if !open && tys.all(|t| t == first) => first.clone(),
                                _ => Type::Any,
                            };
                            Ok(Type::List(Box::new(elem)))
                        }
                        Type::Any => Ok(Type::List(Box::new(Type::Any))),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("values expects a Record, found {}", other),
                            args[0].span,
                        )),
                    };
                }
                "unique" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "unique expects 1 list argument",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::List(inner) => Ok(Type::List(inner)),
                        Type::Any => Ok(Type::List(Box::new(Type::Any))),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("unique expects a List, found {}", other),
                            args[0].span,
                        )),
                    };
                }
                "flatten" => {
                    if args.len() != 1 {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            "flatten expects 1 list-of-lists argument",
                            span,
                        ));
                    }
                    let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
                    return match arg_ty {
                        Type::List(inner) => match *inner {
                            Type::List(elem) => Ok(Type::List(elem)),
                            Type::Any => Ok(Type::List(Box::new(Type::Any))),
                            other => Err(Diagnostic::new(
                                DiagnosticKind::TypeError,
                                format!("flatten expects List<List<T>>, found List<{}>", other),
                                args[0].span,
                            )),
                        },
                        Type::Any => Ok(Type::List(Box::new(Type::Any))),
                        other => Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("flatten expects List<List<T>>, found {}", other),
                            args[0].span,
                        )),
                    };
                }
                _ => {}
            }
        }

        let callee_ty = self.check_expr(callee, self_ty, super_ty)?;
        let mut arg_tys = Vec::new();
        for a in args {
            arg_tys.push(self.check_expr(a, self_ty, super_ty)?);
        }

        match callee_ty {
            Type::Fn(params, ret) => {
                if params.len() != arg_tys.len() {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!(
                            "function expects {} argument(s), but {} were provided",
                            params.len(),
                            arg_tys.len()
                        ),
                        span,
                    ));
                }
                for (i, (p, a)) in params.iter().zip(arg_tys.iter()).enumerate() {
                    if !is_assignable(a, p) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("argument {} has type {}, expected {}", i + 1, a, p),
                            args[i].span,
                        ));
                    }
                }
                {
                    if let Some(specialized) = self.specialize_fn_arg(callee, &arg_tys, span)? {
                        // The specialized result is at least as precise as the generic one.
                        if is_assignable(&specialized, &ret) {
                            return Ok(specialized);
                        }
                    }
                }
                Ok(*ret)
            }
            Type::Any => Ok(Type::Any),
            other => Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                format!("cannot call value of type {}", other),
                callee.span,
            )),
        }
    }

    #[inline(never)]
    fn check_shell_call(
        &mut self,
        args: &[Expr],
        self_ty: Option<&Type>,
        super_ty: Option<&Type>,
        span: Span,
    ) -> Result<Type, Diagnostic> {
        if args.len() != 1 {
            return Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                "shell expects 1 record argument: { env?, tools?, vars?, hook?, scripts? }",
                span,
            ));
        }
        let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
        let Type::Record { fields, .. } = arg_ty else {
            return Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                format!("shell expects a record, found {}", arg_ty),
                args[0].span,
            ));
        };
        if let Some(env_ty) = fields.get("env") {
            if !matches!(env_ty, Type::Env(_) | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("shell.env must be Env<Domain>, found {}", env_ty),
                    args[0].span,
                ));
            }
        }
        if let Some(tools_ty) = fields.get("tools") {
            match tools_ty {
                Type::List(inner) if matches!(**inner, Type::App | Type::Any) => {}
                Type::List(inner) if matches!(**inner, Type::Pkg(_)) => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("shell.tools expects List<App>, found List<{}>", inner),
                        args[0].span,
                    )
                    .with_help(
                        "Wrap raw packages with `isolate(pkg)` so each ABI domain runs in its own isolated FHS namespace",
                    ));
                }
                other => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("shell.tools must be List<App>, found {}", other),
                        args[0].span,
                    ));
                }
            }
        }
        if let Some(inputs_ty) = fields.get("inputs") {
            match inputs_ty {
                Type::List(inner) if matches!(**inner, Type::Build | Type::Any) => {}
                other => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("shell.inputs must be List<Build>, found {}", other),
                        args[0].span,
                    ));
                }
            }
        }
        for hook_field in ["hook", "shellHook"] {
            if let Some(hook_ty) = fields.get(hook_field) {
                if !matches!(hook_ty, Type::Str | Type::Cmd | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!(
                            "shell.{} must be String or Cmd, found {}",
                            hook_field, hook_ty
                        ),
                        args[0].span,
                    ));
                }
            }
        }
        if let Some(scripts_ty) = fields.get("scripts") {
            match scripts_ty {
                Type::Record {
                    fields: sfields, ..
                } => {
                    for (sname, sty) in sfields {
                        match sty {
                            Type::Str | Type::Cmd | Type::Any => {}
                            Type::Record {
                                fields: rfields,
                                open,
                            } => {
                                let exec_ty = rfields.get("exec").or_else(|| rfields.get("run"));
                                match exec_ty {
                                    Some(Type::Str | Type::Cmd | Type::Any) => {}
                                    Some(other) => {
                                        return Err(Diagnostic::new(
                                            DiagnosticKind::TypeError,
                                            format!(
                                                "shell.scripts.{}.exec must be String or Cmd, found {}",
                                                sname, other
                                            ),
                                            args[0].span,
                                        ));
                                    }
                                    None if !open => {
                                        return Err(Diagnostic::new(
                                            DiagnosticKind::TypeError,
                                            format!(
                                                "shell.scripts.{} record must define `exec` (String or Cmd)",
                                                sname
                                            ),
                                            args[0].span,
                                        ));
                                    }
                                    None => {}
                                }
                                for df in ["desc", "description"] {
                                    if let Some(dty) = rfields.get(df) {
                                        if !matches!(dty, Type::Str | Type::Any) {
                                            return Err(Diagnostic::new(
                                                DiagnosticKind::TypeError,
                                                format!(
                                                    "shell.scripts.{}.{} must be String, found {}",
                                                    sname, df, dty
                                                ),
                                                args[0].span,
                                            ));
                                        }
                                    }
                                }
                            }
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "shell.scripts.{} must be String, Cmd, or {{ exec, desc? }}, found {}",
                                        sname, other
                                    ),
                                    args[0].span,
                                ));
                            }
                        }
                    }
                }
                Type::Any => {}
                other => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("shell.scripts must be a record, found {}", other),
                        args[0].span,
                    ));
                }
            }
        }
        Ok(Type::Shell)
    }

    #[inline(never)]
    fn check_archive_call(
        &mut self,
        fn_name: &str,
        args: &[Expr],
        self_ty: Option<&Type>,
        super_ty: Option<&Type>,
        span: Span,
    ) -> Result<Type, Diagnostic> {
        let is_github = fn_name == "github";
        if args.len() != 1 {
            let usage = if is_github {
                "github expects 1 record argument: { repo, tag, asset, sha256, name?, strip?, domain?, arch?, sig?, key?, base_url? }"
            } else {
                "archive expects 1 record argument: { url, sha256, name?, version?, strip?, domain?, arch?, sig?, key? }"
            };
            return Err(Diagnostic::new(DiagnosticKind::TypeError, usage, span));
        }

        let arg_ty = self.check_expr(&args[0], self_ty, super_ty)?;
        let Type::Record { fields, open } = arg_ty else {
            if matches!(arg_ty, Type::Any) {
                return Ok(Type::Any);
            }
            return Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                format!("{} expects a record, found {}", fn_name, arg_ty),
                args[0].span,
            ));
        };

        let allowed: &[&str] = if is_github {
            &[
                "repo", "tag", "asset", "sha256", "name", "strip", "domain", "arch", "sig", "key",
                "base_url",
            ]
        } else {
            &[
                "url", "sha256", "name", "version", "strip", "domain", "arch", "sig", "key",
            ]
        };
        for k in fields.keys() {
            if !allowed.contains(&k.as_str()) {
                let mut d = Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!(
                        "{}: unknown field '{}' (allowed: {})",
                        fn_name,
                        k,
                        allowed.join(", ")
                    ),
                    args[0].span,
                );
                if let Some(hint) = suggest_similar(k, allowed.iter().copied(), 2).first() {
                    d = d.with_help(format!("did you mean '{}'?", hint));
                }
                return Err(d);
            }
        }

        // Extract literal `arch = "..."` when written directly in the record literal.
        let mut literal_arch: Option<String> = None;
        if let ExprKind::Record(rec_fields) = &args[0].kind {
            for rf in rec_fields {
                if rf.path.len() == 1 && rf.path[0] == "arch" {
                    if let ExprKind::Str(parts) = &rf.value.kind {
                        if let [StringPart::Literal(s)] = parts.as_slice() {
                            literal_arch = Some(s.clone());
                        }
                    }
                }
            }
        }

        if let Some(arch_ty) = fields.get("arch") {
            if !matches!(arch_ty, Type::Str | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{}.arch must be String, found {}", fn_name, arch_ty),
                    args[0].span,
                ));
            }
        }

        let (result_ty, target_arch): (Type, Option<String>) = match fields.get("domain") {
            Some(Type::Registry(d)) => {
                if let Some(ref la) = literal_arch {
                    if la != &d.arch {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!(
                                "{}.arch ('{}') does not match domain architecture ('{}' from {})",
                                fn_name, la, d.arch, d
                            ),
                            args[0].span,
                        ));
                    }
                }
                (Type::Pkg(d.clone()), Some(d.arch.clone()))
            }
            Some(Type::Any) => (Type::Any, literal_arch.clone()),
            Some(other) => {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!(
                        "{}.domain must be a Registry (e.g. `domain = debian`), found {}",
                        fn_name, other
                    ),
                    args[0].span,
                ));
            }
            None => {
                let arch = literal_arch
                    .clone()
                    .unwrap_or_else(|| default_arch().to_string());
                let check_arch = if fields.contains_key("arch") && literal_arch.is_none() {
                    None
                } else {
                    Some(arch.clone())
                };
                (
                    Type::Pkg(AbiDomain::new("archive", "standalone", arch)),
                    check_arch,
                )
            }
        };

        let check_str_or_arch_map = |field: &str,
                                     ty: &Type,
                                     span: Span|
         -> Result<(), Diagnostic> {
            match ty {
                    Type::Str | Type::Any => Ok(()),
                    Type::Record {
                        fields: af,
                        open: aopen,
                    } => {
                        for (ak, av) in af {
                            if !matches!(av, Type::Str | Type::Any) {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::TypeError,
                                    format!(
                                        "{}.{}.{} must be String, found {}",
                                        fn_name, field, ak, av
                                    ),
                                    span,
                                ));
                            }
                        }
                        if !aopen {
                            if let Some(ref want) = target_arch {
                                let alias = arch_alias(want);
                                if !af.contains_key(want)
                                    && !alias.is_some_and(|a| af.contains_key(a))
                                {
                                    let avail: Vec<&str> = af.keys().map(String::as_str).collect();
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::TypeError,
                                        format!(
                                            "{}.{} has no entry for architecture '{}' (available: {})",
                                            fn_name,
                                            field,
                                            want,
                                            avail.join(", ")
                                        ),
                                        span,
                                    ));
                                }
                            }
                        }
                        Ok(())
                    }
                    other => Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!(
                            "{}.{} must be String or per-arch record {{ x86_64 = ..., aarch64 = ... }}, found {}",
                            fn_name, field, other
                        ),
                        span,
                    )),
                }
        };

        if is_github {
            for req in ["repo", "tag"] {
                match fields.get(req) {
                    Some(Type::Str | Type::Any) => {}
                    Some(other) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("github.{} must be String, found {}", req, other),
                            args[0].span,
                        ));
                    }
                    None if !open => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::TypeError,
                            format!("github.{} is required", req),
                            args[0].span,
                        ));
                    }
                    None => {}
                }
            }
            match fields.get("asset") {
                Some(t) => check_str_or_arch_map("asset", t, args[0].span)?,
                None if !open => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        "github.asset is required (filename or per-arch record { x86_64 = ..., aarch64 = ... })",
                        args[0].span,
                    ));
                }
                None => {}
            }
            if let Some(t) = fields.get("base_url") {
                if !matches!(t, Type::Str | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("github.base_url must be String, found {}", t),
                        args[0].span,
                    ));
                }
            }
        } else {
            match fields.get("url") {
                Some(t) => check_str_or_arch_map("url", t, args[0].span)?,
                None if !open => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        "archive.url is required (URL string or per-arch record { x86_64 = ..., aarch64 = ... })",
                        args[0].span,
                    ));
                }
                None => {}
            }
            if let Some(t) = fields.get("version") {
                if !matches!(t, Type::Str | Type::Any) {
                    return Err(Diagnostic::new(
                        DiagnosticKind::TypeError,
                        format!("archive.version must be String, found {}", t),
                        args[0].span,
                    ));
                }
            }
        }

        match fields.get("sha256") {
            Some(t) => check_str_or_arch_map("sha256", t, args[0].span)?,
            None if !open => {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{}.sha256 is required", fn_name),
                    args[0].span,
                )
                .with_help(
                    "Provide the 64-character hex SHA-256 of the archive (or `\"\"` to have graft compute and print it on first fetch)",
                ));
            }
            None => {}
        }

        if let Some(t) = fields.get("name") {
            if !matches!(t, Type::Str | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{}.name must be String, found {}", fn_name, t),
                    args[0].span,
                ));
            }
        }
        if let Some(t) = fields.get("strip") {
            if !matches!(t, Type::Int | Type::Bool | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{}.strip must be Int or Bool, found {}", fn_name, t),
                    args[0].span,
                ));
            }
        }
        if let Some(t) = fields.get("key") {
            if !matches!(t, Type::Path | Type::Str | Type::Any) {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!("{}.key must be Path or String, found {}", fn_name, t),
                    args[0].span,
                ));
            }
        }
        if let Some(t) = fields.get("sig") {
            check_str_or_arch_map("sig", t, args[0].span)?;
            if !open && !fields.contains_key("key") {
                return Err(Diagnostic::new(
                    DiagnosticKind::TypeError,
                    format!(
                        "{}.sig requires `key` (path to the signer's OpenPGP public key)",
                        fn_name
                    ),
                    args[0].span,
                ));
            }
        }

        Ok(result_ty)
    }
}

pub fn arch_alias(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        "amd64" => Some("x86_64"),
        "arm64" => Some("aarch64"),
        _ => None,
    }
}

/// Crucially enforces ABI domain safety when collecting packages into a list!
fn expr_uses_self(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::SelfRef => true,
        ExprKind::Int(_)
        | ExprKind::Bool(_)
        | ExprKind::Path(_)
        | ExprKind::Var(_)
        | ExprKind::SuperRef => false,
        ExprKind::Str(parts) | ExprKind::Cmd(parts) => parts.iter().any(|p| match p {
            StringPart::Literal(_) => false,
            StringPart::Interp(e) => expr_uses_self(e),
        }),
        ExprKind::List(items) => items.iter().any(expr_uses_self),
        // Nested records bind their own `self`, so do not descend into them.
        ExprKind::Record(_) => false,
        ExprKind::FieldAccess { target, .. } | ExprKind::ProjectList { target, .. } => {
            expr_uses_self(target)
        }
        ExprKind::Lambda { body, .. } => expr_uses_self(body),
        ExprKind::Call { callee, args } => {
            expr_uses_self(callee) || args.iter().any(expr_uses_self)
        }
        ExprKind::Let { value, body, .. } => expr_uses_self(value) || expr_uses_self(body),
        ExprKind::If {
            cond,
            then_branch,
            else_branch,
        } => expr_uses_self(cond) || expr_uses_self(then_branch) || expr_uses_self(else_branch),
        ExprKind::Match { scrutinee, arms } => {
            expr_uses_self(scrutinee) || arms.iter().any(|a| expr_uses_self(&a.body))
        }
        ExprKind::Binary { left, right, .. } => expr_uses_self(left) || expr_uses_self(right),
        ExprKind::Unary { expr: inner, .. } => expr_uses_self(inner),
    }
}
fn unify_list_elem(a: &Type, b: &Type, span: Span) -> Result<Type, Diagnostic> {
    if a == b {
        return Ok(a.clone());
    }
    match (a, b) {
        (Type::Any, other) | (other, Type::Any) => Ok(other.clone()),
        (Type::Pkg(d1), Type::Pkg(d2)) if d1 != d2 => {
            let help = if d1.provider == "archive" || d2.provider == "archive" {
                let other = if d1.provider == "archive" { d2 } else { d1 };
                format!(
                    "Standalone remote archives cannot implicitly join '{}'. Pass `domain = <registry>` on `archive`/`github` if the binary targets '{}', or wrap it in `isolate(...)` if it is self-contained.",
                    other, other
                )
            } else {
                format!(
                    "Packages from '{}' and '{}' have incompatible libc/ABI trees. Wrap cross-distro tools with `isolate(...)` (which returns `App`) to mix them safely!",
                    d1, d2
                )
            };
            Err(Diagnostic::new(
                DiagnosticKind::TypeError,
                format!(
                    "ABI domain mismatch: cannot place Pkg<{}> and Pkg<{}> in the same list/FHS environment",
                    d1, d2
                ),
                span,
            )
            .with_help(help))
        }
        (Type::Record { fields: f1, .. }, Type::Record { fields: f2, .. }) => {
            let mut common = BTreeMap::new();
            for (k, v1) in f1 {
                if let Some(v2) = f2.get(k) {
                    if v1 == v2 {
                        common.insert(k.clone(), v1.clone());
                    }
                }
            }
            Ok(Type::Record {
                fields: common,
                open: true,
            })
        }
        _ => Err(Diagnostic::new(
            DiagnosticKind::TypeError,
            format!("incompatible list element types: {} and {}", a, b),
            span,
        )),
    }
}

fn is_assignable(actual: &Type, expected: &Type) -> bool {
    if actual == expected || matches!(expected, Type::Any) || matches!(actual, Type::Any) {
        return true;
    }
    match (actual, expected) {
        (Type::List(a), Type::List(e)) => is_assignable(a, e),
        // Parameters are contravariant, results covariant.
        (Type::Fn(ap, ar), Type::Fn(ep, er)) => {
            ap.len() == ep.len()
                && ep.iter().zip(ap).all(|(e, a)| is_assignable(e, a))
                && is_assignable(ar, er)
        }
        (
            Type::Record { fields: af, .. },
            Type::Record {
                fields: ef,
                open: true,
            },
        ) => ef
            .iter()
            .all(|(k, et)| af.get(k).map(|at| is_assignable(at, et)).unwrap_or(false)),
        (
            Type::Record { fields: af, .. },
            Type::Record {
                fields: ef,
                open: false,
            },
        ) => {
            af.len() == ef.len()
                && ef
                    .iter()
                    .all(|(k, et)| af.get(k).map(|at| is_assignable(at, et)).unwrap_or(false))
        }
        _ => false,
    }
}

fn insert_nested_type(map: &mut BTreeMap<String, Type>, path: &[String], ty: Type) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        map.insert(path[0].clone(), ty);
        return;
    }
    let entry = map.entry(path[0].clone()).or_insert_with(|| Type::Record {
        fields: BTreeMap::new(),
        open: false,
    });
    if let Type::Record { fields, .. } = entry {
        insert_nested_type(fields, &path[1..], ty);
    }
}

fn merge_types(a: &Type, b: &Type) -> Type {
    match (a, b) {
        (
            Type::Record {
                fields: f1,
                open: o1,
            },
            Type::Record {
                fields: f2,
                open: o2,
            },
        ) => {
            let mut merged = f1.clone();
            for (k, v) in f2 {
                let next = match merged.get(k) {
                    Some(prev) => merge_types(prev, v),
                    None => v.clone(),
                };
                merged.insert(k.clone(), next);
            }
            Type::Record {
                fields: merged,
                open: *o1 || *o2,
            }
        }
        (_, right) => right.clone(),
    }
}

pub fn resolve_import_path(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

static ARCH_OVERRIDE: std::sync::RwLock<Option<&'static str>> = std::sync::RwLock::new(None);

/// The architecture recipes resolve for when they name none: the host's, or the one
/// `graft lock --arch` set with [`set_arch_override`]. Recipes see it as `hostArch`.
pub fn default_arch() -> &'static str {
    ARCH_OVERRIDE
        .read()
        .ok()
        .and_then(|a| *a)
        .unwrap_or(std::env::consts::ARCH)
}

/// The architectures graft resolves and locks for.
pub const SUPPORTED_ARCHES: [&str; 2] = ["x86_64", "aarch64"];

/// Makes [`default_arch`] return `arch` (`None` restores the host's). Only `graft lock` uses
/// it, to resolve a recipe for another machine; nothing runs for that architecture.
pub fn set_arch_override(arch: Option<&str>) -> Result<(), String> {
    let arch = match arch {
        None => None,
        Some(a) => Some(*SUPPORTED_ARCHES.iter().find(|s| **s == a).ok_or_else(|| {
            format!(
                "unsupported architecture '{}' (expected x86_64 or aarch64)",
                a
            )
        })?),
    };
    *ARCH_OVERRIDE
        .write()
        .map_err(|_| "architecture override lock poisoned")? = arch;
    Ok(())
}

pub fn default_release_for_provider(provider: &str) -> &'static str {
    match provider {
        "debian" => "trixie",
        "ubuntu" => "noble",
        "arch" => "latest",
        // CachyOS: the release names the x86-64 microarchitecture level of its optimized repos
        "cachyos" => "v3",
        "alpine" => "3.21",
        "fedora" => "44",
        "opensuse" => "tumbleweed",
        "void" => "glibc",
        "nix" => "nixos-unstable",
        _ => "latest",
    }
}

#[cfg(test)]
mod specialization_tests {
    use crate::lang::{check_and_eval, check_only};

    #[test]
    fn literal_juxtaposition_is_application() {
        let (types, out) = check_and_eval(
            "let g = \\s -> \"${s}!\"\nlet z = g \"hi\"\nlet n = (\\x -> x + 1) 1\n",
        )
        .unwrap();
        assert!(!types.contains_key("_"), "no stray top-level expression");
        assert_eq!(out.bindings["z"].to_string(), "\"hi!\"");
        assert_eq!(out.bindings["n"].to_string(), "2");
    }

    #[test]
    fn unannotated_lambda_is_checked_at_call_site() {
        let err = check_only("let f = \\a -> a + 1\nlet y = f \"s\"\n").unwrap_err();
        assert!(
            err.message.contains("calling 'f' with (String)"),
            "{}",
            err.message
        );
        // Well-typed calls still pass and get a precise result type.
        let types = check_only("let wrap = \\x -> [x]\nlet a = wrap 1\n").unwrap();
        assert_eq!(types["a"].to_string(), "List<Int>");
    }

    #[test]
    fn specialization_is_memoized_for_fan_out_call_graphs() {
        // Without memoization this is 4^30 body checks.
        let mut src = String::from("let f0 = \\x -> x + 1\n");
        for i in 1..30 {
            src.push_str(&format!(
                "let f{i} = \\x -> f{p}(x) + f{p}(x) + f{p}(x) + f{p}(x)\n",
                i = i,
                p = i - 1
            ));
        }
        src.push_str("let r = f29(1)\n");
        let started = std::time::Instant::now();
        let types = check_only(&src).unwrap();
        assert_eq!(types["r"].to_string(), "Int");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn shadowed_lambda_names_are_not_specialized() {
        // `f` inside the outer lambda is a parameter, not the top-level `f`.
        let src = "let f = \\a -> a + 1\nlet apply = \\f, x -> f(x)\nlet s = apply(\\v -> v ++ \"!\", \"x\")\n";
        let types = check_only(src).unwrap();
        assert!(types.contains_key("s"));
        let src2 = "let f = \\a -> a + 1\nlet r = let f = \\q -> q ++ \"?\" in f(\"x\")\n";
        assert!(check_only(src2).is_ok());
    }
}

#[cfg(test)]
mod multi_error_tests {
    use crate::lang::parser::Parser;
    use crate::lang::types::TypeChecker;

    #[test]
    fn collects_every_error_without_cascading() {
        let prog = Parser::parse_source(
            "let x = {a = 1}\nlet y = x.c\nlet z = 1 ++ \"a\"\nlet w = y\nlet ok = 3\n",
        )
        .unwrap();
        let (types, diags) = TypeChecker::new().check_program_all(&prog);
        assert_eq!(
            diags.len(),
            2,
            "{:?}",
            diags.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
        // `w = y` must not report "undefined variable 'y'".
        assert!(diags.iter().all(|d| !d.message.contains("undefined")));
        assert_eq!(types["ok"].to_string(), "Int");
    }
}

#[cfg(test)]
mod builtin_tests {
    use crate::lang::{check_and_eval, check_only};

    #[test]
    fn list_and_record_helpers_evaluate_with_precise_types() {
        let src = r#"
let cfg = { desktop = true, name = "box" }
let total = foldl(\acc, x -> acc + x, 0, range(1, 5))
let pkgs = ["base"] ++ optionals(cfg.desktop, ["gnome"]) ++ optionals(false, ["x"])
let port = getOr(cfg, "port", 8080)
let nm = getOr(cfg, "name", "default")
let flags = [has(cfg, "name"), has(cfg, "nope")]
let up = upper(cfg.name)
let sorted = sort(["c", "a", "b"])
let rev = reverse(range(0, 3))
let h = head(pkgs)
let t = tail(pkgs)
"#;
        let (types, out) = check_and_eval(src).unwrap();
        let v = |k: &str| out.bindings[k].to_string();
        assert_eq!(v("total"), "10");
        assert_eq!(v("pkgs"), r#"["base", "gnome"]"#);
        assert_eq!(v("port"), "8080");
        assert_eq!(v("nm"), r#""box""#);
        assert_eq!(v("flags"), "[true, false]");
        assert_eq!(v("up"), r#""BOX""#);
        assert_eq!(v("sorted"), r#"["a", "b", "c"]"#);
        assert_eq!(v("rev"), "[2, 1, 0]");
        assert_eq!(v("h"), r#""base""#);
        assert_eq!(v("t"), r#"["gnome"]"#);
        assert_eq!(types["total"].to_string(), "Int");
        assert_eq!(types["h"].to_string(), "String");
        assert_eq!(types["nm"].to_string(), "String");
    }

    #[test]
    fn inline_lambdas_are_specialized_in_map_filter_and_foldl() {
        assert!(check_only("let xs = map(\\x -> x + 1, [\"a\"])\n").is_err());
        assert!(check_only("let b = foldl(\\a, x -> a ++ x, 0, [1])\n").is_err());
        assert!(check_only("let r = {name = \"x\"}\nlet b = getOr(r, \"name\", 3)\n").is_err());
        let types =
            check_only("let ys = map(\\x -> [x], [1])\nlet zs = filter(\\x -> x > 1, [1, 2])\n")
                .unwrap();
        assert_eq!(types["ys"].to_string(), "List<List<Int>>");
        assert_eq!(types["zs"].to_string(), "List<Int>");
    }

    #[test]
    fn lambdas_are_checked_against_function_annotations() {
        use crate::lang::check_only;
        let types = check_only("let add: fn(Int, Int) -> Int = \\a, b -> a + b\nlet n = add(1, 2)")
            .unwrap();
        assert_eq!(types["add"].to_string(), "fn(Int, Int) -> Int");
        let err = check_only("let f: fn(Int, Int) -> Int = \\a, b -> a ++ b").unwrap_err();
        assert!(
            err.message.contains("cannot concatenate"),
            "{}",
            err.message
        );
        let err = check_only("let f: fn(Int) -> String = \\a -> a + 1").unwrap_err();
        assert!(
            err.message.contains("annotation expects fn(Int) -> String"),
            "{}",
            err.message
        );
        let err = check_only("let w: fn(Int) -> Int = \\a -> a\nlet bad = w(\"s\")").unwrap_err();
        assert!(
            err.message.contains("argument 1 has type String"),
            "{}",
            err.message
        );
        assert!(
            check_only("let u = let g: fn(String) -> String = \\s -> upper s in g(\"x\")").is_ok()
        );
    }

    #[test]
    fn archive_and_github_typecheck_domains_per_arch_and_hashing() {
        use crate::lang::eval::Value;
        use crate::lang::{check_and_eval, check_only};

        let sha_x64 = "a".repeat(64);
        let sha_arm = "b".repeat(64);

        // Missing sha256 is a compile-time error for both `archive` and `github`.
        let err = check_only(r#"let a = archive { url = "https://example.com/tool.tar.zst" }"#)
            .unwrap_err();
        assert!(
            err.message.contains("archive.sha256 is required"),
            "{}",
            err.message
        );

        let err = check_only(
            r#"let g = github { repo = "llvm/llvm-project", tag = "llvmorg-23.1.3", asset = "a.tar.zst" }"#,
        )
        .unwrap_err();
        assert!(
            err.message.contains("github.sha256 is required"),
            "{}",
            err.message
        );

        // `sig` without `key` is rejected at check time.
        let err = check_only(&format!(
            r#"let a = archive {{ url = "https://example.com/a.tar.zst", sha256 = "{sha_x64}", sig = "https://example.com/a.tar.zst.sig" }}"#
        ))
        .unwrap_err();
        assert!(err.message.contains("requires `key`"), "{}", err.message);

        // Unknown field is rejected with a helpful error.
        let err = check_only(&format!(
            r#"let a = archive {{ url = "https://example.com/a.tar.zst", sha256 = "{sha_x64}", strip_components = 1 }}"#
        ))
        .unwrap_err();
        assert!(
            err.message.contains("unknown field 'strip_components'"),
            "{}",
            err.message
        );

        // Standalone archive (no `domain`) cannot implicitly join a Debian compose.
        let err = check_only(&format!(
            r#"
import debian from registry.debian {{ release = "trixie", arch = "x86_64" }}
let tool = archive {{ url = "https://example.com/tool.tar.zst", sha256 = "{sha_x64}", arch = "x86_64" }}
let bad = compose [debian.bash, tool]
"#
        ))
        .unwrap_err();
        assert!(
            err.message.contains("ABI domain mismatch"),
            "{}",
            err.message
        );
        assert!(
            err.help
                .as_deref()
                .unwrap_or("")
                .contains("domain = <registry>"),
            "{:?}",
            err.help
        );

        // Standalone archive CAN be isolated, and CAN be bound to `domain = debian` to compose with Debian.
        let src = format!(
            r#"
import debian from registry.debian {{ release = "trixie", arch = "x86_64" }}
let standalone = archive {{
  url = "https://example.com/tool-$arch.tar.gz",
  sha256 = "{sha_x64}",
  arch = "x86_64",
}}
let isolated = isolate standalone
let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = {{
    x86_64 = "{sha_x64}",
    aarch64 = "{sha_arm}",
  }},
  strip = 1,
  domain = debian,
}}
let dev = shell {{
  env = compose (debian.{{ bash, coreutils }} ++ [llvm]),
  vars = {{
    JIHOO_LLVM = "${{llvm}}/lib/libLLVM.so.23.1",
  }},
}}
let compileCmd = cmd "${{llvm}}/bin/clang --version"
"#
        );
        let (types, out) = check_and_eval(&src).unwrap();
        assert_eq!(
            types["standalone"].to_string(),
            "Pkg<archive:standalone:x86_64>"
        );
        assert_eq!(types["isolated"].to_string(), "App");
        assert_eq!(types["llvm"].to_string(), "Pkg<debian:trixie:x86_64>");
        assert_eq!(types["dev"].to_string(), "Shell");

        match &out.bindings["standalone"] {
            Value::Pkg(p) => {
                let a = p.archive.as_ref().unwrap();
                assert_eq!(a.url, "https://example.com/tool-x86_64.tar.gz");
            }
            other => panic!("expected Pkg, got {}", other),
        }
        match &out.bindings["llvm"] {
            Value::Pkg(p) => {
                let a = p.archive.as_ref().unwrap();
                assert_eq!(
                    a.url,
                    "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.3/LLVM-23.1.3-Linux-X64.tar.zst"
                );
                assert_eq!(a.sha256, sha_x64);
                assert_eq!(a.version, "llvmorg-23.1.3");
                assert_eq!(a.strip, 1);
            }
            other => panic!("expected Pkg, got {}", other),
        }
        let expected_prefix = format!("/graft/pkg/llvm-{}", &sha_x64[..12]);
        match &out.bindings["dev"] {
            Value::Shell(sh) => {
                assert_eq!(
                    sh.vars["JIHOO_LLVM"],
                    format!("{}/lib/libLLVM.so.23.1", expected_prefix)
                );
            }
            other => panic!("expected Shell, got {}", other),
        }
        match &out.bindings["compileCmd"] {
            Value::Cmd(c) => {
                assert_eq!(
                    c.rendered,
                    format!("{}/bin/clang --version", expected_prefix)
                );
            }
            other => panic!("expected Cmd, got {}", other),
        }

        // Binding `domain = debian` still forbids composing with Alpine (musl).
        let cross_err = check_only(&format!(
            r#"
import debian from registry.debian {{ release = "trixie", arch = "x86_64" }}
import alpine from registry.alpine {{ release = "3.21", arch = "x86_64" }}
let llvm = archive {{ url = "https://example.com/llvm.tar.zst", sha256 = "{sha_x64}", domain = debian }}
let bad = compose [alpine.busybox, llvm]
"#
        ))
        .unwrap_err();
        assert!(
            cross_err.message.contains("ABI domain mismatch"),
            "{}",
            cross_err.message
        );

        // Missing arch key in per-arch map is rejected at check time.
        let arch_err = check_only(&format!(
            r#"
import debian from registry.debian {{ release = "trixie", arch = "aarch64" }}
let llvm = github {{
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  asset = {{ x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst" }},
  sha256 = {{ x86_64 = "{sha_x64}" }},
  domain = debian,
}}
"#
        ))
        .unwrap_err();
        assert!(
            arch_err
                .message
                .contains("has no entry for architecture 'aarch64'"),
            "{}",
            arch_err.message
        );

        // Canonical AST hash ignores layout/comments and distinguishes field values.
        let (_, out1) = check_and_eval(&format!(
            "let a = archive {{ url = \"https://x/a.tar.zst\", sha256 = \"{sha_x64}\", strip = 1 }}\n"
        ))
        .unwrap();
        let (_, out2) = check_and_eval(&format!(
            "-- comment\nlet a = archive {{\n  strip = 1,\n  sha256 = \"{sha_x64}\",\n  url = \"https://x/a.tar.zst\",\n}}\n"
        ))
        .unwrap();
        let (_, out3) = check_and_eval(&format!(
            "let a = archive {{ url = \"https://x/a.tar.zst\", sha256 = \"{sha_arm}\", strip = 1 }}\n"
        ))
        .unwrap();
        assert_eq!(out1.ast_hashes["a"], out2.ast_hashes["a"]);
        assert_ne!(out1.ast_hashes["a"], out3.ast_hashes["a"]);
    }
}
