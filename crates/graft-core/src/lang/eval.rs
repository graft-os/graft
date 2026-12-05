use crate::lang::ast::*;
use crate::lang::parser::Parser;
use crate::lang::span::{Diagnostic, DiagnosticKind, Span};
use crate::lang::types::{
    default_arch, default_release_for_provider, resolve_import_path, AbiDomain, RepoSource,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const MAX_FIELD_DEPTH: usize = 128;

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

/// Specification for a direct remote binary archive (`archive { ... }` / `github { ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveSpec {
    /// Direct download URL (`https://`, `http://`, or `file://`).
    pub url: String,
    /// Lowercase 64-char hex SHA-256 of the archive, or `""` (refused at fetch time with the
    /// actual hash printed so the user can paste it into the recipe).
    pub sha256: String,
    /// Version label recorded in `graft.lock` (e.g. GitHub release tag, or `"archive"`).
    pub version: String,
    /// Number of leading directory components stripped on extraction (`tar --strip-components`).
    pub strip: u32,
    /// Optional detached OpenPGP signature URL (defaults to `<url>.sig` when `key_path` is set).
    pub sig_url: Option<String>,
    /// Optional canonicalized host path to pinned OpenPGP public key (`.asc` or `.gpg`).
    pub key_path: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PkgRef {
    pub domain: AbiDomain,
    pub name: String,
    pub version_req: Option<String>,
    pub archive: Option<ArchiveSpec>,
}

impl PkgRef {
    /// For remote archive packages, returns the deterministic rootfs prefix where the archive
    /// tree is mounted (`/graft/pkg/<slug>`). Distro packages return `None`.
    pub fn mount_prefix(&self) -> Option<String> {
        let arch = self.archive.as_ref()?;
        Some(crate::store::archive_mount_prefix(&self.name, &arch.sha256))
    }
}

#[derive(Debug, Clone)]
pub struct EnvSpec {
    pub domain: AbiDomain,
    pub packages: Vec<PkgRef>,
}

fn default_true_bool() -> bool {
    true
}

/// Options for a canonical-FHS mount-namespace app (`sandbox(...)`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SandboxOptions {
    /// Enable GPU (`/dev/dri`, Mesa/Vulkan closure augmentation, NVIDIA host passthrough).
    /// Defaults to `true`.
    #[serde(default = "default_true_bool")]
    pub gpu: bool,
    /// Explicitly opt in to spawning the user's host shell via `graft-hostd` (for terminals).
    #[serde(default)]
    pub host_shell: bool,
    /// Terminal command-injection arguments when `host_shell = true`
    /// (e.g. `["--command={}"]` or `["-e", "{}"]`; `{}` is replaced with the host-bridge command).
    #[serde(default)]
    pub host_shell_args: Vec<String>,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            gpu: true,
            host_shell: false,
            host_shell_args: Vec::new(),
        }
    }
}

/// Execution mode for an `App` value.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppMode {
    /// Lightweight `ld-linux --library-path` CLI shim (`isolate(...)`).
    #[default]
    Isolate,
    /// Canonical-FHS `bwrap` mount-namespace GUI/GPU/terminal app (`sandbox(...)`).
    Sandbox(SandboxOptions),
}

impl AppMode {
    pub fn label(&self) -> &'static str {
        match self {
            AppMode::Isolate => "isolate",
            AppMode::Sandbox(_) => "sandbox",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppSpec {
    pub env: EnvSpec,
    /// Optional binary name filter; if None, expose all binaries from the top-level package(s)
    pub primary_pkg: Option<String>,
    /// Execution mode (`Isolate` vs `Sandbox`), included in canonical hash.
    pub mode: AppMode,
}

impl AppSpec {
    pub fn is_sandbox(&self) -> bool {
        matches!(self.mode, AppMode::Sandbox(_))
    }

    pub fn sandbox_options(&self) -> Option<&SandboxOptions> {
        match &self.mode {
            AppMode::Sandbox(opts) => Some(opts),
            AppMode::Isolate => None,
        }
    }

    /// Canonical SHA-256 hash covering execution mode, sandbox options, ABI domain, and packages.
    pub fn canonical_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"graft-app-v1\n");
        h.update(self.mode.label().as_bytes());
        h.update(b"\n");
        if let AppMode::Sandbox(opts) = &self.mode {
            h.update(if opts.gpu { b"gpu=1\n" } else { b"gpu=0\n" });
            h.update(if opts.host_shell {
                b"hs=1\n"
            } else {
                b"hs=0\n"
            });
            for a in &opts.host_shell_args {
                h.update(b"hsa=");
                h.update(a.as_bytes());
                h.update(b"\n");
            }
        }
        h.update(self.env.domain.to_string().as_bytes());
        h.update(b"\n");
        if let Some(ref p) = self.primary_pkg {
            h.update(b"primary=");
            h.update(p.as_bytes());
            h.update(b"\n");
        }
        let mut pkgs: Vec<String> = self
            .env
            .packages
            .iter()
            .map(|p| {
                let mut s = match &p.version_req {
                    Some(v) => format!("{}@{}", p.name, v),
                    None => p.name.clone(),
                };
                if let Some(ref a) = p.archive {
                    s.push_str(&format!(
                        "|url={}|sha={}|strip={}",
                        a.url, a.sha256, a.strip
                    ));
                    if let Some(ref su) = a.sig_url {
                        s.push_str(&format!("|sig={}", su));
                    }
                }
                s
            })
            .collect();
        pkgs.sort();
        for p in pkgs {
            h.update(p.as_bytes());
            h.update(b"\n");
        }
        hex::encode(h.finalize())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ShellScript {
    pub exec: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ShellSpec {
    pub env: Option<EnvSpec>,
    pub tools: Vec<AppSpec>,
    pub inputs: Vec<BuildSpec>,
    pub vars: BTreeMap<String, String>,
    pub hook: Option<String>,
    pub scripts: BTreeMap<String, ShellScript>,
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
    pub vars: BTreeMap<String, String>,
    /// Upstream `build { ... }` outputs mounted read-only at `/inputs/<name>` (with early-cutoff CA hashing)
    pub inputs: Vec<BuildSpec>,
    /// Allow network access inside the build sandbox (impure; default `false`).
    pub network: bool,
    /// Directory of the `.graft` file that defined this build (so imported modules resolve `src = ./.` accurately)
    pub source_dir: Option<PathBuf>,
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

#[derive(Debug, Clone)]
pub struct FilesystemSpec {
    pub device: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct UserSpec {
    pub name: String,
    pub uid: Option<u32>,
    pub description: String,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
    pub password_hash: Option<String>,
    /// Plain-text password applied only when the account is first created (like NixOS
    /// `initialPassword`); hashed at build time, never stored in the rootfs.
    pub initial_password: Option<String>,
    pub is_normal_user: bool,
}

#[derive(Debug, Clone)]
pub struct BootloaderSpec {
    pub kind: String, // "systemd-boot" | "grub" | "efi-stub"
    pub efi_can_touch_variables: bool,
    pub kernel_params: Vec<String>,
    pub timeout: u32,
}

#[derive(Debug, Clone)]
pub struct LocaleSpec {
    pub default: String,
    pub extra: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct KernelModulesSpec {
    pub initrd: Vec<String>,
    pub boot: Vec<String>,
}

/// First-class declarative OS configuration
#[derive(Debug, Clone)]
pub struct SystemSpec {
    pub hostname: String,
    pub timezone: Option<String>,
    pub locale: Option<LocaleSpec>,
    pub bootloader: Option<BootloaderSpec>,
    pub kernel_modules: KernelModulesSpec,
    pub kernel: Option<PkgRef>,
    pub firmware: Option<EnvSpec>,
    pub base: EnvSpec,
    pub apps: Vec<AppSpec>,
    pub builds: Vec<BuildSpec>,
    pub filesystems: BTreeMap<String, FilesystemSpec>,
    pub swap: Vec<String>,
    pub users: BTreeMap<String, UserSpec>,
    pub files: BTreeMap<String, String>,
    pub vars: BTreeMap<String, String>,
    pub services: BTreeMap<String, ServiceSpec>,
    /// Declarative desktop input method (e.g. `"fcitx5"`, `"ibus"`), used to augment
    /// sandboxed GUI closures with matching domain IM frontends.
    pub input_method: Option<String>,
}

/// First-class declarative user environment (replaces Home Manager!)
#[derive(Debug, Clone)]
pub struct HomeSpec {
    pub username: String,
    pub home_dir: String,
    pub env: Option<EnvSpec>,
    pub packages: Vec<AppSpec>,
    pub builds: Vec<BuildSpec>,
    pub files: BTreeMap<String, HomeFile>,
    pub vars: BTreeMap<String, String>,
    /// Declarative desktop input method (e.g. `"fcitx5"`, `"ibus"`).
    pub input_method: Option<String>,
}

/// One entry of `home.files`: where a managed `$HOME` file's content comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeFile {
    /// Inline content (a string, usually `"""..."""`).
    Text(String),
    /// A path literal (`./dotfiles/niri/config.kdl`), resolved against the directory of the
    /// `.graft` file and read at `graft home switch`. A directory is linked file by file.
    Source(String),
}

impl From<&str> for HomeFile {
    fn from(s: &str) -> Self {
        HomeFile::Text(s.to_string())
    }
}

fn value_to_home_file(v: &Value) -> HomeFile {
    match v {
        Value::Path(p) => HomeFile::Source(p.clone()),
        other => HomeFile::Text(value_to_plain_string(other)),
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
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
    Home(HomeSpec),
    Closure {
        params: Rc<Vec<String>>,
        body: Rc<Expr>,
        env: Env,
    },
    Builtin(String),
}

/// Evaluation-time size caps, so a runaway `++` doubling fails cleanly instead of OOM.
const MAX_STRING_BYTES: usize = 64 << 20;
const MAX_LIST_LEN: usize = 10_000_000;

/// Evaluation environment: a persistent linked list of local bindings (`let`, lambda
/// parameters, match binders) over a shared map of top-level bindings. Cloning is O(1)
/// and `insert` pushes a frame without copying anything, so closures can capture and
/// apply environments cheaply no matter how many (or how large) the globals are.
#[derive(Clone, Default)]
pub struct Env {
    base: Rc<BTreeMap<String, Value>>,
    frames: Option<Rc<Frame>>,
}

struct Frame {
    name: String,
    value: Value,
    next: Option<Rc<Frame>>,
}

impl Env {
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds `name` in a new innermost frame (shadowing any outer binding).
    pub fn insert(&mut self, name: String, value: Value) {
        self.frames = Some(Rc::new(Frame {
            name,
            value,
            next: self.frames.take(),
        }));
    }

    /// Binds a top-level name in the shared base map (copy-on-write if captured).
    pub fn insert_global(&mut self, name: String, value: Value) {
        debug_assert!(self.frames.is_none(), "globals must not have local frames");
        Rc::make_mut(&mut self.base).insert(name, value);
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        let mut cur = self.frames.as_deref();
        while let Some(f) = cur {
            if f.name == name {
                return Some(&f.value);
            }
            cur = f.next.as_deref();
        }
        self.base.get(name)
    }

    pub fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
}

impl Drop for Env {
    // Unlink long frame chains iteratively so dropping them cannot overflow the stack.
    fn drop(&mut self) {
        let mut cur = self.frames.take();
        while let Some(rc) = cur {
            match Rc::try_unwrap(rc) {
                Ok(mut frame) => cur = frame.next.take(),
                Err(_) => break,
            }
        }
    }
}

impl fmt::Debug for Env {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut locals = Vec::new();
        let mut cur = self.frames.as_deref();
        while let Some(fr) = cur {
            locals.push(fr.name.as_str());
            cur = fr.next.as_deref();
        }
        f.debug_struct("Env")
            .field("locals", &locals)
            .field("globals", &self.base.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// A record whose fields are already-evaluated values (built by `fromEntries`/`mapValues`).
fn record_from_values(values: BTreeMap<String, Value>) -> Value {
    let mut fields = BTreeMap::new();
    let mut closure_env = Env::new();
    for (i, (k, v)) in values.into_iter().enumerate() {
        // NUL-prefixed names can never collide with identifiers in source.
        let var = format!("\0field{}", i);
        fields.insert(k, Expr::new(ExprKind::Var(var.clone()), Span::new(0, 0)));
        closure_env.insert(var, v);
    }
    Value::Record(OpenRecord {
        layers: vec![RecordLayer {
            fields,
            closure_env,
        }],
    })
}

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
                write!(f, "App<{}:{}>([{}])", a.mode.label(), a.env.domain, names.join(", "))
            }
            Value::Shell(s) => {
                let env_str = s
                    .env
                    .as_ref()
                    .map(|e| format!("{}", Value::Env(e.clone())))
                    .unwrap_or_else(|| "none".into());
                if s.scripts.is_empty() {
                    write!(
                        f,
                        "Shell {{ env = {}, tools = {} app(s), vars = {} }}",
                        env_str,
                        s.tools.len(),
                        s.vars.len()
                    )
                } else {
                    write!(
                        f,
                        "Shell {{ env = {}, tools = {} app(s), vars = {}, scripts = {} }}",
                        env_str,
                        s.tools.len(),
                        s.vars.len(),
                        s.scripts.len()
                    )
                }
            }
            Value::Build(b) => write!(f, "Build {{ name = \"{}\", run = cmd \"{}\" }}", b.name, b.run.rendered),
            Value::System(s) => write!(
                f,
                "System {{ hostname = \"{}\", base = {}, apps = {} isolated, builds = {}, users = {}, services = {}, files = {} }}",
                s.hostname,
                Value::Env(s.base.clone()),
                s.apps.len(),
                s.builds.len(),
                s.users.len(),
                s.services.len(),
                s.files.len()
            ),
            Value::Home(h) => write!(
                f,
                "Home {{ username = \"{}\", home_dir = \"{}\", packages = {}, builds = {}, files = {}, vars = {} }}",
                h.username,
                h.home_dir,
                h.packages.len(),
                h.builds.len(),
                h.files.len(),
                h.vars.len()
            ),
            Value::Closure { params, .. } => write!(f, "<fn({})>", params.join(", ")),
            Value::Builtin(name) => write!(f, "<builtin {}>", name),
        }
    }
}

impl Value {
    /// Converts an evaluated Graft `Value` into a structured `serde_json::Value` for
    /// `graft eval --json` and programmatic tooling.
    pub fn to_json(&self) -> Result<serde_json::Value, Diagnostic> {
        use serde_json::{json, Map, Value as JVal};
        match self {
            Value::Int(n) => Ok(json!(n)),
            Value::Bool(b) => Ok(json!(b)),
            Value::Str(s) => Ok(json!(s)),
            Value::Path(p) => Ok(json!(p)),
            Value::Cmd(c) => Ok(json!(c.rendered)),
            Value::List(items) => {
                let mut arr = Vec::with_capacity(items.len());
                for it in items {
                    arr.push(it.to_json()?);
                }
                Ok(JVal::Array(arr))
            }
            Value::Record(rec) => {
                let eval = Evaluator::new();
                let map = eval.force_record_to_map(rec)?;
                let mut obj = Map::new();
                for (k, v) in map {
                    obj.insert(k, v.to_json()?);
                }
                Ok(JVal::Object(obj))
            }
            Value::Module(m) => {
                let mut obj = Map::new();
                for (k, v) in m {
                    obj.insert(k.clone(), v.to_json()?);
                }
                Ok(JVal::Object(obj))
            }
            Value::Registry(d) => Ok(json!({
                "type": "Registry",
                "provider": d.provider,
                "release": d.release,
                "arch": d.arch,
            })),
            Value::Pkg(p) => Ok(json!({
                "type": "Pkg",
                "domain": p.domain.to_string(),
                "name": p.name,
                "version_req": p.version_req,
                "archive": p.archive.as_ref().map(|a| json!({
                    "url": a.url,
                    "sha256": a.sha256,
                    "version": a.version,
                    "strip": a.strip,
                    "prefix": p.mount_prefix(),
                    "sig_url": a.sig_url,
                    "key_path": a.key_path,
                })),
            })),
            Value::Env(e) => Ok(json!({
                "type": "Env",
                "domain": e.domain.to_string(),
                "packages": e.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
            })),
            Value::App(a) => Ok(json!({
                "type": "App",
                "mode": a.mode,
                "canonical_hash": a.canonical_hash(),
                "domain": a.env.domain.to_string(),
                "primary_pkg": a.primary_pkg,
                "packages": a.env.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
            })),
            Value::Shell(s) => Ok(json!({
                "type": "Shell",
                "env": s.env.as_ref().map(|e| json!({
                    "domain": e.domain.to_string(),
                    "packages": e.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
                })),
                "tools": s.tools.iter().map(|a| json!({
                    "domain": a.env.domain.to_string(),
                    "primary_pkg": a.primary_pkg,
                    "packages": a.env.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "inputs": s.inputs.iter().map(|b| &b.name).collect::<Vec<_>>(),
                "vars": s.vars,
                "hook": s.hook,
                "scripts": s.scripts,
            })),
            Value::Build(b) => Ok(json!({
                "type": "Build",
                "name": b.name,
                "main": b.main,
                "src": b.src,
                "run": b.run.rendered,
                "network": b.network,
                "vars": b.vars,
                "toolchain": b.toolchain.as_ref().map(|e| json!({
                    "domain": e.domain.to_string(),
                    "packages": e.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
                })),
                "inputs": b.inputs.iter().map(|d| &d.name).collect::<Vec<_>>(),
            })),
            Value::System(s) => Ok(json!({
                "type": "System",
                "hostname": s.hostname,
                "base": {
                    "domain": s.base.domain.to_string(),
                    "packages": s.base.packages.iter().map(|p| &p.name).collect::<Vec<_>>(),
                },
                "apps": s.apps.len(),
                "builds": s.builds.iter().map(|b| &b.name).collect::<Vec<_>>(),
                "files": s.files.keys().collect::<Vec<_>>(),
                "services": s.services.keys().collect::<Vec<_>>(),
            })),
            Value::Home(h) => Ok(json!({
                "type": "Home",
                "username": h.username,
                "home_dir": h.home_dir,
                "packages": h.packages.len(),
                "builds": h.builds.iter().map(|b| &b.name).collect::<Vec<_>>(),
                "files": h.files.keys().collect::<Vec<_>>(),
                "vars": h.vars,
            })),
            Value::Closure { params, .. } => Ok(json!(format!("<fn({})>", params.join(", ")))),
            Value::Builtin(name) => Ok(json!(format!("<builtin {}>", name))),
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
    loading: Vec<PathBuf>,
    active_fields: RefCell<Vec<(usize, String)>>,
}

impl Default for Evaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl Evaluator {
    pub fn new() -> Self {
        Self::with_base_dir(None)
    }

    pub fn with_base_dir(base_dir: Option<PathBuf>) -> Self {
        let mut globals = Env::new();
        for name in [
            "compose",
            "isolate",
            "sandbox",
            "shell",
            "build",
            "pkgbuild",
            "archive",
            "github",
            "system",
            "home",
            "map",
            "filter",
            "any",
            "all",
            "values",
            "fromEntries",
            "mapValues",
            "contains",
            "len",
            "toString",
            "split",
            "join",
            "replace",
            "trim",
            "startsWith",
            "endsWith",
            "keys",
            "unique",
            "flatten",
            "assert",
            "foldl",
            "range",
            "optionals",
            "has",
            "getOr",
            "upper",
            "lower",
            "sort",
            "reverse",
            "head",
            "tail",
        ] {
            globals.insert_global(name.to_string(), Value::Builtin(name.to_string()));
        }
        globals.insert_global(
            "hostArch".to_string(),
            Value::Str(crate::lang::types::default_arch().to_string()),
        );
        Self {
            globals,
            base_dir,
            loading: Vec::new(),
            active_fields: RefCell::new(Vec::new()),
        }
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
                    crate::registry::register_signature_policies(&domain);
                    let val = Value::Registry(domain);
                    self.globals.insert_global(alias.clone(), val.clone());
                    bindings.insert(alias.clone(), val);
                }
                Item::ImportFile { alias, path, span } => {
                    let mod_path = resolve_import_path(self.base_dir.as_deref(), path);
                    let canon = fs::canonicalize(&mod_path).unwrap_or_else(|_| mod_path.clone());
                    if self.loading.contains(&canon) {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("cyclic module import detected: '{}'", path),
                            *span,
                        ));
                    }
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
                    sub_eval.loading = self.loading.clone();
                    sub_eval.loading.push(canon);
                    let sub_out = sub_eval.eval_program(&sub_prog)?;
                    let val = Value::Module(sub_out.bindings);
                    self.globals.insert_global(alias.clone(), val.clone());
                    bindings.insert(alias.clone(), val);
                }
                Item::Let { name, value, .. } => {
                    let hash = value.canonical_hash();
                    let val = self.eval_expr(value, &self.globals, None, None)?;
                    self.globals.insert_global(name.clone(), val.clone());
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
            .unwrap_or_else(|| default_release_for_provider(provider).to_string());
        let arch = rec
            .get("arch")
            .and_then(|v| match v {
                Value::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| default_arch().to_string());
        let repos = match rec.get("repos") {
            None => Vec::new(),
            Some(v) => self.build_repo_sources(provider, v, span)?,
        };
        Ok(AbiDomain {
            provider: provider.to_string(),
            release,
            arch,
            repos: std::sync::Arc::new(repos),
        })
    }

    /// `pkgbuild { src = ./pkgbuilds/yay-bin, registry = arch, extra?, exclude?, check?, main? }`:
    /// a `Build` that runs `makepkg` on a vendored recipe, with a toolchain of `base-devel` plus
    /// the recipe's `.SRCINFO` dependencies resolved from the given Arch-family registry.
    fn eval_pkgbuild(&self, args: Vec<Value>, span: Span) -> Result<Value, Diagnostic> {
        let err = |msg: String| Diagnostic::new(DiagnosticKind::EvalError, msg, span);
        let rec = match args.into_iter().next() {
            Some(Value::Record(r)) => self.force_record_to_map(&r)?,
            _ => return Err(err("pkgbuild expects a record".into())),
        };
        for k in rec.keys() {
            if ![
                "src", "registry", "extra", "exclude", "check", "main", "vars",
            ]
            .contains(&k.as_str())
            {
                return Err(err(format!(
                    "pkgbuild: unknown field `{}` (allowed: src, registry, extra, exclude, check, main, vars)",
                    k
                )));
            }
        }
        let src = match rec.get("src") {
            Some(Value::Path(p)) | Some(Value::Str(p)) => p.clone(),
            _ => return Err(err(
                "pkgbuild.src must be the path of a recipe directory (e.g. ./pkgbuilds/yay-bin)"
                    .into(),
            )),
        };
        let domain = match rec.get("registry") {
            Some(Value::Registry(d)) if matches!(d.provider.as_str(), "arch" | "cachyos") => {
                d.clone()
            }
            Some(Value::Registry(d)) => {
                return Err(err(format!(
                    "pkgbuild.registry must be an Arch-family registry (arch or cachyos), got {}",
                    d
                )))
            }
            _ => {
                return Err(err(
                    "pkgbuild.registry is required (e.g. `registry = arch`)".into(),
                ))
            }
        };
        let check = matches!(rec.get("check"), Some(Value::Bool(true)));
        let dir = resolve_import_path(self.base_dir.as_deref(), &src);
        let info = crate::registry::pkgbuild::read_recipe(&dir, &domain.arch).map_err(err)?;
        let mut exclude: Vec<String> = Vec::new();
        if let Some(v) = rec.get("exclude") {
            let Value::List(items) = v else {
                return Err(err(
                    "pkgbuild.exclude must be a list of package names".into()
                ));
            };
            for it in items {
                exclude.push(value_to_plain_string(it));
            }
        }
        let mut names: Vec<String> = vec!["base-devel".into()];
        let mut deps: Vec<&String> = info.depends.iter().chain(info.makedepends.iter()).collect();
        if check {
            deps.extend(info.checkdepends.iter());
        }
        for d in deps {
            let bare = crate::registry::strip_version_constraint(d);
            if exclude.iter().any(|e| e == bare) || names.iter().any(|n| n == d) {
                continue;
            }
            names.push(d.clone());
        }
        let mut packages: Vec<PkgRef> = names
            .into_iter()
            .map(|name| PkgRef {
                domain: domain.clone(),
                name,
                version_req: None,
                archive: None,
            })
            .collect();
        let mut tc_domain = domain.clone();
        let extra: Vec<PkgRef> = match rec.get("extra") {
            None => Vec::new(),
            Some(Value::Env(e)) => e.packages.clone(),
            Some(Value::Pkg(p)) => vec![p.clone()],
            Some(Value::List(items)) => {
                let mut v = Vec::new();
                for it in items {
                    match it {
                        Value::Pkg(p) => v.push(p.clone()),
                        other => {
                            return Err(err(format!(
                                "pkgbuild.extra items must be Pkg, got {}",
                                other
                            )))
                        }
                    }
                }
                v
            }
            Some(other) => {
                return Err(err(format!(
                    "pkgbuild.extra must be Env or List<Pkg>, got {}",
                    other
                )))
            }
        };
        for p in extra {
            if p.domain != domain {
                return Err(err(format!(
                    "ABI domain mismatch in pkgbuild.extra: {} vs {}",
                    domain, p.domain
                )));
            }
            tc_domain.merge_repos(&p.domain);
            packages.push(p);
        }
        let mut vars = BTreeMap::new();
        if let Some(Value::Record(vr)) = rec.get("vars") {
            for (k, v) in self.force_record_to_map(vr)? {
                vars.insert(k, value_to_plain_string(&v));
            }
        }
        Ok(Value::Build(BuildSpec {
            name: info.pkgnames[0].clone(),
            toolchain: Some(EnvSpec {
                domain: tc_domain,
                packages,
            }),
            src: Some(src),
            run: CmdSpec {
                rendered: crate::registry::pkgbuild::makepkg_script(check),
                referenced_pkgs: Vec::new(),
                referenced_paths: Vec::new(),
            },
            main: rec.get("main").map(value_to_plain_string),
            vars,
            inputs: Vec::new(),
            // makepkg downloads `source=()`; integrity comes from the recipe's checksums.
            network: true,
            source_dir: self.base_dir.clone(),
        }))
    }

    /// Evaluates `archive { url, sha256, name?, version?, strip?, domain?, arch?, sig?, key? }`
    /// or `github { repo, tag, asset, sha256, name?, strip?, domain?, arch?, sig?, key?, base_url? }`
    /// into a `Value::Pkg(PkgRef)` carrying an `ArchiveSpec`.
    fn eval_archive(
        &self,
        is_github: bool,
        args: Vec<Value>,
        span: Span,
    ) -> Result<Value, Diagnostic> {
        let fn_name = if is_github { "github" } else { "archive" };
        let err = |msg: String| Diagnostic::new(DiagnosticKind::EvalError, msg, span);
        let verr = |msg: String| Diagnostic::new(DiagnosticKind::ValidationError, msg, span);

        let rec = match args.into_iter().next() {
            Some(Value::Record(r)) => self.force_record_to_map(&r)?,
            _ => return Err(err(format!("{} expects a record", fn_name))),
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
        for k in rec.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(err(format!(
                    "{}: unknown field `{}` (allowed: {})",
                    fn_name,
                    k,
                    allowed.join(", ")
                )));
            }
        }

        let explicit_arch = match rec.get("arch") {
            None => None,
            Some(Value::Str(s)) if !s.is_empty() => Some(s.clone()),
            Some(other) => {
                return Err(err(format!(
                    "{}.arch must be a non-empty String, got {}",
                    fn_name, other
                )))
            }
        };

        let domain = match rec.get("domain") {
            Some(Value::Registry(d)) => {
                if let Some(ref a) = explicit_arch {
                    if a != &d.arch {
                        return Err(verr(format!(
                            "{}.arch ('{}') does not match domain architecture ('{}' from {})",
                            fn_name, a, d.arch, d
                        )));
                    }
                }
                d.clone()
            }
            Some(other) => {
                return Err(err(format!(
                    "{}.domain must be a Registry (e.g. `domain = debian`), got {}",
                    fn_name, other
                )))
            }
            None => AbiDomain::new(
                "archive",
                "standalone",
                explicit_arch.unwrap_or_else(|| default_arch().to_string()),
            ),
        };
        let target_arch = domain.arch.clone();

        let resolve_arch_str = |field: &str, val: &Value| -> Result<String, Diagnostic> {
            match val {
                Value::Str(s) => Ok(s.replace("$arch", &target_arch)),
                Value::Record(r) => {
                    let map = self.force_record_to_map(r)?;
                    let alias = crate::lang::types::arch_alias(&target_arch);
                    let entry = map
                        .get(&target_arch)
                        .or_else(|| alias.and_then(|a| map.get(a)));
                    match entry {
                        Some(Value::Str(s)) => Ok(s.replace("$arch", &target_arch)),
                        Some(other) => Err(err(format!(
                            "{}.{}.{} must be String, got {}",
                            fn_name, field, target_arch, other
                        ))),
                        None => {
                            let avail: Vec<&str> = map.keys().map(String::as_str).collect();
                            Err(verr(format!(
                                "{}.{} has no entry for architecture '{}' (available: {})",
                                fn_name,
                                field,
                                target_arch,
                                avail.join(", ")
                            )))
                        }
                    }
                }
                other => Err(err(format!(
                    "{}.{} must be String or per-arch record, got {}",
                    fn_name, field, other
                ))),
            }
        };

        let (url, default_name, default_version, gh_base) = if is_github {
            let repo = match rec.get("repo") {
                Some(Value::Str(s)) => s.trim().to_string(),
                _ => {
                    return Err(err(
                        "github.repo is required (e.g. \"llvm/llvm-project\")".into()
                    ))
                }
            };
            let parts: Vec<&str> = repo.split('/').collect();
            if parts.len() != 2
                || parts[0].is_empty()
                || parts[1].is_empty()
                || repo.contains("..")
                || repo
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '?' | '#'))
            {
                return Err(verr(format!(
                    "github.repo must be \"owner/repo\", got '{}'",
                    repo
                )));
            }
            let tag = match rec.get("tag") {
                Some(Value::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    return Err(err(
                        "github.tag is required (e.g. \"llvmorg-23.1.3\")".into()
                    ))
                }
            };
            if tag.contains("..")
                || tag
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '?' | '#'))
            {
                return Err(verr(format!("invalid github.tag '{}'", tag)));
            }
            let asset_val = rec.get("asset").ok_or_else(|| {
                err("github.asset is required (filename or per-arch record)".into())
            })?;
            let asset = resolve_arch_str("asset", asset_val)?;
            if asset.is_empty()
                || asset.contains("..")
                || asset.contains('/')
                || asset
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '?' | '#'))
            {
                return Err(verr(format!("invalid github.asset '{}'", asset)));
            }
            let base = match rec.get("base_url") {
                Some(Value::Str(s)) if !s.trim().is_empty() => {
                    s.trim().trim_end_matches('/').to_string()
                }
                Some(other) => {
                    return Err(err(format!(
                        "github.base_url must be a non-empty String, got {}",
                        other
                    )))
                }
                None => std::env::var("GRAFT_GITHUB_BASE_URL")
                    .ok()
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "https://github.com".to_string()),
            };
            let release_base = format!("{}/{}/releases/download/{}", base, repo, tag);
            let full_url = format!("{}/{}", release_base, asset);
            (full_url, parts[1].to_string(), tag, Some(release_base))
        } else {
            let url_val = rec.get("url").ok_or_else(|| {
                err("archive.url is required (URL string or per-arch record)".into())
            })?;
            let url = resolve_arch_str("url", url_val)?;
            let dname = crate::registry::archive::derive_archive_name(&url);
            let dver = match rec.get("version") {
                Some(Value::Str(s)) if !s.is_empty() => s.clone(),
                Some(other) => {
                    return Err(err(format!(
                        "archive.version must be a non-empty String, got {}",
                        other
                    )))
                }
                None => "archive".to_string(),
            };
            (url, dname, dver, None)
        };

        if !(url.starts_with("https://")
            || url.starts_with("http://")
            || url.starts_with("file://"))
        {
            return Err(verr(format!(
                "{}.url must start with https://, http://, or file:// (got '{}')",
                fn_name, url
            )));
        }

        let sha_val = rec.get("sha256").ok_or_else(|| {
            err(format!(
                "{}.sha256 is required (provide 64 hex chars, or \"\" to compute on fetch)",
                fn_name
            ))
        })?;
        let normalize_sha = |field: &str, raw: &str| -> Result<String, Diagnostic> {
            let trimmed = raw.trim();
            let norm = trimmed
                .strip_prefix("sha256:")
                .unwrap_or(trimmed)
                .to_ascii_lowercase();
            if !norm.is_empty()
                && (norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(verr(format!(
                    "{}.{} must be 64 hex characters (or \"\" to print the actual hash on first fetch), got '{}'",
                    fn_name, field, raw
                )));
            }
            Ok(norm)
        };
        // Check every architecture's hash, not only this machine's, so a typo in another
        // architecture's entry fails here instead of on that machine.
        if let Value::Record(r) = sha_val {
            for (arch, v) in self.force_record_to_map(r)? {
                if let Value::Str(s) = v {
                    normalize_sha(&format!("sha256.{}", arch), &s)?;
                }
            }
        }
        let raw_sha = resolve_arch_str("sha256", sha_val)?;
        let norm_sha = normalize_sha("sha256", &raw_sha)?;

        let name = match rec.get("name") {
            Some(Value::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(other) => {
                return Err(err(format!(
                    "{}.name must be a non-empty String, got {}",
                    fn_name, other
                )))
            }
            None => default_name,
        };

        let strip = match rec.get("strip") {
            None | Some(Value::Bool(false)) => 0u32,
            Some(Value::Bool(true)) => 1u32,
            Some(Value::Int(n)) if (0..=16).contains(n) => *n as u32,
            Some(other) => {
                return Err(verr(format!(
                    "{}.strip must be Bool or Int in 0..=16, got {}",
                    fn_name, other
                )))
            }
        };

        let key_path = match rec.get("key") {
            None => None,
            Some(Value::Path(p)) | Some(Value::Str(p)) => {
                let resolved = resolve_import_path(self.base_dir.as_deref(), p);
                let canon = fs::canonicalize(&resolved).map_err(|e| {
                    err(format!(
                        "{}.key '{}' is not readable: {}",
                        fn_name,
                        resolved.display(),
                        e
                    ))
                })?;
                Some(canon.to_string_lossy().into_owned())
            }
            Some(other) => {
                return Err(err(format!(
                    "{}.key must be a Path or String, got {}",
                    fn_name, other
                )))
            }
        };

        let sig_url = match rec.get("sig") {
            None => key_path.as_ref().map(|_| format!("{}.sig", url)),
            Some(v) => {
                if key_path.is_none() {
                    return Err(verr(format!(
                        "{}.sig requires `key` (path to the signer's OpenPGP public key)",
                        fn_name
                    )));
                }
                let raw_sig = resolve_arch_str("sig", v)?;
                let full_sig = if raw_sig.starts_with("https://")
                    || raw_sig.starts_with("http://")
                    || raw_sig.starts_with("file://")
                {
                    raw_sig
                } else if let Some(ref base) = gh_base {
                    format!("{}/{}", base, raw_sig.trim_start_matches('/'))
                } else {
                    return Err(verr(format!(
                        "{}.sig must start with https://, http://, or file:// (got '{}')",
                        fn_name, raw_sig
                    )));
                };
                Some(full_sig)
            }
        };

        if let (Some(ref kp), Some(ref su)) = (&key_path, &sig_url) {
            crate::registry::archive::register_archive_signature_policy(&url, Path::new(kp), su);
        }

        Ok(Value::Pkg(PkgRef {
            domain,
            name,
            version_req: None,
            archive: Some(ArchiveSpec {
                url,
                sha256: norm_sha,
                version: default_version,
                strip,
                sig_url,
                key_path,
            }),
        }))
    }

    /// Parses `repos = [ { name, url, suite, components, key }, ... ]` of a registry import.
    fn build_repo_sources(
        &self,
        provider: &str,
        val: &Value,
        span: Span,
    ) -> Result<Vec<RepoSource>, Diagnostic> {
        let err = |msg: String| Diagnostic::new(DiagnosticKind::EvalError, msg, span);
        let Value::List(items) = val else {
            return Err(err(format!(
                "registry.{}: `repos` must be a list of records",
                provider
            )));
        };
        let apt = matches!(provider, "debian" | "ubuntu");
        let simple_url = matches!(
            provider,
            "arch" | "cachyos" | "fedora" | "opensuse" | "void"
        );
        if !apt && !simple_url {
            return Err(err(format!(
                "registry.{} does not support extra `repos` (supported by debian, ubuntu, arch, cachyos, fedora, opensuse, void)",
                provider
            )));
        }
        let mut out: Vec<RepoSource> = Vec::new();
        for item in items {
            let Value::Record(r) = item else {
                return Err(err(format!(
                    "registry.{}: every `repos` entry must be a record",
                    provider
                )));
            };
            let fields = self.force_record_to_map(r)?;
            for k in fields.keys() {
                let allowed: &[&str] = if apt {
                    &["name", "url", "suite", "components", "key"]
                } else if matches!(provider, "fedora" | "opensuse" | "void") {
                    // RPM-MD repos verify `repodata/repomd.xml.asc` against `key`;
                    // Void repos verify `.xbps.sig2` against PEM public `key`.
                    &["name", "url", "key"]
                } else {
                    &["name", "url"]
                };
                if !allowed.contains(&k.as_str()) {
                    return Err(err(format!(
                        "registry.{}: unknown repo field `{}` (allowed: {})",
                        provider,
                        k,
                        allowed.join(", ")
                    )));
                }
            }
            let get_str = |k: &str| -> Result<Option<String>, Diagnostic> {
                match fields.get(k) {
                    None => Ok(None),
                    Some(Value::Str(s)) => Ok(Some(s.clone())),
                    Some(Value::Path(p)) if k == "key" => Ok(Some(p.clone())),
                    Some(other) => Err(err(format!(
                        "registry.{}: repo field `{}` must be a string, got {}",
                        provider, k, other
                    ))),
                }
            };
            let name = get_str("name")?
                .ok_or_else(|| err(format!("registry.{}: every repo needs a `name`", provider)))?;
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(err(format!(
                    "registry.{}: invalid repo name '{}' (use letters, digits, '-', '_', '.')",
                    provider, name
                )));
            }
            if out.iter().any(|r| r.name == name) {
                return Err(err(format!(
                    "registry.{}: duplicate repo name '{}'",
                    provider, name
                )));
            }
            let url = get_str("url")?.ok_or_else(|| {
                err(format!(
                    "registry.{}: repo '{}' needs a `url`",
                    provider, name
                ))
            })?;
            if !(url.starts_with("https://")
                || url.starts_with("http://")
                || url.starts_with("file://"))
            {
                return Err(err(format!(
                    "registry.{}: repo '{}' url must start with https://, http:// or file:// (got '{}')",
                    provider, name, url
                )));
            }
            let mut src = RepoSource {
                name: name.clone(),
                url: url.trim_end_matches('/').to_string(),
                ..Default::default()
            };
            if apt {
                src.suite = get_str("suite")?.ok_or_else(|| {
                    err(format!(
                        "registry.{}: apt repo '{}' needs a `suite` (e.g. \"trixie\", \"stable\")",
                        provider, name
                    ))
                })?;
                src.components = match fields.get("components") {
                    None => vec!["main".to_string()],
                    Some(Value::List(cs)) => {
                        let mut v = Vec::new();
                        for c in cs {
                            match c {
                                Value::Str(s) if !s.is_empty() => v.push(s.clone()),
                                other => {
                                    return Err(err(format!(
                                        "registry.{}: repo '{}' components must be non-empty strings, got {}",
                                        provider, name, other
                                    )))
                                }
                            }
                        }
                        v
                    }
                    Some(other) => {
                        return Err(err(format!(
                            "registry.{}: repo '{}' components must be a list of strings, got {}",
                            provider, name, other
                        )))
                    }
                };
            }
            if let Some(k) = get_str("key")? {
                let p = resolve_import_path(self.base_dir.as_deref(), &k);
                let p = fs::canonicalize(&p).map_err(|e| {
                    err(format!(
                        "registry.{}: key for repo '{}' not readable ({}): {}",
                        provider,
                        name,
                        p.display(),
                        e
                    ))
                })?;
                src.key = Some(p.to_string_lossy().into_owned());
            }
            out.push(src);
        }
        Ok(out)
    }

    pub fn force_record_to_map(
        &self,
        rec: &OpenRecord,
    ) -> Result<BTreeMap<String, Value>, Diagnostic> {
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

    fn parse_shell_scripts(
        &self,
        val: &Value,
        span: Span,
    ) -> Result<BTreeMap<String, ShellScript>, Diagnostic> {
        let Value::Record(rec) = val else {
            return Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("shell.scripts must be a record, got {}", val),
                span,
            ));
        };
        let mut scripts = BTreeMap::new();
        for (name, entry) in self.force_record_to_map(rec)? {
            if name.is_empty()
                || name == "."
                || name == ".."
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            {
                return Err(Diagnostic::new(
                    DiagnosticKind::ValidationError,
                    format!(
                        "invalid shell.scripts name '{}': use ASCII letters, digits, '_', '-', '.', or ':'",
                        name
                    ),
                    span,
                ));
            }
            let script = match entry {
                Value::Str(s) => ShellScript {
                    exec: s,
                    desc: None,
                },
                Value::Cmd(c) => ShellScript {
                    exec: c.rendered,
                    desc: None,
                },
                Value::Record(r) => {
                    let fields = self.force_record_to_map(&r)?;
                    let exec_val = fields
                        .get("exec")
                        .or_else(|| fields.get("run"))
                        .ok_or_else(|| {
                            Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!(
                                    "shell.scripts.{} record must define `exec` (String or Cmd)",
                                    name
                                ),
                                span,
                            )
                        })?;
                    let exec = match exec_val {
                        Value::Str(s) => s.clone(),
                        Value::Cmd(c) => c.rendered.clone(),
                        other => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!(
                                    "shell.scripts.{}.exec must be String or Cmd, got {}",
                                    name, other
                                ),
                                span,
                            ));
                        }
                    };
                    let desc = match fields.get("desc").or_else(|| fields.get("description")) {
                        Some(Value::Str(s)) => Some(s.clone()),
                        Some(other) => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!(
                                    "shell.scripts.{}.desc must be String, got {}",
                                    name, other
                                ),
                                span,
                            ));
                        }
                        None => None,
                    };
                    ShellScript { exec, desc }
                }
                other => {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!(
                            "shell.scripts.{} must be String, Cmd, or {{ exec, desc? }}, got {}",
                            name, other
                        ),
                        span,
                    ));
                }
            };
            scripts.insert(name, script);
        }
        Ok(scripts)
    }

    /// Evaluate a single field of an `OpenRecord` with true lazy fixed-point semantics:
    /// - `self` points to the FULL merged `OpenRecord`
    /// - `super` points to the prefix of layers BEFORE the layer that defined this field
    /// - Evaluates top-down so shadowed non-record layers are never forced unnecessarily
    /// - If multiple layers define the same field as records, they recursively deep-merge
    /// - Detects cyclic `self` references cleanly instead of overflowing the stack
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

        let key = (rec.layers.len(), field.to_string());
        {
            let stack = self.active_fields.borrow();
            if stack.len() >= MAX_FIELD_DEPTH {
                return Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!(
                        "maximum record evaluation depth ({}) exceeded while evaluating '{}'",
                        MAX_FIELD_DEPTH, field
                    ),
                    span,
                ));
            }
            if stack.contains(&key) {
                let chain: Vec<&str> = stack
                    .iter()
                    .map(|(_, f)| f.as_str())
                    .chain(std::iter::once(field))
                    .collect();
                return Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("cyclic self-reference detected: {}", chain.join(" -> ")),
                    span,
                ));
            }
        }
        self.active_fields.borrow_mut().push(key);

        let result = (|| {
            let self_val = Rc::new(rec.clone());
            // Evaluate the highest-precedence layer first. If it produces a non-record value,
            // shadowed lower layers are skipped completely (unless accessed via `super`).
            let top_idx = *matching_indices.last().unwrap();
            let top_val = self.eval_layer_field(rec, &self_val, top_idx, field)?;
            let Value::Record(top_rec) = top_val else {
                return Ok(top_val);
            };

            // Deep-merge any lower layers that also evaluate to records (preserving base -> override order).
            let mut merged_layers: Vec<RecordLayer> = Vec::new();
            for &idx in &matching_indices[..matching_indices.len() - 1] {
                if let Value::Record(lower) = self.eval_layer_field(rec, &self_val, idx, field)? {
                    merged_layers.extend(lower.layers);
                } else {
                    // A non-record base layer is completely replaced by subsequent record layers.
                    merged_layers.clear();
                }
            }
            merged_layers.extend(top_rec.layers);
            Ok(Value::Record(OpenRecord {
                layers: merged_layers,
            }))
        })();

        self.active_fields.borrow_mut().pop();
        result
    }

    fn eval_layer_field(
        &self,
        rec: &OpenRecord,
        self_val: &Rc<OpenRecord>,
        idx: usize,
        field: &str,
    ) -> Result<Value, Diagnostic> {
        let layer = &rec.layers[idx];
        let expr = &layer.fields[field];
        let super_rec = if idx > 0 {
            Some(Rc::new(OpenRecord {
                layers: rec.layers[..idx].to_vec(),
            }))
        } else {
            None
        };
        self.eval_expr(expr, &layer.closure_env, Some(self_val), super_rec.as_ref())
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
                                    if let Some(prefix) = pkg.mount_prefix() {
                                        rendered.push_str(&prefix);
                                    } else {
                                        rendered.push_str(&format!("/usr/bin/{}", pkg.name));
                                    }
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
            ExprKind::SuperRef => {
                super_rec
                    .map(|r| Value::Record((**r).clone()))
                    .ok_or_else(|| {
                        Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "'super' is not available (no base record layer)",
                            expr.span,
                        )
                    })
            }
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
                        archive: None,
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
                                archive: None,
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
                params: Rc::new(params.iter().map(|(n, _)| n.clone()).collect()),
                body: Rc::new((**body).clone()),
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
                    (UnaryOp::Neg, Value::Int(n)) => {
                        n.checked_neg().map(Value::Int).ok_or_else(|| {
                            Diagnostic::new(
                                DiagnosticKind::EvalError,
                                "integer overflow in negation",
                                expr.span,
                            )
                        })
                    }
                    (UnaryOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "invalid unary operand",
                        expr.span,
                    )),
                }
            }
            ExprKind::Binary {
                op: BinaryOp::Pipe,
                left,
                right,
            } => self.eval_expr(
                &Expr::pipe_call(left, right, expr.span),
                env,
                self_rec,
                super_rec,
            ),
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
            (BinaryOp::Add, Value::Int(a), Value::Int(b)) => {
                a.checked_add(b).map(Value::Int).ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "integer overflow in addition",
                        span,
                    )
                })
            }
            (BinaryOp::Sub, Value::Int(a), Value::Int(b)) => {
                a.checked_sub(b).map(Value::Int).ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "integer overflow in subtraction",
                        span,
                    )
                })
            }
            (BinaryOp::Mul, Value::Int(a), Value::Int(b)) => {
                a.checked_mul(b).map(Value::Int).ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "integer overflow in multiplication",
                        span,
                    )
                })
            }
            (BinaryOp::Div, Value::Int(a), Value::Int(b)) => {
                if b == 0 {
                    Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "division by zero",
                        span,
                    ))
                } else {
                    a.checked_div(b).map(Value::Int).ok_or_else(|| {
                        Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "integer overflow in division",
                            span,
                        )
                    })
                }
            }
            (BinaryOp::Mod, Value::Int(a), Value::Int(b)) => {
                if b == 0 {
                    Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "modulo by zero",
                        span,
                    ))
                } else {
                    a.checked_rem_euclid(b).map(Value::Int).ok_or_else(|| {
                        Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "integer overflow in modulo",
                            span,
                        )
                    })
                }
            }
            (BinaryOp::Concat, Value::Str(a), Value::Str(b)) => {
                if a.len() + b.len() > MAX_STRING_BYTES {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!(
                            "string concatenation exceeds {} MiB",
                            MAX_STRING_BYTES >> 20
                        ),
                        span,
                    ));
                }
                Ok(Value::Str(a + &b))
            }
            (BinaryOp::Concat, Value::List(mut a), Value::List(b)) => {
                if a.len() + b.len() > MAX_LIST_LEN {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("list concatenation exceeds {} elements", MAX_LIST_LEN),
                        span,
                    ));
                }
                a.extend(b);
                Ok(Value::List(a))
            }
            (BinaryOp::Merge, Value::Record(mut a), Value::Record(b)) => {
                a.layers.extend(b.layers);
                Ok(Value::Record(a))
            }
            (BinaryOp::Merge, Value::Env(mut a), Value::Env(b)) => {
                if a.domain != b.domain {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!(
                            "ABI domain mismatch: cannot merge Env<{}> with Env<{}>",
                            a.domain, b.domain
                        ),
                        span,
                    ));
                }
                for pkg in b.packages {
                    if !a
                        .packages
                        .iter()
                        .any(|p| p.name == pkg.name && p.archive == pkg.archive)
                    {
                        a.packages.push(pkg);
                    }
                }
                Ok(Value::Env(a))
            }
            (BinaryOp::Merge, Value::Shell(mut sh), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                if let Some(Value::Env(e)) = map.get("env") {
                    sh.env = Some(e.clone());
                }
                if let Some(Value::List(tools)) = map.get("tools") {
                    for t in tools {
                        if let Value::App(a) = t {
                            if a.is_sandbox() {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::ValidationError,
                                    format!(
                                        "shell.tools cannot contain sandbox(...) app '{}': devshells run inside a headless namespace without /dev/dri or Wayland",
                                        a.primary_pkg.as_deref().unwrap_or("app")
                                    ),
                                    span,
                                )
                                .with_help(
                                    "Use `isolate(...)` for CLI dev tools in `shell.tools`, or declare GUI apps with `sandbox(...)` in `system.apps` / `home.packages`",
                                ));
                            }
                            sh.tools.push(a.clone());
                        }
                    }
                }
                if let Some(Value::List(inps)) = map.get("inputs") {
                    for inp in inps {
                        if let Value::Build(dep) = inp {
                            sh.inputs.push(dep.clone());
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
                if let Some(scripts_val) = map.get("scripts") {
                    for (k, v) in self.parse_shell_scripts(scripts_val, span)? {
                        sh.scripts.insert(k, v);
                    }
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
                if let Some(Value::Bool(n)) = map.get("network") {
                    b.network = *n;
                }
                if let Some(Value::List(inps)) = map.get("inputs") {
                    for inp in inps {
                        if let Value::Build(dep) = inp {
                            b.inputs.push(dep.clone());
                        }
                    }
                }
                if let Some(Value::Record(vr)) = map.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        b.vars.insert(k, value_to_plain_string(&v));
                    }
                }
                Ok(Value::Build(b))
            }
            (BinaryOp::Merge, Value::System(mut sys), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                check_system_keys(map.keys(), span)?;
                if let Some(v) = map.get("hostname") {
                    sys.hostname = value_to_plain_string(v);
                }
                if let Some(v) = map.get("timezone") {
                    sys.timezone = Some(value_to_plain_string(v));
                }
                if let Some(Value::Record(lr)) = map.get("locale") {
                    let lm = self.force_record_to_map(lr)?;
                    sys.locale = Some(parse_locale_spec(&lm, sys.locale.as_ref(), self)?);
                }
                if let Some(Value::Record(br)) = map.get("bootloader") {
                    let bm = self.force_record_to_map(br)?;
                    sys.bootloader = Some(parse_bootloader_spec(&bm, sys.bootloader.as_ref()));
                }
                if let Some(Value::Record(kmr)) = map.get("kernel_modules") {
                    let km = self.force_record_to_map(kmr)?;
                    merge_kernel_modules(&mut sys.kernel_modules, &km);
                }
                if let Some(Value::Pkg(k)) = map.get("kernel") {
                    sys.kernel = Some(k.clone());
                }
                if let Some(fw_val) = map.get("firmware") {
                    if let Some(fw_env) = parse_firmware_env(fw_val, span)? {
                        match &mut sys.firmware {
                            Some(existing) if existing.domain == fw_env.domain => {
                                existing.packages.extend(fw_env.packages);
                            }
                            _ => sys.firmware = Some(fw_env),
                        }
                    }
                }
                if let Some(Value::Env(e)) = map.get("base") {
                    sys.base = e.clone();
                }
                if let Some(Value::List(extra_pkgs)) = map.get("extra_packages") {
                    for p in extra_pkgs {
                        if let Value::Pkg(pkg) = p {
                            if pkg.domain != sys.base.domain {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!(
                                        "ABI domain mismatch in system.extra_packages: base is {}, package '{}' is {}",
                                        sys.base.domain, pkg.name, pkg.domain
                                    ),
                                    span,
                                ));
                            }
                            sys.base.packages.push(pkg.clone());
                        }
                    }
                }
                if let Some(Value::List(apps)) = map.get("apps") {
                    for a in apps {
                        if let Value::App(app) = a {
                            sys.apps.push(app.clone());
                        }
                    }
                }
                if let Some(Value::List(builds)) = map.get("builds") {
                    for b in builds {
                        if let Value::Build(bspec) = b {
                            sys.builds.push(bspec.clone());
                        }
                    }
                }
                if let Some(Value::Record(fsr)) = map.get("filesystems") {
                    for (mount_point, fs_val) in self.force_record_to_map(fsr)? {
                        if let Value::Record(frec) = fs_val {
                            let fields = self.force_record_to_map(&frec)?;
                            sys.filesystems
                                .insert(mount_point, parse_filesystem_spec(&fields));
                        }
                    }
                }
                if let Some(Value::List(swaps)) = map.get("swap") {
                    for sw in swaps {
                        match sw {
                            Value::Str(s) | Value::Path(s) if !sys.swap.contains(s) => {
                                sys.swap.push(s.clone());
                            }
                            Value::Record(sr) => {
                                let sm = self.force_record_to_map(sr)?;
                                if let Some(dev) = sm.get("device") {
                                    let d = value_to_plain_string(dev);
                                    if !sys.swap.contains(&d) {
                                        sys.swap.push(d);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(Value::Record(ur)) = map.get("users") {
                    for (uname, uval) in self.force_record_to_map(ur)? {
                        if let Value::Record(urec) = uval {
                            let fields = self.force_record_to_map(&urec)?;
                            let prev = sys.users.get(&uname).cloned();
                            sys.users.insert(
                                uname.clone(),
                                parse_user_spec(&uname, &fields, prev.as_ref()),
                            );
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
                if let Some(v) = map.get("input_method") {
                    sys.input_method = Some(value_to_plain_string(v));
                }
                Ok(Value::System(sys))
            }
            (BinaryOp::Merge, Value::Home(mut home), Value::Record(rec)) => {
                let map = self.force_record_to_map(&rec)?;
                if let Some(v) = map.get("username") {
                    home.username = value_to_plain_string(v);
                }
                if let Some(v) = map.get("home_dir") {
                    home.home_dir = value_to_plain_string(v);
                }
                if let Some(v) = map.get("input_method") {
                    home.input_method = Some(value_to_plain_string(v));
                }
                if let Some(Value::Env(e)) = map.get("env") {
                    home.env = Some(e.clone());
                }
                if let Some(Value::List(pkgs)) = map.get("packages") {
                    for p in pkgs {
                        match p {
                            Value::App(a) => home.packages.push(a.clone()),
                            Value::Pkg(pkg) => home.packages.push(AppSpec {
                                env: EnvSpec {
                                    domain: pkg.domain.clone(),
                                    packages: vec![pkg.clone()],
                                },
                                primary_pkg: Some(pkg.name.clone()),
                                mode: AppMode::Isolate,
                            }),
                            _ => {}
                        }
                    }
                }
                if let Some(Value::List(builds)) = map.get("builds") {
                    for b in builds {
                        if let Value::Build(bspec) = b {
                            home.builds.push(bspec.clone());
                        }
                    }
                }
                if let Some(Value::Record(fr)) = map.get("files") {
                    for (k, v) in self.force_record_to_map(fr)? {
                        home.files.insert(k, value_to_home_file(&v));
                    }
                }
                if let Some(Value::Record(vr)) = map.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        home.vars.insert(k, value_to_plain_string(&v));
                    }
                }
                Ok(Value::Home(home))
            }
            (BinaryOp::Eq, a, b) => Ok(Value::Bool(values_equal(&a, &b))),
            (BinaryOp::Neq, a, b) => Ok(Value::Bool(!values_equal(&a, &b))),
            (BinaryOp::Lt, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a < b)),
            (BinaryOp::Le, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a <= b)),
            (BinaryOp::Gt, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a > b)),
            (BinaryOp::Ge, Value::Int(a), Value::Int(b)) => Ok(Value::Bool(a >= b)),
            (BinaryOp::Lt, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a < b)),
            (BinaryOp::Le, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a <= b)),
            (BinaryOp::Gt, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a > b)),
            (BinaryOp::Ge, Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a >= b)),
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
                for (p, a) in params.iter().zip(args) {
                    call_env.insert(p.clone(), a);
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
                            if let Some(d) = &mut domain {
                                if *d != p.domain {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::EvalError,
                                        format!(
                                            "ABI domain mismatch in compose: {} vs {}",
                                            d, p.domain
                                        ),
                                        span,
                                    ));
                                }
                                d.merge_repos(&p.domain);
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
                        mode: AppMode::Isolate,
                    }))
                }
                Some(Value::Env(e)) => Ok(Value::App(AppSpec {
                    env: e,
                    primary_pkg: None,
                    mode: AppMode::Isolate,
                })),
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "isolate expects Pkg or Env",
                    span,
                )),
            },
            "sandbox" => {
                let parse_opts =
                    |rec: &BTreeMap<String, Value>| -> Result<SandboxOptions, Diagnostic> {
                        let mut opts = SandboxOptions::default();
                        if let Some(v) = rec.get("gpu") {
                            match v {
                                Value::Bool(b) => opts.gpu = *b,
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::EvalError,
                                        format!("sandbox.gpu must be Bool, got {}", other),
                                        span,
                                    ))
                                }
                            }
                        }
                        if let Some(v) = rec.get("host_shell") {
                            match v {
                                Value::Bool(b) => opts.host_shell = *b,
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::EvalError,
                                        format!("sandbox.host_shell must be Bool, got {}", other),
                                        span,
                                    ))
                                }
                            }
                        }
                        if let Some(v) = rec.get("host_shell_args") {
                            match v {
                                Value::List(items) => {
                                    opts.host_shell_args =
                                        items.iter().map(value_to_plain_string).collect();
                                }
                                other => {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::EvalError,
                                        format!(
                                            "sandbox.host_shell_args must be List<String>, got {}",
                                            other
                                        ),
                                        span,
                                    ))
                                }
                            }
                        }
                        if opts.host_shell && opts.host_shell_args.is_empty() {
                            // Default POSIX-style `-e {}` when user opts into `host_shell = true`
                            // without specifying custom flags; terminal presets override via
                            // `host_shell_args` (e.g. `["--command={}"]` for ghostty).
                            opts.host_shell_args = vec!["-e".to_string(), "{}".to_string()];
                        }
                        Ok(opts)
                    };
                let mut iter = args.into_iter();
                let first = iter.next();
                let second = iter.next();
                match (first, second) {
                    (Some(Value::Pkg(p)), None) => {
                        let pname = p.name.clone();
                        let dom = p.domain.clone();
                        Ok(Value::App(AppSpec {
                            env: EnvSpec {
                                domain: dom,
                                packages: vec![p],
                            },
                            primary_pkg: Some(pname),
                            mode: AppMode::Sandbox(SandboxOptions::default()),
                        }))
                    }
                    (Some(Value::Env(e)), None) => Ok(Value::App(AppSpec {
                        env: e,
                        primary_pkg: None,
                        mode: AppMode::Sandbox(SandboxOptions::default()),
                    })),
                    (Some(Value::Record(r)), None) => {
                        let rec = self.force_record_to_map(&r)?;
                        let opts = parse_opts(&rec)?;
                        match rec.get("pkg").or_else(|| rec.get("env")) {
                            Some(Value::Pkg(p)) => Ok(Value::App(AppSpec {
                                env: EnvSpec {
                                    domain: p.domain.clone(),
                                    packages: vec![p.clone()],
                                },
                                primary_pkg: Some(p.name.clone()),
                                mode: AppMode::Sandbox(opts),
                            })),
                            Some(Value::Env(e)) => Ok(Value::App(AppSpec {
                                env: e.clone(),
                                primary_pkg: None,
                                mode: AppMode::Sandbox(opts),
                            })),
                            _ => Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                "sandbox record must contain `pkg` (Pkg) or `env` (Env)",
                                span,
                            )),
                        }
                    }
                    (Some(Value::Pkg(p)), Some(Value::Record(r))) => {
                        let rec = self.force_record_to_map(&r)?;
                        let opts = parse_opts(&rec)?;
                        let pname = p.name.clone();
                        let dom = p.domain.clone();
                        Ok(Value::App(AppSpec {
                            env: EnvSpec {
                                domain: dom,
                                packages: vec![p],
                            },
                            primary_pkg: Some(pname),
                            mode: AppMode::Sandbox(opts),
                        }))
                    }
                    (Some(Value::Env(e)), Some(Value::Record(r))) => {
                        let rec = self.force_record_to_map(&r)?;
                        let opts = parse_opts(&rec)?;
                        Ok(Value::App(AppSpec {
                            env: e,
                            primary_pkg: None,
                            mode: AppMode::Sandbox(opts),
                        }))
                    }
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "sandbox expects Pkg, Env, (Pkg|Env, opts), or { pkg|env, ... }",
                        span,
                    )),
                }
            }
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
                            Value::App(a) => {
                                if a.is_sandbox() {
                                    return Err(Diagnostic::new(
                                        DiagnosticKind::ValidationError,
                                        format!(
                                            "shell.tools cannot contain sandbox(...) app '{}': devshells run inside a headless namespace without /dev/dri or Wayland",
                                            a.primary_pkg.as_deref().unwrap_or("app")
                                        ),
                                        span,
                                    )
                                    .with_help(
                                        "Use `isolate(...)` for CLI dev tools in `shell.tools`, or declare GUI apps with `sandbox(...)` in `system.apps` / `home.packages`",
                                    ));
                                }
                                tools.push(a.clone());
                            }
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
                let mut inputs = Vec::new();
                if let Some(Value::List(items)) = rec.get("inputs") {
                    for it in items {
                        match it {
                            Value::Build(dep) => inputs.push(dep.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("shell.inputs item must be Build, got {}", other),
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
                let scripts = match rec.get("scripts") {
                    Some(v) => self.parse_shell_scripts(v, span)?,
                    None => BTreeMap::new(),
                };
                Ok(Value::Shell(ShellSpec {
                    env,
                    tools,
                    inputs,
                    vars,
                    hook,
                    scripts,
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
                let mut vars = BTreeMap::new();
                if let Some(Value::Record(vr)) = rec.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        vars.insert(k, value_to_plain_string(&v));
                    }
                }
                let mut inputs = Vec::new();
                if let Some(Value::List(items)) = rec.get("inputs") {
                    for it in items {
                        match it {
                            Value::Build(dep) => inputs.push(dep.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("build.inputs item must be Build, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let network = matches!(rec.get("network"), Some(Value::Bool(true)));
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
                    vars,
                    inputs,
                    network,
                    source_dir: self.base_dir.clone(),
                }))
            }
            "pkgbuild" => self.eval_pkgbuild(args, span),
            "archive" => self.eval_archive(false, args, span),
            "github" => self.eval_archive(true, args, span),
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
                check_system_keys(rec.keys(), span)?;
                let hostname = rec
                    .get("hostname")
                    .map(value_to_plain_string)
                    .unwrap_or_else(|| "graftos".to_string());
                let timezone = rec.get("timezone").map(value_to_plain_string);
                let locale = match rec.get("locale") {
                    Some(Value::Record(lr)) => {
                        let lm = self.force_record_to_map(lr)?;
                        Some(parse_locale_spec(&lm, None, self)?)
                    }
                    _ => None,
                };
                let bootloader = match rec.get("bootloader") {
                    Some(Value::Record(br)) => {
                        let bm = self.force_record_to_map(br)?;
                        Some(parse_bootloader_spec(&bm, None))
                    }
                    _ => None,
                };
                let mut kernel_modules = KernelModulesSpec::default();
                if let Some(Value::Record(kmr)) = rec.get("kernel_modules") {
                    let km = self.force_record_to_map(kmr)?;
                    merge_kernel_modules(&mut kernel_modules, &km);
                }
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
                let firmware = match rec.get("firmware") {
                    Some(v) => parse_firmware_env(v, span)?,
                    None => None,
                };
                let mut base = match rec.get("base") {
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
                if let Some(Value::List(extra_pkgs)) = rec.get("extra_packages") {
                    for p in extra_pkgs {
                        if let Value::Pkg(pkg) = p {
                            if pkg.domain != base.domain {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!(
                                        "ABI domain mismatch in system.extra_packages: {} vs {}",
                                        base.domain, pkg.domain
                                    ),
                                    span,
                                ));
                            }
                            base.packages.push(pkg.clone());
                        }
                    }
                }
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
                let mut builds = Vec::new();
                if let Some(Value::List(items)) = rec.get("builds") {
                    for it in items {
                        match it {
                            Value::Build(b) => builds.push(b.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("system.builds item must be Build, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let mut filesystems = BTreeMap::new();
                if let Some(Value::Record(fsr)) = rec.get("filesystems") {
                    for (mp, fval) in self.force_record_to_map(fsr)? {
                        if let Value::Record(frec) = fval {
                            let fields = self.force_record_to_map(&frec)?;
                            filesystems.insert(mp, parse_filesystem_spec(&fields));
                        }
                    }
                }
                let mut swap = Vec::new();
                if let Some(Value::List(items)) = rec.get("swap") {
                    for it in items {
                        match it {
                            Value::Str(s) | Value::Path(s) => swap.push(s.clone()),
                            Value::Record(sr) => {
                                let sm = self.force_record_to_map(sr)?;
                                if let Some(dev) = sm.get("device") {
                                    swap.push(value_to_plain_string(dev));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let mut users = BTreeMap::new();
                if let Some(Value::Record(ur)) = rec.get("users") {
                    for (uname, uval) in self.force_record_to_map(ur)? {
                        if let Value::Record(urec) = uval {
                            let fields = self.force_record_to_map(&urec)?;
                            users.insert(uname.clone(), parse_user_spec(&uname, &fields, None));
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
                let input_method = rec.get("input_method").map(value_to_plain_string);
                Ok(Value::System(SystemSpec {
                    hostname,
                    timezone,
                    locale,
                    bootloader,
                    kernel_modules,
                    kernel,
                    firmware,
                    base,
                    apps,
                    builds,
                    filesystems,
                    swap,
                    users,
                    files,
                    vars,
                    services,
                    input_method,
                }))
            }
            "home" => {
                let rec = match args.into_iter().next() {
                    Some(Value::Record(r)) => self.force_record_to_map(&r)?,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "home expects a record",
                            span,
                        ))
                    }
                };
                let username = rec
                    .get("username")
                    .map(value_to_plain_string)
                    .unwrap_or_else(|| std::env::var("USER").unwrap_or_else(|_| "user".into()));
                let home_dir = rec
                    .get("home_dir")
                    .map(value_to_plain_string)
                    .unwrap_or_else(|| format!("/home/{}", username));
                let env = match rec.get("env") {
                    Some(Value::Env(e)) => Some(e.clone()),
                    None => None,
                    Some(other) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("home.env must be Env, got {}", other),
                            span,
                        ))
                    }
                };
                let mut packages = Vec::new();
                if let Some(Value::List(items)) = rec.get("packages") {
                    for it in items {
                        match it {
                            Value::App(a) => packages.push(a.clone()),
                            Value::Pkg(p) => packages.push(AppSpec {
                                env: EnvSpec {
                                    domain: p.domain.clone(),
                                    packages: vec![p.clone()],
                                },
                                primary_pkg: Some(p.name.clone()),
                                mode: AppMode::Isolate,
                            }),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("home.packages item must be App or Pkg, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let mut builds = Vec::new();
                if let Some(Value::List(items)) = rec.get("builds") {
                    for it in items {
                        match it {
                            Value::Build(b) => builds.push(b.clone()),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("home.builds item must be Build, got {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                }
                let mut files = BTreeMap::new();
                if let Some(Value::Record(fr)) = rec.get("files") {
                    for (k, v) in self.force_record_to_map(fr)? {
                        files.insert(k, value_to_home_file(&v));
                    }
                }
                let mut vars = BTreeMap::new();
                if let Some(Value::Record(vr)) = rec.get("vars") {
                    for (k, v) in self.force_record_to_map(vr)? {
                        vars.insert(k, value_to_plain_string(&v));
                    }
                }
                let input_method = rec.get("input_method").map(value_to_plain_string);
                Ok(Value::Home(HomeSpec {
                    username,
                    home_dir,
                    env,
                    packages,
                    builds,
                    files,
                    vars,
                    input_method,
                }))
            }
            "map" => {
                let mut it = args.into_iter();
                let func = it.next().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "map expects 2 arguments: (fn, list)",
                        span,
                    )
                })?;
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
            "filter" => {
                let mut it = args.into_iter();
                let pred = it.next().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "filter expects 2 arguments: (predicate, list)",
                        span,
                    )
                })?;
                let list = match it.next() {
                    Some(Value::List(items)) => items,
                    _ => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "filter expects a list as second argument",
                            span,
                        ))
                    }
                };
                let mut out = Vec::new();
                for item in list {
                    match self.apply(pred.clone(), vec![item.clone()], span)? {
                        Value::Bool(true) => out.push(item),
                        Value::Bool(false) => {}
                        other => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!("filter predicate returned non-bool {}", other),
                                span,
                            ))
                        }
                    }
                }
                Ok(Value::List(out))
            }
            "any" | "all" => {
                let want_all = name == "all";
                let mut it = args.into_iter();
                let (Some(pred), Some(Value::List(items))) = (it.next(), it.next()) else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("{} expects 2 arguments: (predicate, list)", name),
                        span,
                    ));
                };
                for item in items {
                    match self.apply(pred.clone(), vec![item], span)? {
                        Value::Bool(b) if b != want_all => return Ok(Value::Bool(b)),
                        Value::Bool(_) => {}
                        other => {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                format!("{} predicate returned non-bool {}", name, other),
                                span,
                            ))
                        }
                    }
                }
                Ok(Value::Bool(want_all))
            }
            "fromEntries" => {
                let Some(Value::List(items)) = args.into_iter().next() else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "fromEntries expects a list of { name, value } records",
                        span,
                    ));
                };
                let mut map = BTreeMap::new();
                for item in items {
                    let Value::Record(rec) = item else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("fromEntries entry must be {{ name, value }}, got {}", item),
                            span,
                        ));
                    };
                    let mut entry = self.force_record_to_map(&rec)?;
                    let (Some(Value::Str(name)), Some(value)) =
                        (entry.remove("name"), entry.remove("value"))
                    else {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            "fromEntries entry must have a String `name` and a `value`",
                            span,
                        ));
                    };
                    if map.insert(name.clone(), value).is_some() {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("fromEntries: duplicate name '{}'", name),
                            span,
                        ));
                    }
                }
                Ok(record_from_values(map))
            }
            "mapValues" => {
                let mut it = args.into_iter();
                let (Some(func), Some(Value::Record(rec))) = (it.next(), it.next()) else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "mapValues expects 2 arguments: (fn(name, value), record)",
                        span,
                    ));
                };
                let mut out = BTreeMap::new();
                for (k, v) in self.force_record_to_map(&rec)? {
                    let nv = self.apply(func.clone(), vec![Value::Str(k.clone()), v], span)?;
                    out.insert(k, nv);
                }
                Ok(record_from_values(out))
            }
            "values" => match args.into_iter().next() {
                Some(Value::Record(rec)) => {
                    let map = self.force_record_to_map(&rec)?;
                    Ok(Value::List(map.into_values().collect()))
                }
                Some(Value::Module(m)) => Ok(Value::List(m.into_values().collect())),
                Some(other) => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("values expects a Record, got {}", other),
                    span,
                )),
                None => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "values expects 1 record argument",
                    span,
                )),
            },
            "contains" => {
                let mut it = args.into_iter();
                let haystack = it.next().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "contains expects 2 arguments: (list_or_string, item)",
                        span,
                    )
                })?;
                let needle = it.next().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "contains expects 2 arguments: (list_or_string, item)",
                        span,
                    )
                })?;
                match (haystack, needle) {
                    (Value::Str(s), Value::Str(sub)) => Ok(Value::Bool(s.contains(&sub))),
                    (Value::List(items), item) => {
                        Ok(Value::Bool(items.iter().any(|x| values_equal(x, &item))))
                    }
                    (other, _) => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("contains expects a List or String, got {}", other),
                        span,
                    )),
                }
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
            "split" => {
                let mut it = args.into_iter();
                match (it.next(), it.next()) {
                    (Some(Value::Str(sep)), Some(Value::Str(s))) => Ok(Value::List(
                        s.split(&sep)
                            .map(|part| Value::Str(part.to_string()))
                            .collect(),
                    )),
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "split expects 2 strings: (sep, text)",
                        span,
                    )),
                }
            }
            "join" => {
                let mut it = args.into_iter();
                match (it.next(), it.next()) {
                    (Some(Value::Str(sep)), Some(Value::List(items))) => {
                        let parts: Vec<String> = items.iter().map(value_to_plain_string).collect();
                        Ok(Value::Str(parts.join(&sep)))
                    }
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "join expects (sep: String, list: List<String>)",
                        span,
                    )),
                }
            }
            "replace" => {
                let mut it = args.into_iter();
                match (it.next(), it.next(), it.next()) {
                    (Some(Value::Str(from)), Some(Value::Str(to)), Some(Value::Str(s))) => {
                        Ok(Value::Str(s.replace(&from, &to)))
                    }
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "replace expects 3 strings: (from, to, text)",
                        span,
                    )),
                }
            }
            "trim" => match args.into_iter().next() {
                Some(Value::Str(s)) => Ok(Value::Str(s.trim().to_string())),
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "trim expects 1 string",
                    span,
                )),
            },
            "startsWith" => {
                let mut it = args.into_iter();
                match (it.next(), it.next()) {
                    (Some(Value::Str(prefix)), Some(Value::Str(s))) => {
                        Ok(Value::Bool(s.starts_with(&prefix)))
                    }
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "startsWith expects 2 strings: (prefix, text)",
                        span,
                    )),
                }
            }
            "endsWith" => {
                let mut it = args.into_iter();
                match (it.next(), it.next()) {
                    (Some(Value::Str(suffix)), Some(Value::Str(s))) => {
                        Ok(Value::Bool(s.ends_with(&suffix)))
                    }
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "endsWith expects 2 strings: (suffix, text)",
                        span,
                    )),
                }
            }
            "keys" => match args.into_iter().next() {
                Some(Value::Record(rec)) => {
                    let map = self.force_record_to_map(&rec)?;
                    Ok(Value::List(map.into_keys().map(Value::Str).collect()))
                }
                Some(Value::Module(m)) => Ok(Value::List(m.into_keys().map(Value::Str).collect())),
                Some(other) => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("keys expects a Record, got {}", other),
                    span,
                )),
                None => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "keys expects 1 record argument",
                    span,
                )),
            },
            "foldl" => {
                let mut it = args.into_iter();
                let (Some(func), Some(init), Some(list)) = (it.next(), it.next(), it.next()) else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "foldl expects 3 arguments: (fn(acc, x), init, list)",
                        span,
                    ));
                };
                let Value::List(items) = list else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("foldl expects a List as third argument, got {}", list),
                        span,
                    ));
                };
                let mut acc = init;
                for item in items {
                    acc = self.apply(func.clone(), vec![acc, item], span)?;
                }
                Ok(acc)
            }
            "range" => match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => {
                    const MAX_RANGE: i64 = 1_000_000;
                    if b.saturating_sub(*a) > MAX_RANGE {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("range({}, {}) exceeds {} elements", a, b, MAX_RANGE),
                            span,
                        ));
                    }
                    Ok(Value::List((*a..*b).map(Value::Int).collect()))
                }
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "range expects 2 Int arguments: (start, end) with end exclusive",
                    span,
                )),
            },
            "optionals" => match (args.first(), args.get(1)) {
                (Some(Value::Bool(c)), Some(Value::List(items))) => {
                    Ok(Value::List(if *c { items.clone() } else { Vec::new() }))
                }
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "optionals expects (Bool, List)",
                    span,
                )),
            },
            "has" | "getOr" => {
                let want = if name == "has" { 2 } else { 3 };
                if args.len() != want {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        if name == "has" {
                            "has expects (record, \"field\")"
                        } else {
                            "getOr expects (record, \"field\", default)"
                        },
                        span,
                    ));
                }
                let mut it = args.into_iter();
                let target = it.next().unwrap();
                let field = match it.next() {
                    Some(Value::Str(f)) => f,
                    other => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!(
                                "{} expects a String field name, got {:?}",
                                name,
                                other.map(|v| v.to_string())
                            ),
                            span,
                        ))
                    }
                };
                let present = match &target {
                    Value::Record(rec) => rec.layers.iter().any(|l| l.fields.contains_key(&field)),
                    Value::Module(m) => m.contains_key(&field),
                    other => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("{} expects a Record, got {}", name, other),
                            span,
                        ))
                    }
                };
                if name == "has" {
                    return Ok(Value::Bool(present));
                }
                let default = it.next().unwrap();
                if !present {
                    return Ok(default);
                }
                match target {
                    Value::Record(rec) => self.eval_record_field(&rec, &field, span),
                    Value::Module(m) => Ok(m.get(&field).cloned().unwrap_or(default)),
                    _ => Ok(default),
                }
            }
            "upper" | "lower" => match args.first() {
                Some(Value::Str(s)) => Ok(Value::Str(if name == "upper" {
                    s.to_uppercase()
                } else {
                    s.to_lowercase()
                })),
                _ => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("{} expects a String", name),
                    span,
                )),
            },
            "sort" | "reverse" | "head" | "tail" => {
                let Some(Value::List(mut items)) = args.into_iter().next() else {
                    return Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("{} expects a List", name),
                        span,
                    ));
                };
                match name {
                    "sort" => {
                        if items.iter().all(|v| matches!(v, Value::Int(_))) {
                            items.sort_by_key(|v| if let Value::Int(n) = v { *n } else { 0 });
                        } else if items.iter().all(|v| matches!(v, Value::Str(_))) {
                            items.sort_by(|a, b| match (a, b) {
                                (Value::Str(x), Value::Str(y)) => x.cmp(y),
                                _ => std::cmp::Ordering::Equal,
                            });
                        } else {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                "sort expects a List<Int> or List<String>",
                                span,
                            ));
                        }
                        Ok(Value::List(items))
                    }
                    "reverse" => {
                        items.reverse();
                        Ok(Value::List(items))
                    }
                    "head" => items.into_iter().next().ok_or_else(|| {
                        Diagnostic::new(DiagnosticKind::EvalError, "head of an empty list", span)
                    }),
                    _ => {
                        if items.is_empty() {
                            return Err(Diagnostic::new(
                                DiagnosticKind::EvalError,
                                "tail of an empty list",
                                span,
                            ));
                        }
                        items.remove(0);
                        Ok(Value::List(items))
                    }
                }
            }
            "unique" => match args.into_iter().next() {
                Some(Value::List(items)) => {
                    let mut out: Vec<Value> = Vec::with_capacity(items.len());
                    for item in items {
                        if !out.iter().any(|existing| values_equal(existing, &item)) {
                            out.push(item);
                        }
                    }
                    Ok(Value::List(out))
                }
                Some(other) => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("unique expects a List, got {}", other),
                    span,
                )),
                None => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "unique expects 1 list argument",
                    span,
                )),
            },
            "flatten" => match args.into_iter().next() {
                Some(Value::List(outer)) => {
                    let mut out = Vec::new();
                    for elem in outer {
                        match elem {
                            Value::List(inner) => out.extend(inner),
                            other => {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!("flatten expects List<List<T>>, got item {}", other),
                                    span,
                                ))
                            }
                        }
                    }
                    Ok(Value::List(out))
                }
                Some(other) => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    format!("flatten expects List<List<T>>, got {}", other),
                    span,
                )),
                None => Err(Diagnostic::new(
                    DiagnosticKind::EvalError,
                    "flatten expects 1 list-of-lists argument",
                    span,
                )),
            },
            "assert" => {
                let mut it = args.into_iter();
                match (it.next(), it.next()) {
                    (Some(Value::Bool(true)), Some(_)) => Ok(Value::Bool(true)),
                    (Some(Value::Bool(false)), Some(Value::Str(msg))) => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        format!("assertion failed: {}", msg),
                        span,
                    )),
                    _ => Err(Diagnostic::new(
                        DiagnosticKind::EvalError,
                        "assert expects (cond: Bool, message: String)",
                        span,
                    )),
                }
            }
            other => Err(Diagnostic::new(
                DiagnosticKind::EvalError,
                format!("unknown builtin '{}'", other),
                span,
            )),
        }
    }
}

/// Keys a `system { ... }` record may set (anything else is a typo or a removed key).
const SYSTEM_KEYS: &[&str] = &[
    "hostname",
    "timezone",
    "locale",
    "bootloader",
    "kernel_modules",
    "kernel",
    "firmware",
    "base",
    "extra_packages",
    "apps",
    "builds",
    "filesystems",
    "swap",
    "users",
    "files",
    "vars",
    "services",
    "input_method",
];

/// Rejects unknown `system` keys, explaining the ones GraftOS removed with systemd.
fn check_system_keys<'a>(
    keys: impl Iterator<Item = &'a String>,
    span: Span,
) -> Result<(), Diagnostic> {
    for key in keys {
        if SYSTEM_KEYS.contains(&key.as_str()) {
            continue;
        }
        let hint = match key.as_str() {
            "init" => " (GraftOS always boots graft-init: remove the key)".to_string(),
            "enable_units" | "user_units" => {
                " (GraftOS has no systemd: declare `services` instead)".to_string()
            }
            _ => SYSTEM_KEYS
                .iter()
                .find(|k| crate::lang::span::edit_distance(k, key) <= 2)
                .map(|k| format!(" (did you mean `{}`?)", k))
                .unwrap_or_default(),
        };
        return Err(Diagnostic::new(
            DiagnosticKind::EvalError,
            format!("unknown system key `{}`{}", key, hint),
            span,
        ));
    }
    Ok(())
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

fn parse_filesystem_spec(fields: &BTreeMap<String, Value>) -> FilesystemSpec {
    let device = fields
        .get("device")
        .map(value_to_plain_string)
        .unwrap_or_default();
    let fs_type = fields
        .get("fsType")
        .or_else(|| fields.get("fs_type"))
        .map(value_to_plain_string)
        .unwrap_or_else(|| "auto".to_string());
    let options = match fields.get("options") {
        Some(Value::List(items)) => items.iter().map(value_to_plain_string).collect(),
        _ => Vec::new(),
    };
    FilesystemSpec {
        device,
        fs_type,
        options,
    }
}

fn parse_user_spec(
    name: &str,
    fields: &BTreeMap<String, Value>,
    base: Option<&UserSpec>,
) -> UserSpec {
    let uid = match fields.get("uid") {
        Some(Value::Int(n)) if *n >= 0 => Some(*n as u32),
        _ => base.and_then(|b| b.uid),
    };
    let description = fields
        .get("description")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.description.clone()))
        .unwrap_or_else(|| name.to_string());
    let home = fields
        .get("home")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.home.clone()))
        .unwrap_or_else(|| format!("/home/{}", name));
    let shell = fields
        .get("shell")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.shell.clone()))
        .unwrap_or_else(|| "/bin/bash".to_string());
    let groups = match fields.get("groups").or_else(|| fields.get("extraGroups")) {
        Some(Value::List(items)) => items.iter().map(value_to_plain_string).collect(),
        _ => base.map(|b| b.groups.clone()).unwrap_or_default(),
    };
    let password_hash = fields
        .get("password_hash")
        .map(value_to_plain_string)
        .or_else(|| base.and_then(|b| b.password_hash.clone()));
    let initial_password = fields
        .get("initial_password")
        .or_else(|| fields.get("initialPassword"))
        .map(value_to_plain_string)
        .or_else(|| base.and_then(|b| b.initial_password.clone()));
    let password_hash =
        password_hash.or_else(|| fields.get("hashedPassword").map(value_to_plain_string));
    let is_normal_user = match fields
        .get("is_normal_user")
        .or_else(|| fields.get("isNormalUser"))
    {
        Some(Value::Bool(b)) => *b,
        _ => base.map(|b| b.is_normal_user).unwrap_or(true),
    };
    UserSpec {
        name: name.to_string(),
        uid,
        description,
        home,
        shell,
        groups,
        password_hash,
        initial_password,
        is_normal_user,
    }
}

fn parse_bootloader_spec(
    fields: &BTreeMap<String, Value>,
    base: Option<&BootloaderSpec>,
) -> BootloaderSpec {
    let kind = fields
        .get("kind")
        .or_else(|| fields.get("type"))
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.kind.clone()))
        .unwrap_or_else(|| "systemd-boot".to_string());
    let efi_can_touch_variables = match fields.get("efi_can_touch_variables") {
        Some(Value::Bool(b)) => *b,
        _ => base.map(|b| b.efi_can_touch_variables).unwrap_or(true),
    };
    let mut kernel_params = base.map(|b| b.kernel_params.clone()).unwrap_or_default();
    if let Some(Value::List(items)) = fields.get("kernel_params") {
        for it in items {
            let s = value_to_plain_string(it);
            if !kernel_params.contains(&s) {
                kernel_params.push(s);
            }
        }
    }
    let timeout = match fields.get("timeout") {
        Some(Value::Int(n)) if *n >= 0 => *n as u32,
        _ => base.map(|b| b.timeout).unwrap_or(5),
    };
    BootloaderSpec {
        kind,
        efi_can_touch_variables,
        kernel_params,
        timeout,
    }
}

fn parse_locale_spec(
    fields: &BTreeMap<String, Value>,
    base: Option<&LocaleSpec>,
    eval: &Evaluator,
) -> Result<LocaleSpec, Diagnostic> {
    let default = fields
        .get("default")
        .map(value_to_plain_string)
        .or_else(|| base.map(|b| b.default.clone()))
        .unwrap_or_else(|| "en_US.UTF-8".to_string());
    let mut extra = base.map(|b| b.extra.clone()).unwrap_or_default();
    if let Some(Value::Record(er)) = fields.get("extra") {
        for (k, v) in eval.force_record_to_map(er)? {
            extra.insert(k, value_to_plain_string(&v));
        }
    }
    Ok(LocaleSpec { default, extra })
}

fn merge_kernel_modules(dst: &mut KernelModulesSpec, fields: &BTreeMap<String, Value>) {
    if let Some(Value::List(items)) = fields.get("initrd") {
        for it in items {
            let s = value_to_plain_string(it);
            if !dst.initrd.contains(&s) {
                dst.initrd.push(s);
            }
        }
    }
    if let Some(Value::List(items)) = fields.get("boot") {
        for it in items {
            let s = value_to_plain_string(it);
            if !dst.boot.contains(&s) {
                dst.boot.push(s);
            }
        }
    }
}

fn parse_firmware_env(val: &Value, span: Span) -> Result<Option<EnvSpec>, Diagnostic> {
    match val {
        Value::Env(e) => Ok(Some(e.clone())),
        Value::List(items) => {
            if items.is_empty() {
                return Ok(None);
            }
            let mut pkgs = Vec::new();
            let mut domain: Option<AbiDomain> = None;
            for item in items {
                match item {
                    Value::Pkg(p) => {
                        if let Some(d) = &mut domain {
                            if *d != p.domain {
                                return Err(Diagnostic::new(
                                    DiagnosticKind::EvalError,
                                    format!(
                                        "ABI domain mismatch in system.firmware: {} vs {}",
                                        d, p.domain
                                    ),
                                    span,
                                ));
                            }
                            d.merge_repos(&p.domain);
                        } else {
                            domain = Some(p.domain.clone());
                        }
                        pkgs.push(p.clone());
                    }
                    other => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::EvalError,
                            format!("system.firmware list item must be Pkg, got {}", other),
                            span,
                        ));
                    }
                }
            }
            Ok(domain.map(|d| EnvSpec {
                domain: d,
                packages: pkgs,
            }))
        }
        other => Err(Diagnostic::new(
            DiagnosticKind::EvalError,
            format!("system.firmware must be Env or List<Pkg>, got {}", other),
            span,
        )),
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Path(x), Value::Path(y)) => x == y,
        (Value::Pkg(x), Value::Pkg(y)) => {
            x.domain == y.domain && x.name == y.name && x.archive == y.archive
        }
        (Value::List(xs), Value::List(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| values_equal(x, y))
        }
        _ => false,
    }
}

fn value_to_plain_string(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Path(p) => p.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Pkg(p) => p.mount_prefix().unwrap_or_else(|| "/usr".to_string()),
        Value::Build(b) => format!("/inputs/{}", crate::builder::sanitize_input_dir(&b.name)),
        other => format!("{}", other),
    }
}

fn insert_nested_expr(map: &mut BTreeMap<String, Expr>, path: &[String], value: Expr, span: Span) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::{check_and_eval, check_only};

    #[test]
    fn host_arch_is_the_resolution_arch() {
        let (_, out) = check_and_eval(
            "let a = hostArch\nlet tools = optionals(hostArch == \"x86_64\", [\"qemu\"])\n",
        )
        .expect("hostArch is a String");
        let arch = crate::lang::types::default_arch();
        assert!(matches!(out.bindings.get("a"), Some(Value::Str(s)) if s == arch));
        assert!(
            matches!(out.bindings.get("tools"), Some(Value::List(l)) if l.len() == usize::from(arch == "x86_64"))
        );
        let err = crate::lang::types::set_arch_override(Some("riscv64")).unwrap_err();
        assert!(err.contains("unsupported architecture"), "{}", err);
    }

    #[test]
    fn system_rejects_unknown_and_removed_keys() {
        let base = r#"import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
"#;
        let err = |body: &str| {
            check_and_eval(&format!("{}{}", base, body))
                .unwrap_err()
                .message
        };
        let m = err(r#"let s = system { base = compose alpine.{ busybox }, init = "systemd" }"#);
        assert!(
            m.contains("unknown system key `init`") && m.contains("graft-init"),
            "{}",
            m
        );
        let m =
            err(r#"let s = system { base = compose alpine.{ busybox }, enable_units = ["a"] }"#);
        assert!(
            m.contains("`enable_units`") && m.contains("declare `services`"),
            "{}",
            m
        );
        // also through `&` merges, with a typo suggestion
        let m = err(r#"let s = system { base = compose alpine.{ busybox } } & { hostnmae = "x" }"#);
        assert!(
            m.contains("unknown system key `hostnmae`") && m.contains("did you mean `hostname`"),
            "{}",
            m
        );
        assert!(check_and_eval(&format!(
            "{}let s = system {{ base = compose alpine.{{ busybox }}, hostname = \"ok\" }}",
            base
        ))
        .is_ok());
    }

    #[test]
    fn cyclic_self_reference_returns_clean_error() {
        let src = r#"
            let bad = { a = self.b, b = self.a }
            let x = bad.a
        "#;
        let err = check_and_eval(src).unwrap_err();
        assert!(
            err.message.contains("cyclic self-reference"),
            "unexpected error: {}",
            err.message
        );
    }

    #[test]
    fn shadowed_non_record_field_is_not_evaluated() {
        let src = r#"
            let base = { x = 1 / 0, y = 10 }
            let over = base & { x = 42 }
            let res = over.x + over.y
        "#;
        let (_, out) = check_and_eval(src).expect("override should skip shadowed 1/0");
        match out.bindings.get("res") {
            Some(Value::Int(52)) => {}
            other => panic!("expected 52, got {:?}", other),
        }
    }

    #[test]
    fn default_registry_release_matches_provider_in_types_and_eval() {
        let src = r#"
            import debian from registry.debian {}
            let e = compose debian.{ bash, jq }
        "#;
        let (types, out) = check_and_eval(src).unwrap();
        let expected_domain = AbiDomain {
            provider: "debian".into(),
            release: "trixie".into(),
            arch: default_arch().into(),
            repos: Default::default(),
        };
        assert_eq!(
            types.get("e"),
            Some(&crate::lang::types::Type::Env(expected_domain.clone()))
        );
        match out.bindings.get("e") {
            Some(Value::Env(e)) => assert_eq!(e.domain, expected_domain),
            other => panic!("expected Env, got {:?}", other),
        }
    }

    #[test]
    fn env_merge_same_domain_and_rejects_cross_domain() {
        let ok_src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            let a = compose debian.{ bash, jq }
            let b = compose debian.{ jq, curl }
            let merged = a & b
        "#;
        let (_, out) = check_and_eval(ok_src).unwrap();
        match out.bindings.get("merged") {
            Some(Value::Env(e)) => {
                let names: Vec<&str> = e.packages.iter().map(|p| p.name.as_str()).collect();
                assert_eq!(names, vec!["bash", "jq", "curl"]);
            }
            other => panic!("expected merged Env, got {:?}", other),
        }

        let bad_src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            import arch from registry.arch { release = "latest", arch = "x86_64" }
            let bad = compose debian.{ bash } & compose arch.{ jq }
        "#;
        let err = check_only(bad_src).unwrap_err();
        assert!(
            err.message.contains("ABI domain mismatch"),
            "{}",
            err.message
        );
    }

    #[test]
    fn mixed_type_comparison_is_rejected_statically() {
        let err = check_only("let bad = 1 < \"a\"").unwrap_err();
        assert!(err.message.contains("cannot compare"), "{}", err.message);
    }

    #[test]
    fn filter_and_contains_builtins_work() {
        let src = r#"
            let nums = [1, 2, 3, 4, 5]
            let big = filter(fn(x: Int) -> x > 2, nums)
            let hasFour = contains(big, 4)
            let hasSub = contains("debian-trixie", "trixie")
        "#;
        let (_, out) = check_and_eval(src).unwrap();
        assert!(matches!(
            out.bindings.get("hasFour"),
            Some(Value::Bool(true))
        ));
        assert!(matches!(
            out.bindings.get("hasSub"),
            Some(Value::Bool(true))
        ));
        match out.bindings.get("big") {
            Some(Value::List(xs)) => assert_eq!(xs.len(), 3),
            other => panic!("expected 3-item list, got {:?}", other),
        }
    }

    #[test]
    fn multiline_strings_and_string_builtins_work() {
        let src = r#"
            let tool = "graft"
            let script = cmd """
                #!/bin/sh
                set -eu
                name="\${1:-${tool}}"
                echo "hello $name"
            """
            let parts = map(trim, split(",", " a , b , c "))
            let joined = join("-", parts)
            let replaced = replace("trixie", "sid", "debian:trixie")
            let sw = startsWith("debian:", replaced)
            let ew = endsWith(":sid", replaced)
        "#;
        let (_, out) = check_and_eval(src).expect("multiline + string builtins must eval");
        match out.bindings.get("script") {
            Some(Value::Cmd(c)) => {
                assert_eq!(
                    c.rendered,
                    "#!/bin/sh\nset -eu\nname=\"${1:-graft}\"\necho \"hello $name\"\n"
                );
            }
            other => panic!("expected Cmd, got {:?}", other),
        }
        assert!(matches!(out.bindings.get("joined"), Some(Value::Str(s)) if s == "a-b-c"));
        assert!(matches!(out.bindings.get("replaced"), Some(Value::Str(s)) if s == "debian:sid"));
        assert!(matches!(out.bindings.get("sw"), Some(Value::Bool(true))));
        assert!(matches!(out.bindings.get("ew"), Some(Value::Bool(true))));

        // Static type error when passing Int to trim
        assert!(check_only("let bad = trim(42)").is_err());
    }

    #[test]
    fn self_field_inference_and_collection_builtins_work() {
        // Static type checking of `self.a` catches Int + String at compile time!
        let err = check_only("let r = { a = 10, b = self.a + \"oops\" }").unwrap_err();
        assert!(err.message.contains("requires Int"), "{}", err.message);

        // `ProjectList` missing field gives typo hint
        let err2 = check_only("let r = { alpha = 1, beta = 2 }\nlet p = r.{ alpa }").unwrap_err();
        assert!(
            err2.help.as_deref().unwrap_or("").contains("alpha"),
            "{:?}",
            err2
        );

        let src = r#"
            let cfg = { b = 2, a = 1 }
            let ks = keys(cfg)
            let dedup = unique(["jq", "curl", "jq", "git"])
            let flat = flatten([[1, 2], [3], [4, 5]])
            let ok = assert(len(dedup) == 3, "expected 3 unique tools")
        "#;
        let (_, out) = check_and_eval(src).expect("builtins should eval");
        assert_eq!(
            out.bindings["ks"].to_json().unwrap(),
            serde_json::json!(["a", "b"])
        );
        assert_eq!(
            out.bindings["dedup"].to_json().unwrap(),
            serde_json::json!(["jq", "curl", "git"])
        );
        assert_eq!(
            out.bindings["flat"].to_json().unwrap(),
            serde_json::json!([1, 2, 3, 4, 5])
        );
        assert_eq!(
            out.bindings["ok"].to_json().unwrap(),
            serde_json::json!(true)
        );

        let fail = check_and_eval("let x = assert(false, \"boom\")").unwrap_err();
        assert!(
            fail.message.contains("assertion failed: boom"),
            "{}",
            fail.message
        );
    }

    #[test]
    fn pipe_modulo_and_predicate_builtins() {
        let src = r#"
            let evens = range(1, 10) |> filter(\x -> x % 2 == 0) |> map(\x -> x * x)
            let total = evens |> foldl(\acc, x -> acc + x, 0)
            let big = evens |> any(\x -> x > 50)
            let none = any(\x -> x > 100, evens)
            let allEven = evens |> all(\x -> x % 2 == 0)
            let shout = "abc" |> upper
            let vs = values { b = 2, a = 1 }
            let wrap = -7 % 3
        "#;
        let (types, out) = check_and_eval(src).expect("pipe program should eval");
        let j = |k: &str| out.bindings[k].to_json().unwrap();
        assert_eq!(j("evens"), serde_json::json!([4, 16, 36, 64]));
        assert_eq!(j("total"), serde_json::json!(120));
        assert_eq!(j("big"), serde_json::json!(true));
        assert_eq!(j("none"), serde_json::json!(false));
        assert_eq!(j("allEven"), serde_json::json!(true));
        assert_eq!(j("shout"), serde_json::json!("ABC"));
        assert_eq!(j("vs"), serde_json::json!([1, 2]));
        assert_eq!(j("wrap"), serde_json::json!(2));
        assert_eq!(types["vs"].to_string(), "List<Int>");
        assert_eq!(types["big"].to_string(), "Bool");

        // `x |> f(a)` hashes exactly like `f(a, x)`.
        let p =
            crate::lang::parser::Parser::parse_source("let a = xs |> map(f)\nlet b = map(f, xs)")
                .unwrap();
        let hashes: Vec<String> = p
            .items
            .iter()
            .filter_map(|i| match i {
                crate::lang::ast::Item::Let { value, .. } => Some(value.canonical_hash()),
                _ => None,
            })
            .collect();
        assert_eq!(hashes[0], hashes[1]);

        let err = check_only(r#"let bad = [1] |> map(\x -> x ++ "s")"#).unwrap_err();
        assert!(
            err.message.contains("cannot concatenate"),
            "{}",
            err.message
        );
        let err = check_only(r#"let bad = [1] |> any(\x -> x + 1)"#).unwrap_err();
        assert!(
            err.message.contains("any predicate must return Bool"),
            "{}",
            err.message
        );
        let err = check_and_eval("let z = 1 % 0").unwrap_err();
        assert!(err.message.contains("modulo by zero"), "{}", err.message);
    }

    #[test]
    fn from_entries_and_map_values_build_records() {
        let src = r#"
            let svcs = range(1, 3)
              |> map(\n -> { name = "tty${toString n}", value = { exec = cmd "getty tty${toString n}" } })
              |> fromEntries
            let names = keys(svcs)
            let ports = { http = 80, https = 443 }
            let labels = ports |> mapValues(\k, p -> "${k}:${toString p}")
            let merged = svcs & { tty1 = { restart = "always" } }
            let r = merged.tty1.restart
        "#;
        let (types, out) = check_and_eval(src).expect("should eval");
        let j = |k: &str| out.bindings[k].to_json().unwrap();
        assert_eq!(j("names"), serde_json::json!(["tty1", "tty2"]));
        assert_eq!(
            j("labels"),
            serde_json::json!({ "http": "http:80", "https": "https:443" })
        );
        assert_eq!(j("r"), serde_json::json!("always"));
        assert_eq!(
            types["labels"].to_string(),
            "{ http: String, https: String }"
        );

        let dup = check_and_eval(
            r#"let d = fromEntries([{ name = "a", value = 1 }, { name = "a", value = 2 }])"#,
        )
        .unwrap_err();
        assert!(
            dup.message.contains("duplicate name 'a'"),
            "{}",
            dup.message
        );
        let bad = check_only(r#"let d = fromEntries([{ key = "a", value = 1 }])"#).unwrap_err();
        assert!(
            bad.message.contains("fromEntries expects"),
            "{}",
            bad.message
        );
        let bad = check_only(r#"let d = mapValues(\k, v -> v ++ "x", { a = 1 })"#).unwrap_err();
        assert!(
            bad.message.contains("cannot concatenate"),
            "{}",
            bad.message
        );
    }

    #[test]
    fn closures_capture_lexically_and_large_globals_are_not_copied_per_call() {
        let src = r#"
            let x = 1
            let f = \y -> x + y
            let x = 10
            let r = f(1)
            let shadow = let x = 100 in (\y -> x + y)(1)
            let big = range(0, 20000)
            let n = big |> map(\v -> v + x) |> filter(\v -> v % 2 == 0) |> len
            let deep = range(0, 50000) |> foldl(\acc, v -> let w = v in acc + w, 0)
        "#;
        let (_, out) = check_and_eval(src).expect("should eval");
        let j = |k: &str| out.bindings[k].to_json().unwrap();
        assert_eq!(
            j("r"),
            serde_json::json!(2),
            "closure keeps the x it captured"
        );
        assert_eq!(j("shadow"), serde_json::json!(101));
        assert_eq!(j("n"), serde_json::json!(10000));
        assert_eq!(j("deep"), serde_json::json!(1249975000));

        let err = check_and_eval(r#"let s = foldl(\acc, x -> acc ++ acc, "ab", range(0, 40))"#)
            .unwrap_err();
        assert!(
            err.message.contains("string concatenation exceeds"),
            "{}",
            err.message
        );
    }

    #[test]
    fn sandbox_builtin_modes_hashes_and_shell_tools_rejection() {
        let src = r#"
            import arch from registry.arch { release = "latest", arch = "x86_64" }
            let cli = isolate arch.uv
            let gui = sandbox arch.firefox
            let term = sandbox(arch.ghostty, { host_shell = true, host_shell_args = ["--command={}"] })
            let rec = sandbox { pkg = arch.vlc, gpu = true }
            let apps = [cli, gui, term, rec]
        "#;
        let (types, out) = check_and_eval(src).expect("sandbox forms should typecheck and eval");
        assert_eq!(types["apps"].to_string(), "List<App>");
        let Value::App(cli) = &out.bindings["cli"] else {
            panic!("expected App")
        };
        let Value::App(gui) = &out.bindings["gui"] else {
            panic!("expected App")
        };
        let Value::App(term) = &out.bindings["term"] else {
            panic!("expected App")
        };
        assert!(!cli.is_sandbox());
        assert!(gui.is_sandbox());
        assert!(term.is_sandbox());
        assert_eq!(
            term.sandbox_options().unwrap().host_shell_args,
            vec!["--command={}"]
        );

        let src2 = r#"
            import arch from registry.arch { release = "latest", arch = "x86_64" }
            let a = isolate arch.firefox
            let b = sandbox arch.firefox
        "#;
        let (_, out2) = check_and_eval(src2).unwrap();
        let Value::App(a) = &out2.bindings["a"] else {
            panic!()
        };
        let Value::App(b) = &out2.bindings["b"] else {
            panic!()
        };
        assert_ne!(a.canonical_hash(), b.canonical_hash());

        let bad_shell = r#"
            import arch from registry.arch { release = "latest", arch = "x86_64" }
            let default = shell { tools = [ sandbox arch.firefox ] }
        "#;
        let err = check_and_eval(bad_shell).unwrap_err();
        assert_eq!(err.kind, DiagnosticKind::ValidationError);
        assert!(
            err.message.contains("shell.tools cannot contain sandbox"),
            "{}",
            err.message
        );
    }

    #[test]
    fn fedora_opensuse_and_void_registries_typecheck_and_enforce_abi_domains() {
        let ok_src = r#"
            import fedora from registry.fedora {
                repos = [{ name = "rpmfusion", url = "https://download1.rpmfusion.org/free/fedora/releases/$releasever/Everything/$basearch/os" }],
            }
            import suse from registry.opensuse {}
            import void from registry.void { release = "musl" }
            let default = shell {
                env = compose fedora.{ bash, jq },
                tools = [ isolate suse.ripgrep, isolate void.fd ],
            }
        "#;
        let (types, out) = check_and_eval(ok_src).expect("fedora/opensuse/void should work");
        assert_eq!(types["default"].to_string(), "Shell");
        let Value::Registry(f_dom) = &out.bindings["fedora"] else {
            panic!("expected Registry");
        };
        assert_eq!(f_dom.provider, "fedora");
        assert_eq!(f_dom.release, "44");
        assert_eq!(f_dom.repos.len(), 1);
        let Value::Registry(s_dom) = &out.bindings["suse"] else {
            panic!("expected Registry");
        };
        assert_eq!(s_dom.provider, "opensuse");
        assert_eq!(s_dom.release, "tumbleweed");
        let Value::Registry(v_dom) = &out.bindings["void"] else {
            panic!("expected Registry");
        };
        assert_eq!(v_dom.provider, "void");
        assert_eq!(v_dom.release, "musl");

        let bad_mix = r#"
            import fedora from registry.fedora {}
            import void from registry.void {}
            let broken = compose [ fedora.jq, void.jq ]
        "#;
        let err = check_and_eval(bad_mix).unwrap_err();
        assert_eq!(err.kind, DiagnosticKind::TypeError);

        // Void overlay repos accept an explicit PEM public `key` path.
        let key_file =
            std::env::temp_dir().join(format!("graft-void-repo-key-{}.pem", std::process::id()));
        fs::write(
            &key_file,
            "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
        )
        .unwrap();
        let void_key_src = format!(
            r#"
            import void from registry.void {{
                repos = [{{ name = "custom", url = "https://void.example.org/$xbps_arch", key = "{}" }}],
            }}
            let p = void.foo
        "#,
            key_file.display()
        );
        let (_, void_out) = check_and_eval(&void_key_src).expect("void repo key should evaluate");
        let Value::Registry(vk_dom) = &void_out.bindings["void"] else {
            panic!("expected Registry");
        };
        assert_eq!(vk_dom.repos.len(), 1);
        assert!(vk_dom.repos[0].key.is_some());
        let _ = fs::remove_file(&key_file);
    }
}
