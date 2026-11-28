use clap::{Parser as ClapParser, Subcommand};
use graft::builder;
use graft::lang;
use graft::lang::eval::{EnvSpec, ShellSpec, Value};
use graft::profile::ProfileManager;
use graft::registry;
use graft::registry::solver;
use graft::runtime;
use graft::runtime::IsolationBackend;
use graft::store::lockfile::{LockedEnv, Lockfile};
use graft::store::Store;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(ClapParser)]
#[command(
    name = "graft",
    version,
    about = "Next-gen functional package manager: typed functional DSL + multi-distro siphoning + CAS + zero-patch FHS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Type-check a .graft file (catches ABI domain mismatches statically!)
    Check { file: PathBuf },
    /// Type-check and evaluate a .graft file, printing bindings and Unison-style AST hashes
    Eval {
        file: PathBuf,
        /// Show canonical AST content hashes (insensitive to comments/formatting/local names)
        #[arg(long)]
        hashes: bool,
    },
    /// Resolve upstream distro dependencies, fetch into CAS, and write graft.lock
    Lock {
        file: PathBuf,
        /// Target binding name (defaults to `default` or first Env/Shell/Build)
        #[arg(short, long)]
        target: Option<String>,
        /// Output lockfile path
        #[arg(short, long, default_value = "graft.lock")]
        output: PathBuf,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
    },
    /// Run a command inside the zero-patch isolated FHS environment defined by a .graft file
    Run {
        file: PathBuf,
        /// Target binding name (defaults to `default` or first Env/Shell)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Command and arguments to execute inside the environment
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Enter an interactive shell inside the zero-patch FHS environment
    Shell {
        file: PathBuf,
        /// Target binding name (defaults to `default` or first Env/Shell)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
    },
    /// Execute a declarative `build { ... }` recipe with siphoned toolchain and CA output hashing
    Build {
        file: PathBuf,
        /// Target Build binding name (defaults to `default` or first Build)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
    },
    /// Install a Build, App (`isolate(...)`), or Pkg from a .graft file into `~/.graft/profile/bin`
    Install {
        file: PathBuf,
        /// Target binding name (defaults to `default`)
        #[arg(short, long)]
        target: Option<String>,
    },
    /// Self-host: install `graft` itself into CAS and `~/.graft/profile/bin/graft`
    SelfInstall {
        /// Build a fresh optimized release binary with `cargo build --release` before installing
        #[arg(long)]
        release: bool,
    },
    /// Manage atomic user profile generations (`~/.graft/profile`)
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Inspect the local Content-Addressed Store
    Store,
    /// Internal entrypoint used by `isolate(...)` shim wrappers
    #[command(name = "__exec-rootfs", hide = true)]
    ExecRootfs {
        rootfs: PathBuf,
        program: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Show installed packages and profile generations
    List,
    /// Atomically roll back to a previous profile generation
    Rollback { id: Option<u64> },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{}", msg);
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Check { file } => {
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            match lang::check_only_file(&src, &file) {
                Ok(types) => {
                    println!("OK: {} passed static type check.", filename);
                    for (name, ty) in types {
                        println!("  {} : {}", name, ty);
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(diag) => Err(diag.render(&filename, &src)),
            }
        }
        Commands::Eval { file, hashes } => {
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            match lang::check_and_eval_file(&src, &file) {
                Ok((types, output)) => {
                    for (name, val) in &output.bindings {
                        let ty = types
                            .get(name)
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "?".into());
                        if hashes {
                            let h = output
                                .ast_hashes
                                .get(name)
                                .map(|s| format!(" [ast:{}]", &s[..12]))
                                .unwrap_or_default();
                            println!("{} : {}{} = {}", name, ty, h, val);
                        } else {
                            println!("{} : {} = {}", name, ty, val);
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(diag) => Err(diag.render(&filename, &src)),
            }
        }
        Commands::Lock {
            file,
            target,
            output,
            refresh,
        } => {
            let (name, val) = eval_target(&file, target.as_deref(), false)?;
            let store = Store::open(Store::default_root())?;
            let lockfile = resolve_and_lock_value(&name, &val, &store, refresh)?;
            lockfile.save(&output)?;
            println!(
                "Wrote {} ({} environment(s) locked).",
                output.display(),
                lockfile.environments.len()
            );
            for (k, env) in &lockfile.environments {
                println!(
                    "  [{}] domain={} roots={:?} total_pkgs={}",
                    k,
                    env.domain,
                    env.roots,
                    env.packages.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            file,
            target,
            backend,
            locked,
            cmd,
        } => run_in_env(&file, target.as_deref(), backend.as_deref(), locked, &cmd),
        Commands::Shell {
            file,
            target,
            backend,
            locked,
        } => {
            let cmd = vec!["sh".to_string()];
            run_in_env(&file, target.as_deref(), backend.as_deref(), locked, &cmd)
        }
        Commands::Build {
            file,
            target,
            backend,
        } => {
            let (_, val) = eval_target(&file, target.as_deref(), true)?;
            let spec = match val {
                Value::Build(b) => b,
                other => {
                    return Err(format!(
                        "expected a `build {{ ... }}` binding, found {}",
                        other
                    ))
                }
            };
            let toolchain = spec
                .toolchain
                .as_ref()
                .ok_or("build.toolchain is required to execute a build")?;

            let store = Store::open(Store::default_root())?;
            let tc_locked = resolve_and_fetch_env(toolchain, &store, false)?;
            let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
            let force_backend = parse_backend(backend.as_deref())?;

            let res = builder::run_build(&spec, &tc_locked, base_dir, &store, force_backend)?;
            println!(
                "{} '{}' -> {}",
                if res.cached { "CACHED" } else { "BUILT" },
                res.name,
                res.output_dir.display()
            );
            println!("  input hash : {}", res.input_hash);
            println!("  ca output  : sha256:{}", &res.output_ca_hash[..24]);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Install { file, target } => {
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            let (_, output) =
                lang::check_and_eval_file(&src, &file).map_err(|d| d.render(&filename, &src))?;
            let (binding_name, val) = if let Some(ref t) = target {
                let v = output
                    .bindings
                    .get(t)
                    .cloned()
                    .ok_or_else(|| format!("binding '{}' not found in {}", t, filename))?;
                (t.clone(), v)
            } else if let Some(v) = output.bindings.get("default") {
                ("default".to_string(), v.clone())
            } else {
                output
                    .bindings
                    .iter()
                    .find(|(_, v)| matches!(v, Value::Build(_) | Value::App(_) | Value::Pkg(_)))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .ok_or_else(|| format!("no installable Build/App/Pkg found in {}", filename))?
            };

            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;

            match val {
                Value::Build(spec) => {
                    let tc = spec
                        .toolchain
                        .as_ref()
                        .ok_or("build.toolchain is required")?;
                    let tc_locked = resolve_and_fetch_env(tc, &store, false)?;
                    let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
                    let res = builder::run_build(&spec, &tc_locked, base_dir, &store, None)?;
                    let bin_dir = res.output_dir.join("bin");
                    let (gen, bins) =
                        profile.install_from_bin_dir(&spec.name, &res.output_ca_hash, &bin_dir)?;
                    println!(
                        "INSTALLED '{}' into profile generation #{} (bins: {:?})",
                        spec.name, gen, bins
                    );
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                Value::App(app) => {
                    let locked = resolve_and_fetch_env(&app.env, &store, false)?;
                    let (hash, rootfs) = store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                    let shim_dir = store.root.join("envs").join(&hash).join("profile-shims");
                    runtime::materialize_shims(&shim_dir, &[(hash.clone(), rootfs)])?;
                    let pkg_label = app.primary_pkg.unwrap_or(binding_name);
                    let (gen, bins) = profile.install_from_bin_dir(&pkg_label, &hash, &shim_dir)?;
                    println!(
                        "INSTALLED isolated app '{}' into profile generation #{} (bins: {:?})",
                        pkg_label, gen, bins
                    );
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                Value::Pkg(pkg) => {
                    let env = EnvSpec {
                        domain: pkg.domain.clone(),
                        packages: vec![pkg.clone()],
                    };
                    let locked = resolve_and_fetch_env(&env, &store, false)?;
                    let (hash, rootfs) = store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                    let shim_dir = store.root.join("envs").join(&hash).join("profile-shims");
                    runtime::materialize_shims(&shim_dir, &[(hash.clone(), rootfs)])?;
                    let (gen, bins) = profile.install_from_bin_dir(&pkg.name, &hash, &shim_dir)?;
                    println!(
                        "INSTALLED '{}' ({}) into profile generation #{} (bins: {:?})",
                        pkg.name, pkg.domain, gen, bins
                    );
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                other => {
                    return Err(format!(
                        "cannot install {} (expected Build, App, or Pkg)",
                        other
                    ))
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::SelfInstall { release } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;

            let binary_path = if release {
                eprintln!("==> Building optimized release binary (`cargo build --release`)...");
                let st = Command::new("cargo")
                    .args(["build", "--release"])
                    .status()
                    .map_err(|e| format!("failed running cargo build --release: {}", e))?;
                if !st.success() {
                    return Err("cargo build --release failed".to_string());
                }
                PathBuf::from("target/release/graft")
            } else {
                std::env::current_exe()
                    .map_err(|e| format!("failed locating current graft binary: {}", e))?
            };

            let (gen, hash, installed_link) =
                profile.install_single_binary(&store, "graft", &binary_path)?;
            println!(
                "SELF-INSTALLED graft into profile generation #{} [sha256:{}]",
                gen,
                &hash[..16]
            );
            println!("  Binary : {}", installed_link.display());
            println!(
                "  Add to PATH: export PATH=\"{}:$PATH\"",
                profile.active_bin_dir().display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Profile { action } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            match action {
                ProfileAction::List => {
                    let cur = profile.current_generation();
                    let gens = profile.list_generations();
                    if gens.is_empty() {
                        println!("No profile generations yet. Try `graft self-install`.");
                    } else {
                        for m in gens {
                            let mark = if cur == Some(m.generation) { "*" } else { " " };
                            let pkgs: Vec<&str> = m.installed.keys().map(|s| s.as_str()).collect();
                            println!("{} #{} installed={:?}", mark, m.generation, pkgs);
                        }
                        println!("  Active bin dir: {}", profile.active_bin_dir().display());
                    }
                }
                ProfileAction::Rollback { id } => {
                    let gen = profile.rollback(id)?;
                    println!("Rolled back profile to generation #{}.", gen);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Store => {
            let store = Store::open(Store::default_root())?;
            let stats = store.stats();
            println!("Graft CAS Store: {}", store.root.display());
            println!("  Packages unpacked : {}", stats.package_count);
            println!(
                "  Deduplicated blobs: {} ({:.2} MB)",
                stats.object_count,
                stats.objects_bytes as f64 / (1024.0 * 1024.0)
            );
            println!("  Composed FHS envs : {}", stats.env_count);
            println!("  Cached builds     : {}", stats.build_count);
            Ok(ExitCode::SUCCESS)
        }
        Commands::ExecRootfs {
            rootfs,
            program,
            args,
        } => {
            let status = runtime::exec_in_rootfs(
                &rootfs,
                &program,
                &args,
                &BTreeMap::new(),
                None,
                None,
            )?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
    }
}

fn parse_backend(backend: Option<&str>) -> Result<Option<IsolationBackend>, String> {
    match backend {
        Some("bwrap") => Ok(Some(IsolationBackend::Bubblewrap)),
        Some("unshare") => Ok(Some(IsolationBackend::UnshareChroot)),
        Some("loader") => Ok(Some(IsolationBackend::DirectLoader)),
        Some(other) => Err(format!("unknown backend '{}'", other)),
        None => Ok(None),
    }
}

fn run_in_env(
    file: &Path,
    target: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    cmd: &[String],
) -> Result<ExitCode, String> {
    let (name, val) = eval_target(file, target, false)?;
    let store = Store::open(Store::default_root())?;

    let lock_path = file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("graft.lock");

    let lockfile = if locked {
        Lockfile::load(&lock_path)?
    } else {
        let lf = resolve_and_lock_value(&name, &val, &store, false)?;
        let _ = lf.save(&lock_path);
        lf
    };

    let force_backend = parse_backend(backend)?;
    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);
    eprintln!(
        "==> Materializing zero-patch FHS environment (backend: {})",
        active_backend.label()
    );

    let mut vars = BTreeMap::new();
    if let Value::Shell(ShellSpec { vars: sv, .. }) = &val {
        vars = sv.clone();
    }
    vars.entry("PS1".to_string())
        .or_insert_with(|| "(graft) $ ".to_string());

    let primary_key = if lockfile.environments.contains_key("primary") {
        "primary"
    } else {
        lockfile
            .environments
            .keys()
            .next()
            .ok_or("no environments found to run")?
            .as_str()
    };

    let primary_env = &lockfile.environments[primary_key];
    let (primary_hash, primary_rootfs) =
        store.materialize_fhs_env(&primary_env.domain, &primary_env.packages)?;

    let mut isolated_apps = Vec::new();
    for (k, env) in &lockfile.environments {
        if k.starts_with("tool-") {
            let (h, rf) = store.materialize_fhs_env(&env.domain, &env.packages)?;
            isolated_apps.push((h, rf));
        }
    }

    let shim_dir = if !isolated_apps.is_empty() {
        let sdir = store.root.join("envs").join(&primary_hash).join("shims");
        let exposed = runtime::materialize_shims(&sdir, &isolated_apps)?;
        eprintln!(
            "==> Exposed {} isolated cross-domain shim(s)",
            exposed.len()
        );
        Some(sdir)
    } else {
        None
    };

    let status = runtime::exec_in_rootfs(
        &primary_rootfs,
        &cmd[0],
        &cmd[1..],
        &vars,
        shim_dir.as_deref(),
        force_backend,
    )?;

    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

fn read_source(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("failed reading {}: {}", file.display(), e))
}

fn eval_target(
    file: &Path,
    target: Option<&str>,
    prefer_build: bool,
) -> Result<(String, Value), String> {
    let src = read_source(file)?;
    let filename = file.display().to_string();
    let (_, output) = lang::check_and_eval_file(&src, file).map_err(|d| d.render(&filename, &src))?;

    if let Some(name) = target {
        let val = output
            .bindings
            .get(name)
            .cloned()
            .ok_or_else(|| format!("binding '{}' not found in {}", name, filename))?;
        return Ok((name.to_string(), val));
    }

    if let Some(v) = output.bindings.get("default") {
        if !prefer_build || matches!(v, Value::Build(_)) {
            return Ok(("default".to_string(), v.clone()));
        }
    }

    for (k, v) in &output.bindings {
        if prefer_build {
            if matches!(v, Value::Build(_)) {
                return Ok((k.clone(), v.clone()));
            }
        } else if matches!(v, Value::Shell(_) | Value::Env(_) | Value::App(_)) {
            return Ok((k.clone(), v.clone()));
        }
    }

    Err(format!(
        "no matching runnable binding found in {} (define `let default = ...` or pass `--target <name>`)",
        filename
    ))
}

fn resolve_and_lock_value(
    _name: &str,
    val: &Value,
    store: &Store,
    refresh: bool,
) -> Result<Lockfile, String> {
    let mut lock = Lockfile::new();
    match val {
        Value::Env(env) => {
            let locked = resolve_and_fetch_env(env, store, refresh)?;
            lock.environments.insert("primary".to_string(), locked);
        }
        Value::App(app) => {
            let locked = resolve_and_fetch_env(&app.env, store, refresh)?;
            lock.environments.insert("primary".to_string(), locked);
        }
        Value::Shell(shell) => {
            if let Some(env) = &shell.env {
                let locked = resolve_and_fetch_env(env, store, refresh)?;
                lock.environments.insert("primary".to_string(), locked);
            }
            for (idx, tool) in shell.tools.iter().enumerate() {
                let locked = resolve_and_fetch_env(&tool.env, store, refresh)?;
                let key = format!(
                    "tool-{}-{}",
                    idx,
                    tool.primary_pkg.as_deref().unwrap_or("app")
                );
                lock.environments.insert(key, locked);
            }
        }
        Value::Build(b) => {
            if let Some(tc) = &b.toolchain {
                let locked = resolve_and_fetch_env(tc, store, refresh)?;
                lock.environments.insert("toolchain".to_string(), locked);
            }
        }
        Value::Pkg(pkg) => {
            let env = EnvSpec {
                domain: pkg.domain.clone(),
                packages: vec![pkg.clone()],
            };
            let locked = resolve_and_fetch_env(&env, store, refresh)?;
            lock.environments.insert("primary".to_string(), locked);
        }
        other => {
            return Err(format!(
                "cannot lock value of type {} (expected Env, Shell, Build, App, or Pkg)",
                other
            ))
        }
    }
    Ok(lock)
}

fn resolve_and_fetch_env(
    env: &EnvSpec,
    store: &Store,
    refresh: bool,
) -> Result<LockedEnv, String> {
    let index = registry::load_registry_index(&env.domain, &store.root, refresh)?;
    let requested: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
    let resolved = solver::resolve(&index, &requested)?;

    let mut locked_pkgs = Vec::with_capacity(resolved.packages.len());
    for meta in &resolved.packages {
        let lp = store.fetch_and_store_package(meta, None)?;
        locked_pkgs.push(lp);
    }

    Ok(LockedEnv {
        domain: env.domain.to_string(),
        provider: env.domain.provider.clone(),
        release: env.domain.release.clone(),
        arch: env.domain.arch.clone(),
        roots: resolved.roots,
        packages: locked_pkgs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use graft::lang::types::{AbiDomain, Type};

    #[test]
    fn test_system_spec_and_string_record_keys() {
        let src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseSys = system {
                hostname = "graftbox",
                kernel = debian.linux-image-cloud-amd64,
                base = compose debian.{ bash, coreutils },
                apps = [ isolate alpine.jq ],
                files = {
                    "/etc/motd" = "Welcome to GraftOS!\n",
                },
                services = {
                    networking = {
                        description = "Bring up loopback",
                        exec = cmd "/bin/sh -c 'ip link set lo up'",
                        restart = "no",
                        after = [],
                    },
                    syslog = {
                        description = "System logger",
                        exec = cmd "/bin/busybox syslogd -n",
                        restart = "always",
                        after = ["networking"],
                    },
                },
            }

            let customSys = baseSys & {
                hostname = "devstation",
                files = {
                    "/etc/profile.d/hi.sh" = "export HI=1\n",
                },
                services = {
                    syslog = { enabled = false },
                },
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("system spec should eval");
        assert_eq!(types.get("customSys"), Some(&Type::System));
        match eval.bindings.get("customSys") {
            Some(Value::System(s)) => {
                assert_eq!(s.hostname, "devstation");
                assert_eq!(s.apps.len(), 1);
                assert_eq!(s.files.len(), 2);
                assert_eq!(s.files["/etc/motd"], "Welcome to GraftOS!\n");
                assert_eq!(s.files["/etc/profile.d/hi.sh"], "export HI=1\n");
                assert_eq!(s.services.len(), 2);
                assert!(s.services["networking"].enabled);
                assert!(!s.services["syslog"].enabled);
                assert_eq!(s.services["syslog"].restart, "always");
            }
            other => panic!("expected System, got {:?}", other),
        }
    }

    #[test]
    fn test_self_referential_open_record_override() {
        let src = r#"
            let base = {
                name = "ripgrep",
                version = "14.1.0",
                url = "https://example.com/${self.name}-${self.version}.tar.gz",
            }
            let bumped = base & {
                version = "15.0.0",
            }
            let out = bumped.url
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        match eval.bindings.get("out") {
            Some(Value::Str(s)) => assert_eq!(s, "https://example.com/ripgrep-15.0.0.tar.gz"),
            other => panic!("unexpected value: {:?}", other),
        }
    }

    #[test]
    fn test_super_override_in_merge() {
        let src = r#"
            let base = {
                flags = ["-O2"],
            }
            let debug = base & {
                flags = super.flags ++ ["-g"],
            }
            let res = debug.flags
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        assert_eq!(format!("{}", eval.bindings["res"]), "[\"-O2\", \"-g\"]");
    }

    #[test]
    fn test_pattern_matching() {
        let src = r#"
            let classify = fn(profile: String) -> match profile {
                "release" -> "-O3",
                "debug"   -> "-O0 -g",
                other     -> "-O1-" ++ other,
            }
            let a = classify("release")
            let b = classify("custom")
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        assert_eq!(format!("{}", eval.bindings["a"]), "\"-O3\"");
        assert_eq!(format!("{}", eval.bindings["b"]), "\"-O1-custom\"");
    }

    #[test]
    fn test_abi_domain_mismatch_is_compile_time_type_error() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
            import debian from registry.debian { release = "bookworm", arch = "x86_64" }

            let bad = compose [ alpine.jq, debian.gcc ]
        "#;
        let err = lang::check_only(src).expect_err("must reject cross-distro compose");
        assert!(
            err.message.contains("ABI domain mismatch"),
            "unexpected error: {}",
            err.message
        );
    }

    #[test]
    fn test_cross_distro_mixing_via_isolate_passes_typecheck() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
            import debian from registry.debian { release = "bookworm", arch = "x86_64" }

            let good = shell {
                env = compose alpine.{ busybox, jq },
                tools = [
                    isolate debian.mawk,
                    isolate alpine.curl,
                ],
                vars = { LANG = "C.UTF-8" },
            }
        "#;
        let types = lang::check_only(src).expect("isolated cross-distro shell should typecheck");
        assert_eq!(types.get("good"), Some(&Type::Shell));
    }

    #[test]
    fn test_unison_style_canonical_ast_hash_ignores_comments_and_param_names() {
        let src1 = r#"
            -- first version with x and y
            let f1 = fn(x: Int, y: Int) -> x + y * 2
            /* renamed params & different whitespace */
            let f2 = fn(a: Int,   b: Int) -> a + b * 2
        "#;
        let (_, eval) = lang::check_and_eval(src1).expect("should eval");
        assert_eq!(
            eval.ast_hashes["f1"], eval.ast_hashes["f2"],
            "canonical AST hash must be invariant under alpha-renaming and comments!"
        );
    }

    #[test]
    fn test_apkindex_parser_and_provides_solver() {
        let fake_index = "\
C:Q1abc=
P:musl
V:1.2.5-r0
A:x86_64
S:400000
I:600000
T:the musl c library
L:MIT
p:so:libc.musl-x86_64.so.1=1.2.5

C:Q1def=
P:oniguruma
V:6.9.9-r0
A:x86_64
S:150000
I:500000
T:regular expressions library
L:BSD-2-Clause
D:so:libc.musl-x86_64.so.1
p:so:libonig.so.5=5.4.0

C:Q1ghi=
P:jq
V:1.7.1-r0
A:x86_64
S:120000
I:250000
T:lightweight JSON processor
L:MIT
D:so:libc.musl-x86_64.so.1 so:libonig.so.5
p:cmd:jq=1.7.1-r0
";
        let domain = AbiDomain {
            provider: "alpine".into(),
            release: "3.21".into(),
            arch: "x86_64".into(),
        };
        let mut idx = registry::RegistryIndex::new(domain);
        registry::alpine::parse_apkindex(fake_index, "https://example.com", &mut idx);

        let graph = solver::resolve(&idx, &["jq".to_string()]).expect("should resolve jq");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["jq", "musl", "oniguruma"]);
    }

    #[test]
    fn test_debian_packages_parser_with_or_depends() {
        let fake_deb = "\
Package: libc6
Version: 2.36-9
Architecture: amd64
Size: 2700000
SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Filename: pool/main/g/glibc/libc6_2.36-9_amd64.deb
Description: GNU C Library

Package: mawk
Version: 1.3.4.20200120-3.1
Architecture: amd64
Depends: libc6 (>= 2.34) | nonexistent-libc
Size: 100000
SHA256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
Filename: pool/main/m/mawk/mawk_1.3.4_amd64.deb
Description: Pattern scanning and text processing language
";
        let domain = AbiDomain {
            provider: "debian".into(),
            release: "bookworm".into(),
            arch: "x86_64".into(),
        };
        let mut idx = registry::RegistryIndex::new(domain);
        registry::debian::parse_debian_packages(fake_deb, "https://deb.debian.org/debian", &mut idx);

        let graph = solver::resolve(&idx, &["mawk".to_string()]).expect("should resolve mawk");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["libc6", "mawk"]);
    }

    #[test]
    fn test_arch_desc_parser() {
        let desc = "\
%FILENAME%
jq-1.7.1-2-x86_64.pkg.tar.zst

%NAME%
jq

%VERSION%
1.7.1-2

%DESC%
Command-line JSON processor

%CSIZE%
245000

%ISIZE%
700000

%SHA256SUM%
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc

%ARCH%
x86_64

%DEPENDS%
glibc
oniguruma
";
        let pkg = registry::arch::parse_arch_desc(desc, "https://geo.mirror.pkgbuild.com/extra/os/x86_64")
            .expect("should parse arch desc");
        assert_eq!(pkg.name, "jq");
        assert_eq!(pkg.version, "1.7.1-2");
        assert_eq!(pkg.depends, vec!["glibc", "oniguruma"]);
    }
}
