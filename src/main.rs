use clap::{Parser as ClapParser, Subcommand};
use graft::builder;
use graft::home::HomeManager;
use graft::lang;
use graft::lang::eval::{EnvSpec, PkgRef, ShellSpec, Value};
use graft::lang::types::{default_arch, default_release_for_provider, AbiDomain};
use graft::profile::{InstallRoots, ProfileManager};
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
enum StoreAction {
    /// Re-hash every CAS object and report blobs whose content no longer matches its hash
    Verify {
        /// Delete corrupted blobs and every package/env that uses them (re-fetched on next use)
        #[arg(long)]
        repair: bool,
    },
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
        /// Include Debian `Recommends` soft dependencies during resolution
        #[arg(long)]
        recommends: bool,
    },
    /// Enter an interactive development shell (like `nix develop`) for a Shell, Build, Env, or registry package
    Develop {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target`, `.#dev`, or `debian#jq,curl`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first Shell/Build/Env)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices and update graft.lock
        #[arg(long)]
        refresh: bool,
        /// Override interactive shell binary inside the environment (e.g. bash, zsh, sh)
        #[arg(long)]
        shell: Option<String>,
        /// Execute a command inside the development shell instead of starting an interactive shell (like `nix develop -c`)
        #[arg(
            short = 'c',
            long = "command",
            num_args = 1..,
            allow_hyphen_values = true
        )]
        command: Vec<String>,
    },
    /// Run a Build/App/Pkg directly (like `nix run`), or run a command inside a Shell/Env (`-- <cmd>`)
    Run {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target`, `.#app`, or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first runnable binding)
        #[arg(short, long)]
        target: Option<String>,
        /// Explicit binary/program name to execute from a Build, App, or Pkg
        #[arg(short = 'p', long)]
        program: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Arguments forwarded to the target program (or command + args when running inside a Shell/Env)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Enter an interactive shell inside the zero-patch FHS environment (alias for `graft develop`)
    Shell {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first Shell/Build/Env)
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
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
    },
    /// Install a Build, App, Pkg, or registry package (e.g. `debian#jq`, `file.graft#target`) into `~/.graft/profile/bin`
    Install {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default`)
        #[arg(short, long)]
        target: Option<String>,
    },
    /// Remove an installed package from `~/.graft/profile` (atomic new generation)
    Remove {
        /// Package name to remove (as shown by `graft profile list`)
        name: String,
    },
    /// Search upstream distro registries (defaults to Debian Trixie)
    Search {
        /// Substring query matched against package names and descriptions
        query: String,
        /// Registry specifier (`debian`, `debian:sid`, `arch`, `alpine`, or `provider:release:arch`)
        #[arg(short, long, default_value = "debian")]
        registry: String,
        /// Maximum number of results to display
        #[arg(short = 'n', long, default_value_t = 25)]
        limit: usize,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
    },
    /// Show detailed metadata and transitive closure size for a registry package (e.g. `debian#jq`)
    Info {
        /// Registry package reference (e.g. `debian#jq`, `debian:sid#ripgrep`, `arch#fd`)
        installable: String,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
    },
    /// Check local Graft environment health (isolation backend, keyring/gpgv, CAS store, PATH)
    Doctor,
    /// Scaffold a Debian Trixie `graft.graft` file in the current directory (auto-detects Rust/Python/Node)
    Init {
        /// Overwrite an existing `graft.graft`
        #[arg(long)]
        force: bool,
    },
    /// Resolve and inspect the transitive dependency closure without downloading packages
    Tree {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name
        #[arg(short, long)]
        target: Option<String>,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Include Debian `Recommends` soft dependencies
        #[arg(long)]
        recommends: bool,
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
    /// Declarative Home Manager (`home { username, packages, builds, files, vars }`)
    Home {
        #[command(subcommand)]
        action: HomeAction,
    },
    /// Garbage-collect unreferenced packages, envs, builds, and CAS objects
    Gc {
        /// Preview what would be deleted without removing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect the local Content-Addressed Store
    Store {
        #[command(subcommand)]
        action: Option<StoreAction>,
    },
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
    /// Remove an installed package from the active profile
    Remove { name: String },
    /// Atomically roll back to a previous profile generation
    Rollback { id: Option<u64> },
}

#[derive(Subcommand)]
enum HomeAction {
    /// Build and atomically switch to a declarative `home { ... }` generation
    Switch {
        file: PathBuf,
        /// Target Home binding name (defaults to `default` or first Home)
        #[arg(short, long)]
        target: Option<String>,
        /// Evaluate and build without modifying `$HOME` symlinks
        #[arg(long)]
        dry_run: bool,
    },
    /// List declarative home generations
    Generations,
    /// Atomically roll back to a previous home generation
    Rollback { id: Option<u64> },
    /// Show binary, dotfile, and env var diffs between two home generations
    Diff { from: u64, to: u64 },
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
            recommends,
        } => {
            let (name, val) = eval_target(&file, target.as_deref(), false)?;
            let store = Store::open(Store::default_root())?;
            let lockfile =
                resolve_and_lock_value_opts(&name, &val, &store, refresh, recommends)?;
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
        Commands::Develop {
            installable,
            target,
            backend,
            locked,
            refresh,
            shell,
            command,
        } => run_develop(
            installable.as_deref(),
            target.as_deref(),
            backend.as_deref(),
            locked,
            refresh,
            shell.as_deref(),
            &command,
        ),
        Commands::Run {
            installable,
            target,
            program,
            backend,
            locked,
            refresh,
            args,
        } => run_installable(
            installable.as_deref(),
            target.as_deref(),
            program.as_deref(),
            backend.as_deref(),
            locked,
            refresh,
            &args,
        ),
        Commands::Shell {
            installable,
            target,
            backend,
            locked,
        } => run_develop(
            installable.as_deref(),
            target.as_deref(),
            backend.as_deref(),
            locked,
            false,
            None,
            &[],
        ),
        Commands::Build {
            file,
            target,
            backend,
            locked,
            refresh,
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
            let store = Store::open(Store::default_root())?;
            let lock_path = file
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("graft.lock");
            let lock_opt = if locked {
                Some(Lockfile::load(&lock_path)?)
            } else {
                None
            };
            let tc_locked = if let Some(ref lf) = lock_opt {
                lf.environments
                    .get("toolchain")
                    .or_else(|| lf.environments.values().next())
                    .cloned()
                    .ok_or("no toolchain environment found in graft.lock")?
            } else {
                let toolchain = spec
                    .toolchain
                    .as_ref()
                    .ok_or("build.toolchain is required to execute a build")?;
                resolve_and_fetch_env(toolchain, &store, refresh)?
            };
            let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
            let force_backend = parse_backend(backend.as_deref())?;

            let res = builder::run_build_with_lock(
                &spec,
                &tc_locked,
                lock_opt.as_ref(),
                base_dir,
                &store,
                force_backend,
            )?;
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
        Commands::Install {
            installable,
            target,
        } => {
            let parsed = parse_installable(installable.as_deref(), target.as_deref())?;
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;

            match parsed {
                InstallableRef::Registry { domain, packages } => {
                    for pkg_name in packages {
                        let env = EnvSpec {
                            domain: domain.clone(),
                            packages: vec![PkgRef {
                                domain: domain.clone(),
                                name: pkg_name.clone(),
                                version_req: None,
                            }],
                        };
                        let locked = resolve_and_fetch_env(&env, &store, false)?;
                        let allow = collect_root_bins(&store, &locked);
                        let (hash, rootfs) =
                            store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                        let shim_dir = store.root.join("envs").join(&hash).join("profile-shims");
                        runtime::materialize_shims_filtered(
                            &shim_dir,
                            &[(hash.clone(), rootfs, allow)],
                        )?;
                        let (gen, bins) = profile.install_from_bin_dir_with_roots(
                            &pkg_name,
                            &hash,
                            &shim_dir,
                            InstallRoots {
                                env_hash: Some(hash.clone()),
                                build_hash: None,
                                locked_pkg_shas: locked
                                    .packages
                                    .iter()
                                    .map(|p| p.sha256.clone())
                                    .collect(),
                            },
                        )?;
                        println!(
                            "INSTALLED '{}' ({}) into profile generation #{} (bins: {:?})",
                            pkg_name, domain, gen, bins
                        );
                    }
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                InstallableRef::File {
                    path: file,
                    target: file_target,
                } => {
                    let src = read_source(&file)?;
                    let filename = file.display().to_string();
                    let (_, output) = lang::check_and_eval_file(&src, &file)
                        .map_err(|d| d.render(&filename, &src))?;
                    let (binding_name, val) = if let Some(ref t) = file_target {
                        let v = output.bindings.get(t).cloned().ok_or_else(|| {
                            format!("binding '{}' not found in {}", t, filename)
                        })?;
                        (t.clone(), v)
                    } else if let Some(v) = output.bindings.get("default") {
                        ("default".to_string(), v.clone())
                    } else {
                        output
                            .bindings
                            .iter()
                            .find(|(_, v)| {
                                matches!(v, Value::Build(_) | Value::App(_) | Value::Pkg(_))
                            })
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .ok_or_else(|| {
                                format!("no installable Build/App/Pkg found in {}", filename)
                            })?
                    };

                    match val {
                        Value::Build(spec) => {
                            let tc = spec
                                .toolchain
                                .as_ref()
                                .ok_or("build.toolchain is required")?;
                            let tc_locked = resolve_and_fetch_env(tc, &store, false)?;
                            let (tc_hash, tc_rootfs) = store
                                .materialize_fhs_env(&tc_locked.domain, &tc_locked.packages)?;
                            let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
                            let res =
                                builder::run_build(&spec, &tc_locked, base_dir, &store, None)?;
                            let build_shims = store
                                .root
                                .join("builds")
                                .join(&res.input_hash)
                                .join("host-shims");
                            runtime::materialize_build_shims(
                                &build_shims,
                                &tc_rootfs,
                                &res.output_dir,
                            )?;
                            let (gen, bins) = profile.install_from_bin_dir_with_roots(
                                &spec.name,
                                &res.output_ca_hash,
                                &build_shims,
                                InstallRoots {
                                    env_hash: Some(tc_hash),
                                    build_hash: Some(res.input_hash.clone()),
                                    locked_pkg_shas: tc_locked
                                        .packages
                                        .iter()
                                        .map(|p| p.sha256.clone())
                                        .collect(),
                                },
                            )?;
                            println!(
                                "INSTALLED '{}' into profile generation #{} (bins: {:?})",
                                spec.name, gen, bins
                            );
                            println!("  PATH entry: {}", profile.active_bin_dir().display());
                        }
                        Value::App(app) => {
                            let locked = resolve_and_fetch_env(&app.env, &store, false)?;
                            let allow = collect_root_bins(&store, &locked);
                            let (hash, rootfs) =
                                store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                            let shim_dir =
                                store.root.join("envs").join(&hash).join("profile-shims");
                            runtime::materialize_shims_filtered(
                                &shim_dir,
                                &[(hash.clone(), rootfs, allow)],
                            )?;
                            let pkg_label = app.primary_pkg.unwrap_or(binding_name);
                            let (gen, bins) = profile.install_from_bin_dir_with_roots(
                                &pkg_label,
                                &hash,
                                &shim_dir,
                                InstallRoots {
                                    env_hash: Some(hash.clone()),
                                    build_hash: None,
                                    locked_pkg_shas: locked
                                        .packages
                                        .iter()
                                        .map(|p| p.sha256.clone())
                                        .collect(),
                                },
                            )?;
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
                            let allow = collect_root_bins(&store, &locked);
                            let (hash, rootfs) =
                                store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                            let shim_dir =
                                store.root.join("envs").join(&hash).join("profile-shims");
                            runtime::materialize_shims_filtered(
                                &shim_dir,
                                &[(hash.clone(), rootfs, allow)],
                            )?;
                            let (gen, bins) = profile.install_from_bin_dir_with_roots(
                                &pkg.name,
                                &hash,
                                &shim_dir,
                                InstallRoots {
                                    env_hash: Some(hash.clone()),
                                    build_hash: None,
                                    locked_pkg_shas: locked
                                        .packages
                                        .iter()
                                        .map(|p| p.sha256.clone())
                                        .collect(),
                                },
                            )?;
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
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Remove { name } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            let (gen, bins) = profile.remove_package(&name)?;
            println!(
                "REMOVED '{}' -> profile generation #{} (removed bins: {:?})",
                name, gen, bins
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Search {
            query,
            registry: reg_spec,
            limit,
            refresh,
        } => {
            let domain = parse_registry_spec(&reg_spec)?;
            let store = Store::open(Store::default_root())?;
            let index = registry::load_registry_index(&domain, &store.root, refresh)?;
            let q = query.to_lowercase();
            let mut matches: Vec<(u8, &registry::PackageMeta)> = Vec::new();
            for name in index.packages.keys() {
                let Some(meta) = index.get_latest(name) else {
                    continue;
                };
                let nl = name.to_lowercase();
                let dl = meta.description.to_lowercase();
                let rank = if nl == q {
                    0
                } else if nl.starts_with(&q) {
                    1
                } else if nl.contains(&q) {
                    2
                } else if dl.contains(&q) {
                    3
                } else {
                    continue;
                };
                matches.push((rank, meta));
            }
            matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
            let total = matches.len();
            if total == 0 {
                println!("No packages matching '{}' in {}", query, domain);
            } else {
                println!(
                    "Found {} match(es) in {} (showing up to {}):",
                    total,
                    domain,
                    limit.min(total)
                );
                for (_, m) in matches.into_iter().take(limit) {
                    let desc = m.description.lines().next().unwrap_or("");
                    println!("  {:<28} {:<22} {}", m.name, m.version, desc);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Info {
            installable,
            refresh,
        } => {
            let parsed = parse_installable(Some(&installable), None)?;
            let InstallableRef::Registry { domain, packages } = parsed else {
                return Err(format!(
                    "expected a registry package reference like `debian#jq`, got '{}'",
                    installable
                ));
            };
            let store = Store::open(Store::default_root())?;
            let index = registry::load_registry_index(&domain, &store.root, refresh)?;
            for pkg_name in &packages {
                let resolved_name = if index.packages.contains_key(pkg_name) {
                    pkg_name.clone()
                } else {
                    pkg_name.replace('_', "-")
                };
                let meta = index.get_latest(&resolved_name).ok_or_else(|| {
                    format!("package '{}' not found in {}", pkg_name, domain)
                })?;
                println!("Package      : {} ({})", meta.name, domain);
                println!("Version      : {}", meta.version);
                println!("Architecture : {}", meta.arch);
                println!("Download     : {:.2} KB", meta.size as f64 / 1024.0);
                if meta.installed_size > 0 {
                    println!("Installed    : {:.2} KB", meta.installed_size as f64 / 1024.0);
                }
                if !meta.description.is_empty() {
                    println!("Description  : {}", meta.description);
                }
                if !meta.depends.is_empty() {
                    println!("Depends      : {}", meta.depends.join(", "));
                }
                if !meta.recommends.is_empty() {
                    println!("Recommends   : {}", meta.recommends.join(", "));
                }
                if !meta.provides.is_empty() {
                    println!("Provides     : {}", meta.provides.join(", "));
                }
                if !meta.conflicts.is_empty() {
                    println!("Conflicts    : {}", meta.conflicts.join(", "));
                }
                if !meta.upstream_checksum.is_empty() {
                    println!("Checksum     : {}", meta.upstream_checksum);
                }
                match solver::resolve(&index, std::slice::from_ref(&meta.name)) {
                    Ok(g) => {
                        let total_bytes: u64 = g.packages.iter().map(|p| p.size).sum();
                        println!(
                            "Closure      : {} package(s), {:.2} MB download",
                            g.packages.len(),
                            total_bytes as f64 / (1024.0 * 1024.0)
                        );
                    }
                    Err(e) => println!("Closure      : ERROR ({})", e),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor => {
            run_doctor()?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Init { force } => {
            run_init(force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Tree {
            installable,
            target,
            refresh,
            recommends,
        } => {
            run_tree(installable.as_deref(), target.as_deref(), refresh, recommends)?;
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
                ProfileAction::Remove { name } => {
                    let (gen, bins) = profile.remove_package(&name)?;
                    println!(
                        "REMOVED '{}' -> profile generation #{} (removed bins: {:?})",
                        name, gen, bins
                    );
                }
                ProfileAction::Rollback { id } => {
                    let gen = profile.rollback(id)?;
                    println!("Rolled back profile to generation #{}.", gen);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Home { action } => {
            let store = Store::open(Store::default_root())?;
            let hm = HomeManager::open(&store)?;
            match action {
                HomeAction::Switch {
                    file,
                    target,
                    dry_run,
                } => {
                    let src = read_source(&file)?;
                    let filename = file.display().to_string();
                    let (_, output) = lang::check_and_eval_file(&src, &file)
                        .map_err(|d| d.render(&filename, &src))?;
                    let val = if let Some(ref t) = target {
                        output
                            .bindings
                            .get(t)
                            .cloned()
                            .ok_or_else(|| format!("binding '{}' not found in {}", t, filename))?
                    } else if let Some(v) = output.bindings.get("default") {
                        v.clone()
                    } else {
                        output
                            .bindings
                            .values()
                            .find(|v| matches!(v, Value::Home(_)))
                            .cloned()
                            .ok_or_else(|| format!("no `home {{ ... }}` binding found in {}", filename))?
                    };
                    let spec = match val {
                        Value::Home(h) => h,
                        other => return Err(format!("expected Home, found {}", other)),
                    };
                    let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
                    let res = hm.switch(&spec, &store, base_dir, dry_run)?;
                    println!(
                        "{} Home Generation #{} ({})",
                        if res.dry_run { "DRY-RUN" } else { "SWITCHED ->" },
                        res.manifest.generation,
                        res.manifest.username
                    );
                    println!("  Home dir   : {}", res.manifest.home_dir);
                    println!("  Bins       : {} executable(s)", res.manifest.bins.len());
                    println!("  Files      : {} managed dotfile(s)", res.manifest.managed_files.len());
                    println!("  Env vars   : {}", res.manifest.vars.len());
                    if !res.backed_up_files.is_empty() {
                        println!("  Backed up  : {:?}", res.backed_up_files);
                    }
                    println!("  Shell init : source \"{}/env.sh\"", hm.current_link().display());
                }
                HomeAction::Generations => {
                    let cur = hm.current_generation();
                    let gens = hm.list_generations();
                    if gens.is_empty() {
                        println!("No home generations yet. Run `graft home switch <home.graft>`.");
                    } else {
                        for m in gens {
                            let mark = if cur == Some(m.generation) { "*" } else { " " };
                            println!(
                                "{} #{:<3} user={:<12} bins={:<3} files={:<3} vars={}",
                                mark,
                                m.generation,
                                m.username,
                                m.bins.len(),
                                m.managed_files.len(),
                                m.vars.len()
                            );
                        }
                    }
                }
                HomeAction::Rollback { id } => {
                    let gen = hm.rollback(id)?;
                    println!("Rolled back home configuration to generation #{}.", gen);
                }
                HomeAction::Diff { from, to } => {
                    print!("{}", hm.render_diff(from, to)?);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Gc { dry_run } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            let hm = HomeManager::open(&store)?;

            let mut live_pkgs = std::collections::BTreeSet::new();
            let mut live_envs = std::collections::BTreeSet::new();
            let mut live_builds = std::collections::BTreeSet::new();

            // Roots from user profile generations
            profile.collect_live_roots(&mut live_pkgs, &mut live_envs, &mut live_builds);
            // Roots from declarative home generations
            hm.collect_live_roots(&mut live_pkgs, &mut live_envs, &mut live_builds);

            // Roots from `~/.graft-os/generations/*/graft.lock` if present
            if let Ok(home) = std::env::var("HOME") {
                let os_gens = PathBuf::from(home).join(".graft-os/generations");
                if let Ok(rd) = fs::read_dir(&os_gens) {
                    for entry in rd.flatten() {
                        let lf_path = entry.path().join("graft.lock");
                        if let Ok(lf) = Lockfile::load(&lf_path) {
                            for env in lf.environments.values() {
                                for p in &env.packages {
                                    live_pkgs.insert(p.sha256.clone());
                                }
                            }
                        }
                    }
                }
            }

            let rep = store.gc(&live_pkgs, &live_envs, &live_builds, dry_run)?;
            println!(
                "{} Graft CAS Garbage Collection:",
                if dry_run { "[DRY-RUN]" } else { "COMPLETED" }
            );
            println!("  Removed envs     : {}", rep.removed_envs);
            println!("  Removed builds   : {}", rep.removed_builds);
            println!("  Removed packages : {}", rep.removed_packages);
            println!(
                "  Removed objects  : {} ({:.2} MB reclaimed)",
                rep.removed_objects,
                rep.reclaimed_bytes as f64 / (1024.0 * 1024.0)
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Store {
            action: Some(StoreAction::Verify { repair }),
        } => {
            let store = Store::open(Store::default_root())?;
            let rep = store.verify(repair)?;
            println!("Graft CAS verify: {}", store.root.display());
            println!("  Objects checked   : {}", rep.objects_checked);
            println!("  Corrupted objects : {}", rep.corrupted_objects.len());
            for p in rep.corrupted_objects.iter().take(20) {
                println!("    ! {}", p.display());
            }
            if rep.repaired {
                println!("  Removed packages  : {}", rep.removed_packages);
                println!("  Removed envs      : {}", rep.removed_envs);
            } else if !rep.corrupted_objects.is_empty() {
                println!("  Run `graft store verify --repair` to remove them.");
            }
            Ok(if rep.corrupted_objects.is_empty() || rep.repaired {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Commands::Store { action: None } => {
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

fn parse_registry_spec(spec: &str) -> Result<AbiDomain, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(format!(
            "invalid registry specifier '{}' (expected `provider[:release[:arch]]`, e.g. `debian`, `debian:sid`, `arch`)",
            spec
        ));
    }
    let provider = parts[0];
    if !matches!(provider, "debian" | "arch" | "alpine") {
        return Err(format!(
            "unsupported registry provider '{}' (supported: debian, arch, alpine)",
            provider
        ));
    }
    let release = parts
        .get(1)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_release_for(provider))
        .to_string();
    let arch = parts
        .get(2)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or(default_arch())
        .to_string();
    Ok(AbiDomain {
        provider: provider.to_string(),
        release,
        arch,
    })
}

fn run_doctor() -> Result<(), String> {
    let backend = runtime::detect_backend();
    let bwrap = runtime::find_host_binary("bwrap");
    let unshare = runtime::find_host_binary("unshare");
    let gpgv = runtime::find_host_binary("gpgv");
    let keyring = std::env::var("GRAFT_DEBIAN_KEYRING")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/usr/share/keyrings/debian-archive-keyring.gpg",
                "/usr/share/keyrings/debian-archive-keyring.pgp",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
        });

    let store = Store::open(Store::default_root())?;
    let stats = store.stats();
    let profile = ProfileManager::open(&store)?;
    let hm = HomeManager::open(&store)?;
    let profile_bin = profile.active_bin_dir();
    let on_path = std::env::var("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d == profile_bin))
        .unwrap_or(false);

    println!("Graft Doctor");
    println!("  Host arch          : {}", default_arch());
    println!("  Active backend     : {}", backend.label());
    println!(
        "  bwrap              : {}",
        if bwrap.is_absolute() && bwrap.exists() {
            bwrap.display().to_string()
        } else {
            "not found (optional when unshare works)".into()
        }
    );
    println!(
        "  unshare            : {}",
        if unshare.is_absolute() && unshare.exists() {
            unshare.display().to_string()
        } else {
            "not found".into()
        }
    );
    println!(
        "  gpgv               : {}",
        if gpgv.is_absolute() && gpgv.exists() {
            gpgv.display().to_string()
        } else {
            "not found (Debian InRelease uses TLS only)".into()
        }
    );
    println!(
        "  Debian keyring     : {}",
        keyring
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not found (set GRAFT_DEBIAN_KEYRING to enable OpenPGP verify)".into())
    );
    println!(
        "  CAS store          : {} ({} pkg(s), {} env(s), {} build(s), {} blob(s), {:.2} MB)",
        store.root.display(),
        stats.package_count,
        stats.env_count,
        stats.build_count,
        stats.object_count,
        stats.objects_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Active profile     : {} (on PATH: {})",
        profile
            .current_generation()
            .map(|g| format!("generation #{}", g))
            .unwrap_or_else(|| "none".into()),
        if on_path { "yes" } else { "no" }
    );
    println!(
        "  Active home        : {}",
        hm.current_generation()
            .map(|g| format!("generation #{}", g))
            .unwrap_or_else(|| "none".into())
    );
    if !on_path {
        println!(
            "  Tip                : export PATH=\"{}:$PATH\"",
            profile_bin.display()
        );
    }
    Ok(())
}

fn generate_init_template(dir: &Path) -> (&'static str, String) {
    let arch = default_arch();
    if dir.join("Cargo.toml").exists() {
        (
            "Rust",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Rust toolchain)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, rustc, cargo, gcc, libc6-dev, pkg-config, ca-certificates }},\n\
                   vars = {{\n\
                     RUST_BACKTRACE = \"1\",\n\
                   }},\n\
                 }}\n"
            ),
        )
    } else if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
        (
            "Python",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Python environment)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, python3, python3-venv, ca-certificates, git }},\n\
                 }}\n"
            ),
        )
    } else if dir.join("package.json").exists() {
        (
            "Node.js",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Node.js environment)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, nodejs, npm, ca-certificates, git }},\n\
                 }}\n"
            ),
        )
    } else {
        (
            "Generic",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" dev shell)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, git, curl, ca-certificates, jq }},\n\
                   vars = {{\n\
                     GREETING = \"Welcome to Graft!\",\n\
                   }},\n\
                 }}\n"
            ),
        )
    }
}

fn run_init(force: bool) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {}", e))?;
    let out = cwd.join("graft.graft");
    if out.exists() && !force {
        return Err(format!(
            "{} already exists (pass `--force` to overwrite)",
            out.display()
        ));
    }
    let (kind, content) = generate_init_template(&cwd);
    fs::write(&out, content).map_err(|e| format!("write {}: {}", out.display(), e))?;
    println!("Created {} ({} Debian Trixie template).", out.display(), kind);
    println!("  Next: graft check && graft develop");
    Ok(())
}

fn collect_build_toolchains(
    b: &graft::lang::eval::BuildSpec,
    key: &str,
    out: &mut Vec<(String, EnvSpec)>,
) {
    if let Some(ref tc) = b.toolchain {
        out.push((key.to_string(), tc.clone()));
    }
    for (idx, dep) in b.inputs.iter().enumerate() {
        let dep_key = format!("input-{}-{}", idx, dep.name);
        collect_build_toolchains(dep, &dep_key, out);
    }
}

fn run_tree(
    installable: Option<&str>,
    target: Option<&str>,
    refresh: bool,
    recommends: bool,
) -> Result<(), String> {
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;
    let mut envs: Vec<(String, EnvSpec)> = Vec::new();

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            envs.push((
                "primary".to_string(),
                EnvSpec {
                    domain: domain.clone(),
                    packages: packages
                        .into_iter()
                        .map(|name| PkgRef {
                            domain: domain.clone(),
                            name,
                            version_req: None,
                        })
                        .collect(),
                },
            ));
        }
        InstallableRef::File { path, target } => {
            let (_, val) = eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            match val {
                Value::Env(e) => envs.push(("primary".into(), e)),
                Value::App(a) => envs.push(("primary".into(), a.env)),
                Value::Pkg(p) => envs.push((
                    "primary".into(),
                    EnvSpec {
                        domain: p.domain.clone(),
                        packages: vec![p],
                    },
                )),
                Value::Build(b) => {
                    collect_build_toolchains(&b, "toolchain", &mut envs);
                }
                Value::Shell(sh) => {
                    if let Some(e) = sh.env {
                        envs.push(("primary".into(), e));
                    }
                    for (i, t) in sh.tools.into_iter().enumerate() {
                        let k = format!("tool-{}-{}", i, t.primary_pkg.as_deref().unwrap_or("app"));
                        envs.push((k, t.env));
                    }
                }
                Value::Home(h) => {
                    if let Some(e) = h.env {
                        envs.push(("home.env".into(), e));
                    }
                    for (i, p) in h.packages.into_iter().enumerate() {
                        let k = format!("home.pkg-{}-{}", i, p.primary_pkg.as_deref().unwrap_or("app"));
                        envs.push((k, p.env));
                    }
                }
                other => {
                    return Err(format!("cannot inspect dependency tree of {}", other));
                }
            }
        }
    }

    let mut index_cache: BTreeMap<String, registry::RegistryIndex> = BTreeMap::new();
    for (label, env) in envs {
        let dkey = env.domain.to_string();
        if !index_cache.contains_key(&dkey) {
            let idx = registry::load_registry_index(&env.domain, &store.root, refresh)?;
            index_cache.insert(dkey.clone(), idx);
        }
        let idx = &index_cache[&dkey];
        let reqs: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
        let resolved = solver::resolve_with_options(
            idx,
            &reqs,
            &solver::ResolveOptions {
                include_recommends: recommends,
            },
        )?;
        let dl_bytes: u64 = resolved.packages.iter().map(|p| p.size).sum();
        let inst_bytes: u64 = resolved.packages.iter().map(|p| p.installed_size).sum();
        println!(
            "[{}] {} — {} package(s), {:.2} MB download, {:.2} MB installed",
            label,
            dkey,
            resolved.packages.len(),
            dl_bytes as f64 / (1024.0 * 1024.0),
            inst_bytes as f64 / (1024.0 * 1024.0)
        );
        for pkg in &resolved.packages {
            let mark = if resolved.roots.contains(&pkg.name) {
                "*"
            } else {
                " "
            };
            println!(
                "  {} {:<30} {:<24} {:>7.1} KB",
                mark,
                pkg.name,
                pkg.version,
                pkg.size as f64 / 1024.0
            );
        }
    }
    Ok(())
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum InstallableRef {
    File {
        path: PathBuf,
        target: Option<String>,
    },
    Registry {
        domain: AbiDomain,
        packages: Vec<String>,
    },
}

fn default_release_for(provider: &str) -> &'static str {
    default_release_for_provider(provider)
}

fn default_shell_pkg_for(provider: &str) -> &'static str {
    match provider {
        "debian" => "bash",
        "arch" => "bash",
        "alpine" => "busybox",
        _ => "bash",
    }
}

/// Parse Nix-style installable references:
/// - omitted / `.`            -> `./graft.graft`
/// - `.#dev`                  -> `./graft.graft` binding `dev`
/// - `path/to/file.graft#foo` -> `path/to/file.graft` binding `foo`
/// - `debian#jq`              -> live Debian Trixie package `jq`
/// - `debian:sid#jq,curl`     -> live Debian Sid packages `jq`, `curl`
/// - `arch#jq`                -> live Arch package `jq`
/// - `alpine#jq`              -> live Alpine 3.21 package `jq`
fn parse_installable(raw: Option<&str>, target_flag: Option<&str>) -> Result<InstallableRef, String> {
    let raw_str = raw.unwrap_or(".");
    let (lhs, attr_opt) = match raw_str.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (raw_str, None),
    };

    if let Some(attr) = attr_opt {
        let looks_like_registry = !lhs.is_empty()
            && !lhs.contains('/')
            && !lhs.starts_with('.')
            && !lhs.ends_with(".graft")
            && !Path::new(lhs).exists();

        if looks_like_registry {
            let parts: Vec<&str> = lhs.split(':').collect();
            let provider = parts[0];
            if matches!(provider, "alpine" | "debian" | "arch") {
                if target_flag.is_some() {
                    return Err(
                        "`--target` cannot be combined with a registry installable like `alpine#jq`"
                            .to_string(),
                    );
                }
                if parts.len() > 3 {
                    return Err(format!(
                        "invalid registry specifier '{}' (expected `provider[:release[:arch]]#pkg`)",
                        lhs
                    ));
                }
                let release = parts
                    .get(1)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| default_release_for(provider))
                    .to_string();
                let arch = parts
                    .get(2)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_arch())
                    .to_string();
                let packages: Vec<String> = attr
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if packages.is_empty() {
                    return Err(format!(
                        "missing package name after '#' in '{}' (e.g. `{}#jq`)",
                        raw_str, provider
                    ));
                }
                return Ok(InstallableRef::Registry {
                    domain: AbiDomain {
                        provider: provider.to_string(),
                        release,
                        arch,
                    },
                    packages,
                });
            }
        }
    }

    let attr_target = attr_opt.filter(|s| !s.is_empty()).map(str::to_string);
    if attr_target.is_some() && target_flag.is_some() {
        return Err("cannot specify both `#<target>` and `--target <target>`".to_string());
    }
    let target = target_flag.map(str::to_string).or(attr_target);

    let base_path = PathBuf::from(if lhs.is_empty() { "." } else { lhs });
    let path = if base_path.is_dir() {
        base_path.join("graft.graft")
    } else {
        base_path
    };

    Ok(InstallableRef::File { path, target })
}

/// `graft develop` (and `graft shell`): Nix-style development shell supporting:
/// - `shell { env, tools, vars, hook }` (executes `hook` / `shellHook` before entering shell or `-c cmd`)
/// - `build { name, toolchain, ... }` (enters interactive shell with the build's toolchain loaded!)
/// - `compose [...]`, `isolate(...)`, `Pkg`, or ad-hoc registry refs like `alpine#jq,curl`
fn run_develop(
    installable: Option<&str>,
    target: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    preferred_shell: Option<&str>,
    command: &[String],
) -> Result<ExitCode, String> {
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;
    let force_backend = parse_backend(backend)?;
    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            if locked {
                return Err("`--locked` requires a local .graft file with a graft.lock".to_string());
            }
            let mut pkg_names = packages.clone();
            let has_shell = pkg_names.iter().any(|p| {
                matches!(
                    p.as_str(),
                    "busybox" | "bash" | "zsh" | "dash" | "ash" | "sh"
                )
            });
            if !has_shell {
                pkg_names.push(default_shell_pkg_for(&domain.provider).to_string());
            }
            let env_spec = EnvSpec {
                domain: domain.clone(),
                packages: pkg_names
                    .into_iter()
                    .map(|name| PkgRef {
                        domain: domain.clone(),
                        name,
                        version_req: None,
                    })
                    .collect(),
            };
            let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
            let (_, rootfs) = store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;

            let label = format!("{}#{}", domain.provider, packages.join(","));
            let mut vars = BTreeMap::new();
            vars.insert("GRAFT_DEV_SHELL".to_string(), label.clone());
            vars.insert("PS1".to_string(), format!("(graft:{}) $ ", label));

            eprintln!(
                "==> Entering dev shell '{}' (backend: {})",
                label,
                active_backend.label()
            );

            let status = if !command.is_empty() {
                runtime::exec_in_rootfs(
                    &rootfs,
                    &command[0],
                    &command[1..],
                    &vars,
                    None,
                    force_backend,
                )?
            } else {
                let shell_bin = runtime::detect_shell_in_rootfs(&rootfs, preferred_shell)?;
                runtime::exec_in_rootfs(&rootfs, &shell_bin, &[], &vars, None, force_backend)?
            };
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        InstallableRef::File { path, target } => {
            let (name, val) = eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            let lock_path = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("graft.lock");

            let lockfile =
                load_or_resolve_lockfile(&lock_path, &name, &val, &store, locked, refresh)?;

            let mut vars = BTreeMap::new();
            let mut hook: Option<String> = None;
            let mut dev_label = name.clone();

            match &val {
                Value::Shell(ShellSpec {
                    vars: sv,
                    hook: sh_hook,
                    ..
                }) => {
                    vars = sv.clone();
                    hook = sh_hook.clone();
                }
                Value::Build(spec) => {
                    dev_label = spec.name.clone();
                    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());
                    vars.insert("GRAFT_BUILD_RUN".to_string(), spec.run.rendered.clone());
                    if let Some(ref src) = spec.src {
                        vars.insert("GRAFT_BUILD_SRC".to_string(), src.clone());
                    }
                    eprintln!(
                        "==> Entering build dev shell for '{}' (toolchain loaded)",
                        spec.name
                    );
                }
                Value::Env(_) | Value::App(_) | Value::Pkg(_) => {}
                other => {
                    return Err(format!(
                        "cannot enter dev shell for binding '{}' of type {} (expected Shell, Build, Env, App, or Pkg)",
                        name, other
                    ));
                }
            }

            vars.entry("GRAFT_DEV_SHELL".to_string())
                .or_insert_with(|| dev_label.clone());
            vars.entry("PS1".to_string())
                .or_insert_with(|| format!("(graft:{}) $ ", dev_label));

            let (primary_rootfs, shim_dir) =
                materialize_env_and_shims(&lockfile, &store, active_backend)?;

            let status = if !command.is_empty() {
                runtime::exec_in_rootfs_with_hook(
                    &primary_rootfs,
                    &command[0],
                    &command[1..],
                    &vars,
                    shim_dir.as_deref(),
                    hook.as_deref(),
                    force_backend,
                )?
            } else {
                let shell_bin = runtime::detect_shell_in_rootfs(&primary_rootfs, preferred_shell)?;
                runtime::exec_in_rootfs_with_hook(
                    &primary_rootfs,
                    &shell_bin,
                    &[],
                    &vars,
                    shim_dir.as_deref(),
                    hook.as_deref(),
                    force_backend,
                )?
            };

            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
    }
}

/// `graft run`: Nix-style direct execution of a `Build`, `App` (`isolate(...)`), `Pkg`,
/// or ad-hoc registry package (`alpine#jq`, `debian#mawk`, `arch#jq`), while remaining
/// backwards-compatible with `graft run <shell.graft> -- <cmd...>`.
fn run_installable(
    installable: Option<&str>,
    target: Option<&str>,
    program: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    args: &[String],
) -> Result<ExitCode, String> {
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;
    let force_backend = parse_backend(backend)?;
    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            if locked {
                return Err("`--locked` requires a local .graft file with a graft.lock".to_string());
            }
            let env_spec = EnvSpec {
                domain: domain.clone(),
                packages: packages
                    .iter()
                    .map(|name| PkgRef {
                        domain: domain.clone(),
                        name: name.clone(),
                        version_req: None,
                    })
                    .collect(),
            };
            let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
            let (_, rootfs) = store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;
            let bin_name = resolve_run_binary(
                &store,
                &locked_env,
                &rootfs,
                program,
                packages.first().map(String::as_str),
            )?;
            eprintln!(
                "==> Running '{}#{}' -> `{}` (backend: {})",
                domain.provider,
                packages[0],
                bin_name,
                active_backend.label()
            );
            let status = runtime::exec_in_rootfs(
                &rootfs,
                &bin_name,
                args,
                &BTreeMap::new(),
                None,
                force_backend,
            )?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        InstallableRef::File { path, target } => {
            let (name, val) = eval_target_with_priority(&path, target.as_deref(), TargetMode::Run)?;
            let lock_path = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("graft.lock");

            match val {
                Value::Build(spec) => {
                    let lock_opt = if locked {
                        Some(Lockfile::load(&lock_path)?)
                    } else {
                        None
                    };
                    let tc_locked = if let Some(ref lf) = lock_opt {
                        lf.environments
                            .get("toolchain")
                            .or_else(|| lf.environments.values().next())
                            .cloned()
                            .ok_or("no toolchain environment found in graft.lock")?
                    } else {
                        let toolchain = spec
                            .toolchain
                            .as_ref()
                            .ok_or("build.toolchain is required to build and run")?;
                        resolve_and_fetch_env(toolchain, &store, refresh)?
                    };

                    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
                    let res = builder::run_build_with_lock(
                        &spec,
                        &tc_locked,
                        lock_opt.as_ref(),
                        base_dir,
                        &store,
                        force_backend,
                    )?;
                    let bin_name = resolve_build_binary(
                        &res.output_dir,
                        program,
                        spec.main.as_deref(),
                        &spec.name,
                    )?;
                    let (_, tc_rootfs) =
                        store.materialize_fhs_env(&tc_locked.domain, &tc_locked.packages)?;

                    eprintln!(
                        "==> Running build '{}' -> `{}` (backend: {})",
                        spec.name,
                        bin_name,
                        active_backend.label()
                    );
                    let status = runtime::exec_build_output(
                        &tc_rootfs,
                        &res.output_dir,
                        &bin_name,
                        args,
                        &BTreeMap::new(),
                        force_backend,
                    )?;
                    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
                }
                Value::App(app) => {
                    let locked_env = if locked {
                        let lf = Lockfile::load(&lock_path)?;
                        lf.environments
                            .get("primary")
                            .or_else(|| lf.environments.values().next())
                            .cloned()
                            .ok_or("no environment found in graft.lock")?
                    } else {
                        resolve_and_fetch_env(&app.env, &store, refresh)?
                    };
                    let (_, rootfs) =
                        store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;
                    let preferred = app.primary_pkg.as_deref().or(Some(name.as_str()));
                    let bin_name =
                        resolve_run_binary(&store, &locked_env, &rootfs, program, preferred)?;
                    eprintln!(
                        "==> Running isolated app '{}' -> `{}` (backend: {})",
                        preferred.unwrap_or(&name),
                        bin_name,
                        active_backend.label()
                    );
                    let status = runtime::exec_in_rootfs(
                        &rootfs,
                        &bin_name,
                        args,
                        &BTreeMap::new(),
                        None,
                        force_backend,
                    )?;
                    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
                }
                Value::Pkg(pkg) => {
                    let locked_env = if locked {
                        let lf = Lockfile::load(&lock_path)?;
                        lf.environments
                            .get("primary")
                            .or_else(|| lf.environments.values().next())
                            .cloned()
                            .ok_or("no environment found in graft.lock")?
                    } else {
                        let env = EnvSpec {
                            domain: pkg.domain.clone(),
                            packages: vec![pkg.clone()],
                        };
                        resolve_and_fetch_env(&env, &store, refresh)?
                    };
                    let (_, rootfs) =
                        store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;
                    let bin_name = resolve_run_binary(
                        &store,
                        &locked_env,
                        &rootfs,
                        program,
                        Some(&pkg.name),
                    )?;
                    eprintln!(
                        "==> Running '{}' ({}) -> `{}` (backend: {})",
                        pkg.name,
                        pkg.domain,
                        bin_name,
                        active_backend.label()
                    );
                    let status = runtime::exec_in_rootfs(
                        &rootfs,
                        &bin_name,
                        args,
                        &BTreeMap::new(),
                        None,
                        force_backend,
                    )?;
                    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
                }
                Value::Shell(_) | Value::Env(_) => {
                    if args.is_empty() {
                        return Err(format!(
                            "binding '{}' in {} is a Shell/Env, not a single executable.\n  \
                             Use `graft develop {}` to enter an interactive dev shell, or pass a command after `--` (e.g. `graft run {} -- sh -c '...'`).",
                            name,
                            path.display(),
                            path.display(),
                            path.display()
                        ));
                    }
                    let lockfile =
                        load_or_resolve_lockfile(&lock_path, &name, &val, &store, locked, refresh)?;
                    let mut vars = BTreeMap::new();
                    let mut hook: Option<String> = None;
                    if let Value::Shell(ShellSpec {
                        vars: sv,
                        hook: sh_hook,
                        ..
                    }) = &val
                    {
                        vars = sv.clone();
                        hook = sh_hook.clone();
                    }
                    vars.entry("PS1".to_string())
                        .or_insert_with(|| "(graft) $ ".to_string());

                    let (primary_rootfs, shim_dir) =
                        materialize_env_and_shims(&lockfile, &store, active_backend)?;
                    let status = runtime::exec_in_rootfs_with_hook(
                        &primary_rootfs,
                        &args[0],
                        &args[1..],
                        &vars,
                        shim_dir.as_deref(),
                        hook.as_deref(),
                        force_backend,
                    )?;
                    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
                }
                other => Err(format!(
                    "cannot run binding '{}' of type {} (expected Build, App, Pkg, Shell, or Env)",
                    name, other
                )),
            }
        }
    }
}

fn collect_root_bins(store: &Store, locked: &LockedEnv) -> Option<Vec<String>> {
    let mut bins = Vec::new();
    for lp in &locked.packages {
        if locked.roots.contains(&lp.name) {
            for b in store.list_package_bins(&lp.sha256) {
                if !bins.contains(&b) {
                    bins.push(b);
                }
            }
        }
    }
    if bins.is_empty() {
        None
    } else {
        Some(bins)
    }
}

fn materialize_env_and_shims(
    lockfile: &Lockfile,
    store: &Store,
    active_backend: IsolationBackend,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    eprintln!(
        "==> Materializing zero-patch FHS environment (backend: {})",
        active_backend.label()
    );

    let primary_key = if lockfile.environments.contains_key("primary") {
        "primary"
    } else if lockfile.environments.contains_key("toolchain") {
        "toolchain"
    } else {
        lockfile
            .environments
            .keys()
            .next()
            .ok_or("no environments found to materialize")?
            .as_str()
    };

    let primary_env = &lockfile.environments[primary_key];
    let (primary_hash, primary_rootfs) =
        store.materialize_fhs_env(&primary_env.domain, &primary_env.packages)?;

    let mut isolated_apps = Vec::new();
    for (k, env) in &lockfile.environments {
        if k.starts_with("tool-") {
            let (h, rf) = store.materialize_fhs_env(&env.domain, &env.packages)?;
            let allow = collect_root_bins(store, env);
            isolated_apps.push((h, rf, allow));
        }
    }

    let shim_dir = if !isolated_apps.is_empty() {
        let sdir = store.root.join("envs").join(&primary_hash).join("shims");
        let exposed = runtime::materialize_shims_filtered(&sdir, &isolated_apps)?;
        eprintln!(
            "==> Exposed {} isolated cross-domain shim(s)",
            exposed.len()
        );
        Some(sdir)
    } else {
        None
    };

    Ok((primary_rootfs, shim_dir))
}

fn resolve_run_binary(
    store: &Store,
    locked_env: &LockedEnv,
    rootfs: &Path,
    explicit_program: Option<&str>,
    preferred_pkg: Option<&str>,
) -> Result<String, String> {
    if let Some(prog) = explicit_program {
        if runtime::resolve_bin_in_rootfs(rootfs, prog).is_some() {
            return Ok(prog.to_string());
        }
        return Err(format!(
            "program '{}' not found in FHS environment {}",
            prog,
            rootfs.display()
        ));
    }

    if let Some(pref) = preferred_pkg {
        if runtime::resolve_bin_in_rootfs(rootfs, pref).is_some() {
            return Ok(pref.to_string());
        }
    }

    // Inspect binaries belonging specifically to the root package(s) in CAS!
    let root_name = preferred_pkg
        .or_else(|| locked_env.roots.first().map(String::as_str))
        .unwrap_or("");
    let mut candidate_bins = Vec::new();
    for lp in &locked_env.packages {
        if lp.name == root_name || locked_env.roots.contains(&lp.name) {
            for b in store.list_package_bins(&lp.sha256) {
                if !candidate_bins.contains(&b) {
                    candidate_bins.push(b);
                }
            }
        }
    }
    candidate_bins.sort();

    if candidate_bins.len() == 1 {
        return Ok(candidate_bins.remove(0));
    }
    if let Some(pref) = preferred_pkg {
        if candidate_bins.iter().any(|b| b == pref) {
            return Ok(pref.to_string());
        }
    }
    if !candidate_bins.is_empty() {
        return Err(format!(
            "package '{}' exposes multiple binaries: {:?}. Specify which one to run with `--program <name>`.",
            root_name, candidate_bins
        ));
    }

    Err(format!(
        "no executable binary found for '{}' (pass `--program <name>` to override)",
        root_name
    ))
}

fn resolve_build_binary(
    output_dir: &Path,
    explicit_program: Option<&str>,
    spec_main: Option<&str>,
    build_name: &str,
) -> Result<String, String> {
    let bin_dir = output_dir.join("bin");
    if let Some(prog) = explicit_program {
        if bin_dir.join(prog).exists() {
            return Ok(prog.to_string());
        }
        return Err(format!(
            "program '{}' not found in build output {}",
            prog,
            bin_dir.display()
        ));
    }
    if let Some(main) = spec_main {
        if bin_dir.join(main).exists() {
            return Ok(main.to_string());
        }
        return Err(format!(
            "build.main '{}' not found in {}",
            main,
            bin_dir.display()
        ));
    }
    if bin_dir.join(build_name).exists() {
        return Ok(build_name.to_string());
    }

    let mut bins = Vec::new();
    if let Ok(rd) = fs::read_dir(&bin_dir) {
        for entry in rd.flatten() {
            let meta = match entry.path().symlink_metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !meta.file_type().is_dir() {
                bins.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    bins.sort();

    if bins.len() == 1 {
        return Ok(bins.remove(0));
    }
    if bins.is_empty() {
        return Err(format!(
            "build '{}' produced no executables in {}",
            build_name,
            bin_dir.display()
        ));
    }
    Err(format!(
        "build '{}' produced multiple binaries in $OUT/bin: {:?}. Set `main = \"...\"` in `build {{ ... }}` or pass `--program <name>`.",
        build_name, bins
    ))
}

fn read_source(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("failed reading {}: {}", file.display(), e))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    Develop,
    Run,
    Build,
}

fn eval_target(
    file: &Path,
    target: Option<&str>,
    prefer_build: bool,
) -> Result<(String, Value), String> {
    eval_target_with_priority(
        file,
        target,
        if prefer_build {
            TargetMode::Build
        } else {
            TargetMode::Develop
        },
    )
}

fn eval_target_with_priority(
    file: &Path,
    target: Option<&str>,
    mode: TargetMode,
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
        let matches_default = match mode {
            TargetMode::Build => matches!(v, Value::Build(_)),
            TargetMode::Develop => matches!(
                v,
                Value::Shell(_) | Value::Build(_) | Value::Env(_) | Value::App(_) | Value::Pkg(_)
            ),
            TargetMode::Run => matches!(
                v,
                Value::Build(_) | Value::App(_) | Value::Pkg(_) | Value::Shell(_) | Value::Env(_)
            ),
        };
        if matches_default {
            return Ok(("default".to_string(), v.clone()));
        }
    }

    match mode {
        TargetMode::Build => {
            for (k, v) in &output.bindings {
                if matches!(v, Value::Build(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
        TargetMode::Develop => {
            // Priority: Shell -> Build -> Env -> App -> Pkg
            for (k, v) in &output.bindings {
                if matches!(v, Value::Shell(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
            for (k, v) in &output.bindings {
                if matches!(v, Value::Build(_) | Value::Env(_) | Value::App(_) | Value::Pkg(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
        TargetMode::Run => {
            // Priority: Build/App/Pkg -> Shell/Env
            for (k, v) in &output.bindings {
                if matches!(v, Value::Build(_) | Value::App(_) | Value::Pkg(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
            for (k, v) in &output.bindings {
                if matches!(v, Value::Shell(_) | Value::Env(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
    }

    Err(format!(
        "no matching runnable binding found in {} (define `let default = ...` or pass `--target <name>` / `#<name>`)",
        filename
    ))
}

fn resolve_and_lock_value_opts(
    _name: &str,
    val: &Value,
    store: &Store,
    refresh: bool,
    recommends: bool,
) -> Result<Lockfile, String> {
    let mut lock = Lockfile::new();
    match val {
        Value::Env(env) => {
            let locked = resolve_and_fetch_env_opts(env, store, refresh, recommends)?;
            lock.environments.insert("primary".to_string(), locked);
        }
        Value::App(app) => {
            let locked = resolve_and_fetch_env_opts(&app.env, store, refresh, recommends)?;
            lock.environments.insert("primary".to_string(), locked);
        }
        Value::Shell(shell) => {
            if let Some(env) = &shell.env {
                let locked = resolve_and_fetch_env_opts(env, store, refresh, recommends)?;
                lock.environments.insert("primary".to_string(), locked);
            }
            for (idx, tool) in shell.tools.iter().enumerate() {
                let locked = resolve_and_fetch_env_opts(&tool.env, store, refresh, recommends)?;
                let key = format!(
                    "tool-{}-{}",
                    idx,
                    tool.primary_pkg.as_deref().unwrap_or("app")
                );
                lock.environments.insert(key, locked);
            }
        }
        Value::Build(b) => {
            let mut tcs = Vec::new();
            collect_build_toolchains(b, "toolchain", &mut tcs);
            for (key, tc) in tcs {
                let locked = resolve_and_fetch_env_opts(&tc, store, refresh, recommends)?;
                lock.environments.insert(key, locked);
            }
        }
        Value::Pkg(pkg) => {
            let env = EnvSpec {
                domain: pkg.domain.clone(),
                packages: vec![pkg.clone()],
            };
            let locked = resolve_and_fetch_env_opts(&env, store, refresh, recommends)?;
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

fn env_matches_locked(env: &EnvSpec, locked: &LockedEnv) -> bool {
    if locked.domain != env.domain.to_string() {
        return false;
    }
    let mut want: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
    let mut have: Vec<String> = locked.roots.clone();
    want.sort();
    want.dedup();
    have.sort();
    have.dedup();
    if want == have {
        return true;
    }
    // Also match when `_` in DSL identifiers normalized to `-` in distro package names
    let mut want_norm: Vec<String> = want.into_iter().map(|s| s.replace('_', "-")).collect();
    let mut have_norm: Vec<String> = have.into_iter().map(|s| s.replace('_', "-")).collect();
    want_norm.sort();
    want_norm.dedup();
    have_norm.sort();
    have_norm.dedup();
    want_norm == have_norm
}

fn lockfile_matches_value(lock: &Lockfile, val: &Value) -> bool {
    match val {
        Value::Env(env) => {
            lock.environments.len() == 1
                && lock
                    .environments
                    .get("primary")
                    .map(|le| env_matches_locked(env, le))
                    .unwrap_or(false)
        }
        Value::App(app) => {
            lock.environments.len() == 1
                && lock
                    .environments
                    .get("primary")
                    .map(|le| env_matches_locked(&app.env, le))
                    .unwrap_or(false)
        }
        Value::Pkg(pkg) => {
            let env = EnvSpec {
                domain: pkg.domain.clone(),
                packages: vec![pkg.clone()],
            };
            lock.environments.len() == 1
                && lock
                    .environments
                    .get("primary")
                    .map(|le| env_matches_locked(&env, le))
                    .unwrap_or(false)
        }
        Value::Build(b) => match &b.toolchain {
            Some(tc) => {
                lock.environments.len() == 1
                    && lock
                        .environments
                        .get("toolchain")
                        .map(|le| env_matches_locked(tc, le))
                        .unwrap_or(false)
            }
            None => lock.environments.is_empty(),
        },
        Value::Shell(sh) => {
            let mut expected_count = 0usize;
            if let Some(ref env) = sh.env {
                expected_count += 1;
                if !lock
                    .environments
                    .get("primary")
                    .map(|le| env_matches_locked(env, le))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
            for (idx, tool) in sh.tools.iter().enumerate() {
                expected_count += 1;
                let key = format!("tool-{}-{}", idx, tool.primary_pkg.as_deref().unwrap_or("app"));
                if !lock
                    .environments
                    .get(&key)
                    .map(|le| env_matches_locked(&tool.env, le))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
            lock.environments.len() == expected_count
        }
        _ => false,
    }
}

fn load_or_resolve_lockfile(
    lock_path: &Path,
    name: &str,
    val: &Value,
    store: &Store,
    strict_locked: bool,
    refresh: bool,
) -> Result<Lockfile, String> {
    if strict_locked {
        return Lockfile::load(lock_path);
    }
    if !refresh && lock_path.exists() {
        if let Ok(existing) = Lockfile::load(lock_path) {
            if lockfile_matches_value(&existing, val) {
                eprintln!("==> Using matching lockfile {}", lock_path.display());
                return Ok(existing);
            }
        }
    }
    let lf = resolve_and_lock_value_opts(name, val, store, refresh, false)?;
    let _ = lf.save(lock_path);
    Ok(lf)
}

fn resolve_and_fetch_env(
    env: &EnvSpec,
    store: &Store,
    refresh: bool,
) -> Result<LockedEnv, String> {
    resolve_and_fetch_env_opts(env, store, refresh, false)
}

fn resolve_and_fetch_env_opts(
    env: &EnvSpec,
    store: &Store,
    refresh: bool,
    recommends: bool,
) -> Result<LockedEnv, String> {
    let index = registry::load_registry_index(&env.domain, &store.root, refresh)?;
    let requested: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
    let resolved = solver::resolve_with_options(
        &index,
        &requested,
        &solver::ResolveOptions {
            include_recommends: recommends,
        },
    )?;
    let locked_pkgs = store.fetch_and_store_packages(&resolved.packages, 6)?;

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

    #[test]
    fn test_shell_hook_and_merge() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseShell = shell {
                env = compose alpine.{ busybox, jq },
                vars = { GREETING = "hello" },
                hook = "export BASE_HOOK=1",
            }

            let devShell = baseShell & {
                vars = { EXTRA = "yes" },
                shellHook = "export EXTRA_HOOK=2",
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("shell with hook should eval");
        assert_eq!(types.get("devShell"), Some(&Type::Shell));
        match eval.bindings.get("devShell") {
            Some(Value::Shell(sh)) => {
                assert_eq!(sh.vars.get("GREETING").map(String::as_str), Some("hello"));
                assert_eq!(sh.vars.get("EXTRA").map(String::as_str), Some("yes"));
                assert_eq!(
                    sh.hook.as_deref(),
                    Some("export BASE_HOOK=1\nexport EXTRA_HOOK=2")
                );
            }
            other => panic!("expected Shell, got {:?}", other),
        }
    }

    #[test]
    fn test_build_main_and_merge() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseApp = build {
                name = "hello-tool",
                toolchain = compose alpine.{ busybox },
                run = cmd "mkdir -p $OUT/bin",
                main = "hello",
            }

            let customApp = baseApp & {
                main = "hello-v2",
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("build with main should eval");
        assert_eq!(types.get("customApp"), Some(&Type::Build));
        match eval.bindings.get("customApp") {
            Some(Value::Build(b)) => {
                assert_eq!(b.name, "hello-tool");
                assert_eq!(b.main.as_deref(), Some("hello-v2"));
            }
            other => panic!("expected Build, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_installable_refs() {
        // Default `.` resolves to `./graft.graft`
        assert_eq!(
            parse_installable(None, None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("./graft.graft"),
                target: None,
            }
        );

        // Flake-style `.#dev`
        assert_eq!(
            parse_installable(Some(".#dev"), None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("./graft.graft"),
                target: Some("dev".into()),
            }
        );

        // File path with `#target`
        assert_eq!(
            parse_installable(Some("examples/devshell.graft#custom"), None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("examples/devshell.graft"),
                target: Some("custom".into()),
            }
        );

        // Default Debian installable (`debian#jq`) uses Trixie + bash
        assert_eq!(
            parse_installable(Some("debian#jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "debian".into(),
                    release: "trixie".into(),
                    arch: default_arch().into(),
                },
                packages: vec!["jq".into()],
            }
        );
        assert_eq!(default_shell_pkg_for("debian"), "bash");

        // Ad-hoc registry package (`alpine#jq`)
        assert_eq!(
            parse_installable(Some("alpine#jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "alpine".into(),
                    release: "3.21".into(),
                    arch: default_arch().into(),
                },
                packages: vec!["jq".into()],
            }
        );

        // Registry with explicit release, arch, and multiple packages
        assert_eq!(
            parse_installable(Some("debian:trixie:aarch64#mawk,jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "debian".into(),
                    release: "trixie".into(),
                    arch: "aarch64".into(),
                },
                packages: vec!["mawk".into(), "jq".into()],
            }
        );

        // Arch registry
        assert_eq!(
            parse_installable(Some("arch#ripgrep"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "arch".into(),
                    release: "latest".into(),
                    arch: default_arch().into(),
                },
                packages: vec!["ripgrep".into()],
            }
        );

        // Conflict between `#target` and `--target`
        assert!(parse_installable(Some("examples/devshell.graft#a"), Some("b")).is_err());
        assert!(parse_installable(Some("alpine#jq"), Some("b")).is_err());
        assert!(parse_installable(Some("alpine#"), None).is_err());
    }

    #[test]
    fn test_resolve_build_binary_and_elf_interp() {
        let tmp = std::env::temp_dir().join(format!("graft-test-bin-{}", std::process::id()));
        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("rg"), "#!/bin/sh\necho hi\n").unwrap();

        // Single binary auto-discovered even when build name differs (`ripgrep` -> `rg`)
        assert_eq!(
            resolve_build_binary(&tmp, None, None, "ripgrep").unwrap(),
            "rg"
        );
        // Explicit `main` overrides
        fs::write(bin_dir.join("helper"), "#!/bin/sh\necho helper\n").unwrap();
        assert_eq!(
            resolve_build_binary(&tmp, None, Some("helper"), "ripgrep").unwrap(),
            "helper"
        );
        // Multiple binaries without `main` or `--program` returns helpful error
        let err = resolve_build_binary(&tmp, None, None, "ripgrep").unwrap_err();
        assert!(err.contains("multiple binaries"), "unexpected err: {}", err);
        // `--program` selects explicitly
        assert_eq!(
            resolve_build_binary(&tmp, Some("rg"), None, "ripgrep").unwrap(),
            "rg"
        );

        let _ = fs::remove_dir_all(&tmp);

        // Minimal synthetic ELF64 header with PT_INTERP (p_type = 3)
        let mut elf = vec![0u8; 64 + 56];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        elf[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert!(runtime::elf_has_interp(&elf));

        // Change p_type to PT_LOAD (1) -> no PT_INTERP (static)
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        assert!(!runtime::elf_has_interp(&elf));
    }

    #[test]
    fn test_cli_definition_and_develop_run_parsing() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        // Verify `graft develop` parses with `-c` and hyphenated args
        let cli = Cli::try_parse_from([
            "graft",
            "develop",
            "examples/devshell.graft",
            "-c",
            "sh",
            "-c",
            "echo hi",
        ])
        .expect("develop -c should parse");
        match cli.command {
            Commands::Develop {
                installable,
                command,
                ..
            } => {
                assert_eq!(installable.as_deref(), Some("examples/devshell.graft"));
                assert_eq!(command, vec!["sh", "-c", "echo hi"]);
            }
            _ => panic!("expected Develop"),
        }

        // Verify `graft run` parses ad-hoc registry installable + forwarded args
        let cli = Cli::try_parse_from(["graft", "run", "alpine#jq", "--", "--version"])
            .expect("run alpine#jq should parse");
        match cli.command {
            Commands::Run {
                installable, args, ..
            } => {
                assert_eq!(installable.as_deref(), Some("alpine#jq"));
                assert_eq!(args, vec!["--version"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn test_extended_nixos_replacement_system_and_home_specs() {
        let src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            import arch from registry.arch { release = "latest", arch = "x86_64" }

            let myTool = build {
                name = "mytool",
                toolchain = compose debian.{ bash, coreutils },
                run = cmd "mkdir -p $OUT/bin && echo hi > $OUT/bin/mytool",
                vars = { CC = "gcc" },
            }

            let base = system {
                hostname = "nixos",
                init = "systemd",
                timezone = "Asia/Seoul",
                locale = {
                    default = "en_US.UTF-8",
                    extra = { LC_TIME = "ko_KR.UTF-8" },
                },
                bootloader = {
                    kind = "systemd-boot",
                    efi_can_touch_variables = true,
                    kernel_params = ["quiet"],
                },
                kernel_modules = {
                    initrd = ["nvme", "btrfs"],
                    boot = ["kvm-amd"],
                },
                kernel = debian.linux-image-amd64,
                firmware = compose debian.{ amd64-microcode, firmware-linux-nonfree },
                base = compose debian.{ systemd, bash, coreutils },
                filesystems = {
                    "/" = { device = "/dev/disk/by-uuid/1111", fsType = "btrfs", options = ["subvol=@"] },
                    "/boot" = { device = "/dev/disk/by-uuid/2222", fsType = "vfat", options = ["fmask=0077"] },
                },
                swap = [ "/dev/disk/by-uuid/3333" ],
                users = {
                    jihoo = {
                        uid = 1000,
                        description = "jihoo",
                        groups = ["wheel", "networkmanager"],
                    },
                },
                enable_units = ["NetworkManager.service"],
                user_units = ["pipewire.service"],
            }

            let merged = base & {
                extra_packages = debian.{ vim, git },
                builds = [ myTool ],
                apps = [ isolate arch.ghostty ],
                enable_units = ["gdm.service"],
            }

            let myHome = home {
                username = "jihoo",
                home_dir = "/tmp/graft-home-test",
                packages = [ isolate arch.ripgrep ],
                builds = [ myTool ],
                files = {
                    ".gitconfig" = "[user]\n\tname = jihoo\n",
                },
                vars = {
                    EDITOR = "nvim",
                },
            }
        "#;

        let (types, eval) = lang::check_and_eval(src).expect("extended system+home must eval");
        assert_eq!(types.get("merged"), Some(&Type::System));
        assert_eq!(types.get("myHome"), Some(&Type::Home));

        match eval.bindings.get("merged") {
            Some(Value::System(s)) => {
                assert_eq!(s.init, "systemd");
                assert_eq!(s.timezone.as_deref(), Some("Asia/Seoul"));
                assert_eq!(s.locale.as_ref().unwrap().default, "en_US.UTF-8");
                assert_eq!(s.locale.as_ref().unwrap().extra["LC_TIME"], "ko_KR.UTF-8");
                assert_eq!(s.bootloader.as_ref().unwrap().kind, "systemd-boot");
                assert_eq!(s.kernel_modules.initrd, vec!["nvme", "btrfs"]);
                assert_eq!(s.kernel_modules.boot, vec!["kvm-amd"]);
                assert_eq!(s.base.packages.len(), 5); // systemd, bash, coreutils + vim, git
                assert_eq!(s.builds.len(), 1);
                assert_eq!(s.apps.len(), 1);
                assert_eq!(s.filesystems.len(), 2);
                assert_eq!(s.swap, vec!["/dev/disk/by-uuid/3333"]);
                assert_eq!(s.users["jihoo"].uid, Some(1000));
                assert_eq!(s.enable_units, vec!["NetworkManager.service", "gdm.service"]);
                assert_eq!(s.user_units, vec!["pipewire.service"]);
            }
            other => panic!("expected System, got {:?}", other),
        }

        match eval.bindings.get("myHome") {
            Some(Value::Home(h)) => {
                assert_eq!(h.username, "jihoo");
                assert_eq!(h.packages.len(), 1);
                assert_eq!(h.builds.len(), 1);
                assert_eq!(h.files[".gitconfig"], "[user]\n\tname = jihoo\n");
                assert_eq!(h.vars["EDITOR"], "nvim");
            }
            other => panic!("expected Home, got {:?}", other),
        }
    }

    #[test]
    fn test_lockfile_matches_value() {
        let (_, eval) = lang::check_and_eval(
            r#"
                import debian from registry.debian { release = "trixie", arch = "x86_64" }
                let dev = shell {
                    env = compose debian.{ bash, jq },
                }
            "#,
        )
        .unwrap();
        let val = eval.bindings.get("dev").unwrap();
        let mut lf = Lockfile::new();
        lf.environments.insert(
            "primary".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["jq".into(), "bash".into()],
                packages: vec![],
            },
        );
        assert!(lockfile_matches_value(&lf, val));

        // Changing a package invalidates the match
        lf.environments.get_mut("primary").unwrap().roots.push("curl".into());
        assert!(!lockfile_matches_value(&lf, val));
    }

    #[test]
    fn test_parse_registry_spec_and_new_cli_commands() {
        let d = parse_registry_spec("debian").unwrap();
        assert_eq!(d.provider, "debian");
        assert_eq!(d.release, "trixie");

        let d2 = parse_registry_spec("debian:sid:aarch64").unwrap();
        assert_eq!(d2.release, "sid");
        assert_eq!(d2.arch, "aarch64");
        assert!(parse_registry_spec("unknown").is_err());

        assert!(Cli::try_parse_from(["graft", "install", "debian#jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "remove", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "search", "ripgrep", "-r", "debian"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "info", "debian#jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "doctor"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "init", "--force"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "tree", "debian#jq"]).is_ok());

        let tmp = std::env::temp_dir().join(format!("graft-init-tpl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let (kind, tpl) = generate_init_template(&tmp);
        assert_eq!(kind, "Generic");
        assert!(lang::check_only(&tpl).is_ok());
        fs::write(tmp.join("Cargo.toml"), "").unwrap();
        let (kind_rs, tpl_rs) = generate_init_template(&tmp);
        assert_eq!(kind_rs, "Rust");
        assert!(lang::check_only(&tpl_rs).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }
}
