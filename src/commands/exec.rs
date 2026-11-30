use crate::cli::{default_shell_pkg_for, parse_backend, parse_installable, InstallableRef};
use crate::commands::resolve::{
    load_or_resolve_lockfile, resolve_and_fetch_app_opts, resolve_and_fetch_env,
};
use crate::commands::{create_out_link, eval_target, eval_target_with_priority, TargetMode};
use graft::builder;
use graft::lang::eval::{EnvSpec, PkgRef, ShellSpec, Value};
use graft::registry::solver;
use graft::runtime::{self, IsolationBackend};
use graft::store::lockfile::{LockedEnv, Lockfile};
use graft::store::Store;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[allow(clippy::too_many_arguments)]
pub fn cmd_build(
    file: PathBuf,
    target: Option<String>,
    backend: Option<String>,
    locked: bool,
    refresh: bool,
    rebuild: bool,
    out_link: Option<PathBuf>,
) -> Result<ExitCode, String> {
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

    let res = builder::run_build_with_options(
        &spec,
        &tc_locked,
        lock_opt.as_ref(),
        base_dir,
        &store,
        force_backend,
        rebuild,
    )?;
    println!(
        "{} '{}' -> {}",
        if res.cached { "CACHED" } else { "BUILT" },
        res.name,
        res.output_dir.display()
    );
    println!("  input hash : {}", res.input_hash);
    println!("  ca output  : sha256:{}", &res.output_ca_hash[..24]);
    if let Some(link_path) = out_link {
        create_out_link(&link_path, &res.output_dir)?;
        println!(
            "  out-link   : {} -> {}",
            link_path.display(),
            res.output_dir.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// `graft develop` (and `graft shell`): Nix-style development shell supporting:
/// - `shell { env, tools, vars, hook }` (executes `hook` / `shellHook` before entering shell or `-c cmd`)
/// - `build { name, toolchain, ... }` (enters interactive shell with the build's toolchain loaded!)
/// - `compose [...]`, `isolate(...)`, `Pkg`, or ad-hoc registry refs like `alpine#jq,curl`
#[allow(clippy::too_many_arguments)]
pub fn run_develop(
    installable: Option<&str>,
    target: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    preferred_shell: Option<&str>,
    cli_env: &[(String, String)],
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
            vars.insert("debian_chroot".to_string(), format!("graft:{}", label));
            vars.insert("PS1".to_string(), format!("(graft:{}) $ ", label));
            for (k, v) in cli_env {
                vars.insert(k.clone(), v.clone());
            }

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
            let (name, val) =
                eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            let lock_path = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("graft.lock");

            let lockfile =
                load_or_resolve_lockfile(&lock_path, &name, &val, &store, locked, refresh)?;

            let mut vars = BTreeMap::new();
            let mut hook: Option<String> = None;
            let mut dev_label = name.clone();
            let mut mounted_inputs: Vec<(String, PathBuf)> = Vec::new();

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
                    vars.extend(spec.vars.clone());
                    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());
                    vars.insert("GRAFT_BUILD_RUN".to_string(), spec.run.rendered.clone());
                    if let Some(ref src) = spec.src {
                        vars.insert("GRAFT_BUILD_SRC".to_string(), src.clone());
                    }
                    if !spec.inputs.is_empty() {
                        let tc_locked = lockfile
                            .environments
                            .get("toolchain")
                            .or_else(|| lockfile.environments.values().next())
                            .ok_or("no toolchain environment found in lockfile")?;
                        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
                        let dep_results = builder::build_dep_inputs(
                            spec,
                            tc_locked,
                            Some(&lockfile),
                            base_dir,
                            &store,
                            force_backend,
                        )?;
                        for dep in dep_results {
                            let safe_dir = builder::sanitize_input_dir(&dep.name);
                            let env_key =
                                format!("INPUT_{}", builder::sanitize_env_ident(&dep.name));
                            if active_backend == IsolationBackend::DirectLoader {
                                vars.insert(env_key, dep.output_dir.display().to_string());
                            } else {
                                vars.insert(env_key, format!("/inputs/{}", safe_dir));
                            }
                            mounted_inputs.push((safe_dir, dep.output_dir));
                        }
                    }
                    eprintln!(
                        "==> Entering build dev shell for '{}' (toolchain{} loaded)",
                        spec.name,
                        if mounted_inputs.is_empty() {
                            ""
                        } else {
                            " + inputs"
                        }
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
            vars.entry("debian_chroot".to_string())
                .or_insert_with(|| format!("graft:{}", dev_label));
            vars.entry("PS1".to_string())
                .or_insert_with(|| format!("(graft:{}) $ ", dev_label));
            for (k, v) in cli_env {
                vars.insert(k.clone(), v.clone());
            }

            let (primary_rootfs, shim_dir) =
                materialize_env_and_shims(&lockfile, &store, active_backend)?;

            let status = if !command.is_empty() {
                runtime::exec_in_rootfs_with_inputs(
                    &primary_rootfs,
                    &command[0],
                    &command[1..],
                    &vars,
                    shim_dir.as_deref(),
                    &mounted_inputs,
                    hook.as_deref(),
                    force_backend,
                )?
            } else {
                let shell_bin = runtime::detect_shell_in_rootfs(&primary_rootfs, preferred_shell)?;
                runtime::exec_in_rootfs_with_inputs(
                    &primary_rootfs,
                    &shell_bin,
                    &[],
                    &vars,
                    shim_dir.as_deref(),
                    &mounted_inputs,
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
#[allow(clippy::too_many_arguments)]
pub fn run_installable(
    installable: Option<&str>,
    target: Option<&str>,
    program: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    cli_env: &[(String, String)],
    args: &[String],
) -> Result<ExitCode, String> {
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;
    let force_backend = parse_backend(backend)?;
    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);
    let cli_vars: BTreeMap<String, String> = cli_env.iter().cloned().collect();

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
                &cli_vars,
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
                        &cli_vars,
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
                        let empty_vars = BTreeMap::new();
                        resolve_and_fetch_app_opts(&app, None, &empty_vars, &store, refresh, false)?
                    };
                    let (base_hash, rootfs) =
                        store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;
                    let preferred = app.primary_pkg.as_deref().or(Some(name.as_str()));
                    let bin_name =
                        resolve_run_binary(&store, &locked_env, &rootfs, program, preferred)?;
                    if let Some(sopts) = app.sandbox_options() {
                        let exec_bin =
                            runtime::sandbox::find_graft_exec_binary(None).ok_or_else(|| {
                                "`graft-exec` binary is required to run `sandbox(...)` apps; build it with `cargo build --release -p graft-exec`."
                                    .to_string()
                            })?;
                        let (act_hash, act_rootfs) =
                            runtime::sandbox::materialize_activated_sandbox_rootfs(
                                &store.root,
                                &base_hash,
                                &rootfs,
                            )?;
                        let spec_dir = store.root.join("envs").join(&act_hash).join("run-specs");
                        let shim_dir = store.root.join("envs").join(&act_hash).join("run-shims");
                        runtime::sandbox::write_sandbox_shims(
                            &shim_dir,
                            &spec_dir,
                            &spec_dir.display().to_string(),
                            &act_rootfs,
                            &[act_rootfs.display().to_string()],
                            &[exec_bin.display().to_string(), "graft-exec".to_string()],
                            Some(std::slice::from_ref(&bin_name)),
                            sopts,
                            &[],
                        )?;
                        let spec_file = spec_dir.join(format!("{}.json", bin_name));
                        eprintln!(
                            "==> Running sandboxed app '{}' -> `{}` (graft-exec namespace)",
                            preferred.unwrap_or(&name),
                            bin_name,
                        );
                        let status = std::process::Command::new(&exec_bin)
                            .arg("--spec")
                            .arg(&spec_file)
                            .arg("--")
                            .args(args)
                            .envs(&cli_vars)
                            .status()
                            .map_err(|e| format!("failed spawning graft-exec: {}", e))?;
                        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
                    }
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
                        &cli_vars,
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
                        &cli_vars,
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
                    for (k, v) in cli_env {
                        vars.insert(k.clone(), v.clone());
                    }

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

pub fn materialize_env_and_shims(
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
        if k == primary_key {
            continue;
        }
        if k.starts_with("tool-") {
            if env.domain != primary_env.domain {
                let gpu_pkgs =
                    solver::detect_gpu_abi_packages(env.packages.iter().map(|p| &p.name));
                if !gpu_pkgs.is_empty() {
                    eprintln!(
                        "  [warn] cross-domain isolated tool '{}' ({}) pulls GPU/Mesa libs ({}); \
                         hardware acceleration may conflict with '{}' drivers — prefer native {} packages for GPU apps.",
                        k,
                        env.domain,
                        gpu_pkgs.join(", "),
                        primary_env.domain,
                        primary_env.provider
                    );
                }
            }
            let (h, rf) = store.materialize_fhs_env(&env.domain, &env.packages)?;
            let allow = store.collect_root_bins(env, &rf);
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

pub fn resolve_run_binary(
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

pub fn resolve_build_binary(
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
