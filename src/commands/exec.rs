use crate::cli::{
    default_shell_pkg_for, parse_backend, parse_installable, EnvShellFormat, InstallableRef,
};
use crate::commands::resolve::{
    load_or_resolve_lockfile, load_or_resolve_lockfile_opts, resolve_and_fetch_app_opts,
    resolve_and_fetch_env,
};
use crate::commands::{
    create_out_link, default_lock_path, eval_target, eval_target_with_priority, project_lock_path,
    TargetMode,
};
use graft_core::builder;
use graft_core::lang::eval::{BuildSpec, EnvSpec, PkgRef, ShellScript, ShellSpec, Value};
use graft_core::registry::solver;
use graft_core::runtime::{self, DevShellOptions, IsolationBackend};
use graft_core::store::lockfile::{LockedEnv, Lockfile};
use graft_core::store::Store;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
    let (name, val) = eval_target(&file, target.as_deref(), true)?;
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
    let lock_path = project_lock_path(&file);
    let lock_opt = if locked {
        Some(Lockfile::load_target(&lock_path, &name)?)
    } else {
        None
    };
    let tc_locked = if let Some(ref lf) = lock_opt {
        lf.environments
            .get("toolchain")
            .or_else(|| {
                spec.toolchain.as_ref().and_then(|tc| {
                    lf.environments
                        .values()
                        .find(|le| crate::commands::resolve::env_matches_locked(tc, le))
                })
            })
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
/// - `shell { env, tools, vars, hook, scripts }` (ergonomic host `$HOME`/`$PWD` by default, `--pure` for hermetic `/work` + `HOME=/tmp`)
/// - `build { name, toolchain, ... }` (enters interactive shell with the build's toolchain loaded!)
/// - `compose [...]`, `isolate(...)`, `Pkg`, or ad-hoc registry refs like `alpine#jq,curl`
#[allow(clippy::too_many_arguments)]
pub fn run_develop(
    installable: Option<&str>,
    target: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    pure: bool,
    host: bool,
    quiet: bool,
    preferred_shell: Option<&str>,
    cli_env: &[(String, String)],
    command: &[String],
) -> Result<ExitCode, String> {
    if host && pure {
        return Err("`--host` and `--pure` are mutually exclusive".to_string());
    }
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;
    let force_backend = parse_backend(backend)?;
    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            if locked {
                return Err("`--locked` requires a local .graft file with a graft.lock".to_string());
            }
            if host {
                let env_spec = EnvSpec {
                    domain: domain.clone(),
                    packages: packages
                        .iter()
                        .map(|name| PkgRef {
                            domain: domain.clone(),
                            name: name.clone(),
                            version_req: None,
                            archive: None,
                        })
                        .collect(),
                };
                let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
                let env_domain = locked_env.domain.clone();
                let mut lf = Lockfile::new();
                lf.environments.insert("primary".to_string(), locked_env);
                let label = format!("{}#{}", domain.provider, packages.join(","));
                let val = Value::Env(env_spec);
                let host_env = prepare_host_dev_env(
                    &label,
                    &val,
                    &lf,
                    None,
                    &store,
                    false,
                    cli_env,
                    force_backend,
                )?;
                if command.is_empty() && !quiet {
                    print_develop_banner(
                        &label,
                        false,
                        DevelopView::HostOverlay,
                        Some(&env_domain),
                        0,
                        &BTreeMap::new(),
                    );
                }
                let status = run_in_host_overlay(&host_env, command, preferred_shell)?;
                return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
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
                        archive: None,
                    })
                    .collect(),
            };
            let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
            let (_, rootfs) =
                store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;

            let label = format!("{}#{}", domain.provider, packages.join(","));
            let mut vars = BTreeMap::new();
            vars.insert("GRAFT_DEV_SHELL".to_string(), label.clone());
            vars.insert("debian_chroot".to_string(), format!("graft:{}", label));
            vars.insert("PS1".to_string(), format!("(graft:{}) $ ", label));
            for (k, v) in cli_env {
                vars.insert(k.clone(), v.clone());
            }

            if command.is_empty() && !quiet {
                print_develop_banner(
                    &label,
                    pure,
                    DevelopView::Sandbox(active_backend, &rootfs),
                    Some(&locked_env.domain),
                    0,
                    &BTreeMap::new(),
                );
            }

            let opts = DevShellOptions {
                pure,
                scripts_dir: None,
            };
            let status = if !command.is_empty() {
                runtime::exec_dev_shell(
                    &rootfs,
                    &command[0],
                    &command[1..],
                    &vars,
                    None,
                    &[],
                    None,
                    &opts,
                    force_backend,
                )?
            } else {
                let shell_bin = runtime::detect_shell_in_rootfs(&rootfs, preferred_shell)?;
                runtime::exec_dev_shell(
                    &rootfs,
                    &shell_bin,
                    &[],
                    &vars,
                    None,
                    &[],
                    None,
                    &opts,
                    force_backend,
                )?
            };
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        InstallableRef::File { path, target } => {
            let (name, val) =
                eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            let lock_path = project_lock_path(&path);

            let lockfile = load_or_resolve_lockfile_opts(
                &lock_path, &name, &val, &store, locked, refresh, quiet,
            )?;

            let mut vars = BTreeMap::new();
            let mut hook: Option<String> = None;
            let mut scripts: BTreeMap<String, ShellScript> = BTreeMap::new();
            let mut dev_label = name.clone();
            let mut mounted_inputs: Vec<(String, PathBuf)> = Vec::new();
            let mut has_primary_env = true;

            match &val {
                Value::Shell(ShellSpec {
                    env,
                    inputs,
                    vars: sv,
                    hook: sh_hook,
                    scripts: sh_scripts,
                    ..
                }) => {
                    has_primary_env = env.is_some();
                    vars = sv.clone();
                    hook = sh_hook.clone();
                    scripts = sh_scripts.clone();
                    // `--host` builds inputs itself, in `prepare_host_dev_env`.
                    if has_primary_env && !host && !inputs.is_empty() {
                        let base_dir = path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."));
                        let dep_results =
                            build_shell_inputs(inputs, &lockfile, base_dir, &store, force_backend)?;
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
                }
                Value::Build(spec) => {
                    dev_label = spec.name.clone();
                    vars.extend(spec.vars.clone());
                    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());
                    vars.insert("GRAFT_BUILD_RUN".to_string(), spec.run.rendered.clone());
                    if let Some(ref src) = spec.src {
                        vars.insert("GRAFT_BUILD_SRC".to_string(), src.clone());
                    }
                    if !host && !spec.inputs.is_empty() {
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
                    if !quiet {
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

            let primary_domain = lockfile
                .environments
                .get("primary")
                .or_else(|| lockfile.environments.get("toolchain"))
                .or_else(|| lockfile.environments.values().next())
                .map(|e| e.domain.clone());

            // Host-overlay shell: a shell with no `env` (only tools/vars/scripts), or `--host`,
            // which keeps the caller's own shell, `$PATH` and host programs (editors, ...) and
            // prepends the env's root binaries, like `eval "$(graft env)"`.
            if !has_primary_env || host {
                if pure {
                    return Err(format!(
                        "`--pure` requires a primary `env = compose ...` in shell '{}' (this shell is a host-overlay shell with only tools/vars/scripts)",
                        dev_label
                    ));
                }
                let host_env = prepare_host_dev_env(
                    &dev_label,
                    &val,
                    &lockfile,
                    Some(&lock_path),
                    &store,
                    false,
                    cli_env,
                    force_backend,
                )?;
                if command.is_empty() && !quiet {
                    print_develop_banner(
                        &dev_label,
                        false,
                        DevelopView::HostOverlay,
                        primary_domain.as_deref().filter(|_| host),
                        host_env.tool_count,
                        &scripts,
                    );
                }
                let status = run_in_host_overlay(&host_env, command, preferred_shell)?;
                return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
            }

            let tool_count = lockfile
                .environments
                .keys()
                .filter(|k| k.starts_with("tool-"))
                .count();

            let (primary_rootfs, shim_dir) =
                materialize_env_and_shims_opts(&lockfile, &store, active_backend, quiet)?;

            if active_backend == IsolationBackend::DirectLoader {
                for sc in scripts.values_mut() {
                    sc.exec = runtime::rewrite_input_path_str(
                        &runtime::rewrite_graft_pkg_path_str(&sc.exec, &primary_rootfs),
                        &mounted_inputs,
                    );
                }
                if let Some(ref mut h) = hook {
                    *h = runtime::rewrite_input_path_str(
                        &runtime::rewrite_graft_pkg_path_str(h, &primary_rootfs),
                        &mounted_inputs,
                    );
                }
            }
            let scripts_dir = runtime::materialize_shell_scripts(&store.root, &scripts)?;

            if command.is_empty() && !quiet {
                print_develop_banner(
                    &dev_label,
                    pure,
                    DevelopView::Sandbox(active_backend, &primary_rootfs),
                    primary_domain.as_deref(),
                    tool_count,
                    &scripts,
                );
            }

            let opts = DevShellOptions { pure, scripts_dir };
            let status = if !command.is_empty() {
                runtime::exec_dev_shell(
                    &primary_rootfs,
                    &command[0],
                    &command[1..],
                    &vars,
                    shim_dir.as_deref(),
                    &mounted_inputs,
                    hook.as_deref(),
                    &opts,
                    force_backend,
                )?
            } else {
                let shell_bin = runtime::detect_shell_in_rootfs(&primary_rootfs, preferred_shell)?;
                runtime::exec_dev_shell(
                    &primary_rootfs,
                    &shell_bin,
                    &[],
                    &vars,
                    shim_dir.as_deref(),
                    &mounted_inputs,
                    hook.as_deref(),
                    &opts,
                    force_backend,
                )?
            };

            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
    }
}

/// What kind of shell `graft develop` enters, for the banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevelopView<'a> {
    /// The composed FHS rootfs at the given path, through `backend`.
    Sandbox(IsolationBackend, &'a Path),
    /// The caller's own shell with the env's tools prepended to `$PATH` (no `env`, or `--host`).
    HostOverlay,
}

const HOST_OVERLAY_MODE: &str = "host-overlay (host $HOME, $PWD & tools; env bins first on PATH)";

fn print_develop_banner(
    label: &str,
    pure: bool,
    view: DevelopView<'_>,
    domain: Option<&str>,
    tool_count: usize,
    scripts: &BTreeMap<String, ShellScript>,
) {
    let (mode, user) = match view {
        DevelopView::HostOverlay => (HOST_OVERLAY_MODE.to_string(), None),
        DevelopView::Sandbox(backend, rootfs) => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
            let (m, u) = runtime::describe_dev_shell(backend, pure, rootfs, &cwd);
            (m, Some(u))
        }
    };
    eprintln!("==> graft devshell '{}' [{}]", label, mode);
    if let Some(d) = domain {
        let extra = if tool_count > 0 {
            format!(" + {} isolated tool(s)", tool_count)
        } else {
            String::new()
        };
        let how = match view {
            DevelopView::HostOverlay => "host overlay",
            DevelopView::Sandbox(backend, _) => backend.label(),
        };
        eprintln!("    env    : {}{} ({})", d, extra, how);
        if let Some(u) = user {
            eprintln!("    user   : {}", u);
        }
    } else if tool_count > 0 {
        eprintln!(
            "    tools  : {} isolated tool(s) (host overlay)",
            tool_count
        );
    }
    if !scripts.is_empty() {
        eprintln!("    tasks  :");
        let width = scripts.keys().map(|k| k.len()).max().unwrap_or(4).max(4);
        for (k, sc) in scripts {
            let summary = sc
                .desc
                .as_deref()
                .unwrap_or_else(|| sc.exec.lines().next().unwrap_or(&sc.exec));
            eprintln!("      {:<width$}  {}", k, summary, width = width);
        }
    }
    match view {
        DevelopView::Sandbox(..) if !pure => eprintln!(
            "    tip    : `--pure` for strict isolation, `--host` for your own shell, `eval \"$(graft env)\"` for IDE/direnv"
        ),
        DevelopView::HostOverlay => eprintln!(
            "    tip    : drop `--host` for the isolated FHS env, `eval \"$(graft env)\"` for IDE/direnv"
        ),
        _ => {}
    }
}

/// Host-overlay view of a Graft devshell, ready for `graft env`, `direnv`, or `graft task --host`.
pub struct HostDevEnv {
    pub label: String,
    pub path_dirs: Vec<PathBuf>,
    pub pkg_config_dirs: Vec<PathBuf>,
    pub vars: BTreeMap<String, String>,
    pub hook: Option<String>,
    pub scripts: BTreeMap<String, ShellScript>,
    pub scripts_dir: Option<PathBuf>,
    pub exposed_bins: Vec<String>,
    pub primary_rootfs: Option<PathBuf>,
    pub lockfile_path: Option<PathBuf>,
    pub tool_count: usize,
}

fn collect_host_allow_bins(
    store: &Store,
    env: &LockedEnv,
    rootfs: &Path,
    all_bins: bool,
) -> Option<Vec<String>> {
    if all_bins || env.roots.is_empty() {
        return store.collect_root_bins(env, rootfs);
    }
    let non_base_roots: Vec<String> = env
        .roots
        .iter()
        .filter(|r| !runtime::HOST_ENV_SKIP_PACKAGES.contains(&r.as_str()))
        .cloned()
        .collect();
    if non_base_roots.is_empty() {
        // User explicitly asked only for base shell/coreutils packages (e.g. `graft env debian#bash`)
        return store.collect_root_bins(env, rootfs);
    }
    // Reuse `Store::collect_root_bins` on the filtered roots so Debian metapackages
    // (e.g. `python3`, `gcc`) and `<prefix>-*` symlinks are discovered without pulling in
    // `coreutils` or base shell binaries.
    let filtered = LockedEnv {
        roots: non_base_roots,
        ..env.clone()
    };
    store.collect_root_bins(&filtered, rootfs)
}

#[allow(clippy::too_many_arguments)]
fn prepare_host_dev_env(
    label: &str,
    val: &Value,
    lockfile: &Lockfile,
    lock_path: Option<&Path>,
    store: &Store,
    all_bins: bool,
    cli_env: &[(String, String)],
    force_backend: Option<IsolationBackend>,
) -> Result<HostDevEnv, String> {
    let mut vars = BTreeMap::new();
    let mut hook: Option<String> = None;
    let mut scripts: BTreeMap<String, ShellScript> = BTreeMap::new();
    let mut dev_label = label.to_string();
    let mut path_dirs: Vec<PathBuf> = Vec::new();
    let mut exposed_bins: Vec<String> = Vec::new();
    let mut mounted_inputs: Vec<(String, PathBuf)> = Vec::new();

    match val {
        Value::Shell(ShellSpec {
            inputs,
            vars: sv,
            hook: sh_hook,
            scripts: sh_scripts,
            ..
        }) => {
            vars = sv.clone();
            hook = sh_hook.clone();
            scripts = sh_scripts.clone();
            if !inputs.is_empty() {
                let base_dir = lock_path
                    .and_then(|p| p.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let dep_results =
                    build_shell_inputs(inputs, lockfile, base_dir, store, force_backend)?;
                for dep in dep_results {
                    let safe_dir = builder::sanitize_input_dir(&dep.name);
                    let env_key = format!("INPUT_{}", builder::sanitize_env_ident(&dep.name));
                    vars.insert(env_key, dep.output_dir.display().to_string());
                    let bin_dir = dep.output_dir.join("bin");
                    if bin_dir.is_dir() {
                        path_dirs.push(bin_dir);
                    }
                    mounted_inputs.push((safe_dir, dep.output_dir));
                }
            }
        }
        Value::Build(spec) => {
            dev_label = spec.name.clone();
            vars.extend(spec.vars.clone());
            vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());
            if !spec.inputs.is_empty() {
                if let Some(tc_locked) = lockfile
                    .environments
                    .get("toolchain")
                    .or_else(|| lockfile.environments.values().next())
                {
                    let base_dir = lock_path
                        .and_then(|p| p.parent())
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    let dep_results = builder::build_dep_inputs(
                        spec,
                        tc_locked,
                        Some(lockfile),
                        base_dir,
                        store,
                        force_backend,
                    )?;
                    for dep in dep_results {
                        let safe_dir = builder::sanitize_input_dir(&dep.name);
                        let env_key = format!("INPUT_{}", builder::sanitize_env_ident(&dep.name));
                        vars.insert(env_key, dep.output_dir.display().to_string());
                        let bin_dir = dep.output_dir.join("bin");
                        if bin_dir.is_dir() {
                            path_dirs.push(bin_dir);
                        }
                        mounted_inputs.push((safe_dir, dep.output_dir));
                    }
                }
            }
        }
        Value::Env(_) | Value::App(_) | Value::Pkg(_) => {}
        other => {
            return Err(format!(
                "cannot export dev environment for binding '{}' of type {} (expected Shell, Build, Env, App, or Pkg)",
                label, other
            ));
        }
    }

    let mut scripts_dir = None;
    let mut primary_rootfs: Option<PathBuf> = None;
    let mut pkg_config_dirs: Vec<PathBuf> = Vec::new();
    let mut primary_hash_opt: Option<String> = None;

    let primary_key = if lockfile.environments.contains_key("primary") {
        Some("primary")
    } else if lockfile.environments.contains_key("toolchain") {
        Some("toolchain")
    } else {
        None
    };

    if let Some(pk) = primary_key {
        let primary_env = &lockfile.environments[pk];
        let (phash, rootfs) =
            store.materialize_fhs_env(&primary_env.domain, &primary_env.packages)?;
        let env_dir = store.root.join("envs").join(&phash);
        let allow_bins = collect_host_allow_bins(store, primary_env, &rootfs, all_bins);
        let should_expose_bins = match &allow_bins {
            Some(bins) => !bins.is_empty(),
            None => all_bins || primary_env.roots.is_empty(),
        };
        if should_expose_bins {
            let allow_slice = allow_bins.as_deref().unwrap_or(&[]);
            let (dev_bin_dir, bins) =
                runtime::materialize_host_dev_bins(&env_dir, &rootfs, allow_slice, all_bins)?;
            if !bins.is_empty() {
                path_dirs.push(dev_bin_dir);
                exposed_bins.extend(bins);
            }
        }
        pkg_config_dirs = runtime::collect_pkg_config_dirs(&rootfs);
        runtime::rewrite_graft_pkg_vars(&mut vars, &rootfs);
        if let Some(ref mut h) = hook {
            *h = runtime::rewrite_graft_pkg_path_str(h, &rootfs);
        }
        for sc in scripts.values_mut() {
            sc.exec = runtime::rewrite_graft_pkg_path_str(&sc.exec, &rootfs);
        }
        primary_rootfs = Some(rootfs);
        primary_hash_opt = Some(phash);
    }

    if !mounted_inputs.is_empty() {
        runtime::rewrite_input_vars(&mut vars, &mounted_inputs);
        if let Some(ref mut h) = hook {
            *h = runtime::rewrite_input_path_str(h, &mounted_inputs);
        }
        for sc in scripts.values_mut() {
            sc.exec = runtime::rewrite_input_path_str(&sc.exec, &mounted_inputs);
        }
    }

    if let Some(scdir) = runtime::materialize_shell_scripts(&store.root, &scripts)? {
        path_dirs.insert(0, scdir.clone());
        scripts_dir = Some(scdir);
    }

    // Materialize isolated cross-domain `shell.tools` shims (already host-runnable!)
    let mut isolated_apps = Vec::new();
    for (k, env) in &lockfile.environments {
        if k.starts_with("tool-") {
            let (h, rf) = store.materialize_fhs_env(&env.domain, &env.packages)?;
            let allow = store.collect_root_bins(env, &rf);
            isolated_apps.push((h, rf, allow));
        }
    }
    let tool_count = isolated_apps.len();
    if !isolated_apps.is_empty() {
        let sdir = if let Some(ref ph) = primary_hash_opt {
            store.root.join("envs").join(ph).join("shims")
        } else {
            let mut key = String::new();
            for (h, _, _) in &isolated_apps {
                key.push_str(&h[..8.min(h.len())]);
            }
            store
                .root
                .join("envs")
                .join(format!(".tools-{}", key))
                .join("shims")
        };
        let exposed = runtime::materialize_shims_filtered(&sdir, &isolated_apps)?;
        if !exposed.is_empty() {
            path_dirs.push(sdir);
            for e in exposed {
                if let Some(name) = e.split_whitespace().next() {
                    if !exposed_bins.iter().any(|b| b == name) {
                        exposed_bins.push(name.to_string());
                    }
                }
            }
        }
    }

    vars.entry("GRAFT_DEV_SHELL".to_string())
        .or_insert_with(|| dev_label.clone());
    vars.entry("GRAFT_ENV".to_string())
        .or_insert_with(|| "1".to_string());
    if let Some(ref rf) = primary_rootfs {
        vars.entry("GRAFT_ENV_ROOT".to_string())
            .or_insert_with(|| rf.display().to_string());
    }
    for (k, v) in cli_env {
        vars.insert(k.clone(), v.clone());
    }
    exposed_bins.sort();
    exposed_bins.dedup();

    Ok(HostDevEnv {
        label: dev_label,
        path_dirs,
        pkg_config_dirs,
        vars,
        hook,
        scripts,
        scripts_dir,
        exposed_bins,
        primary_rootfs,
        lockfile_path: lock_path.map(Path::to_path_buf),
        tool_count,
    })
}

fn run_in_host_overlay(
    env: &HostDevEnv,
    command: &[String],
    preferred_shell: Option<&str>,
) -> Result<std::process::ExitStatus, String> {
    let mut new_path_parts: Vec<String> = env
        .path_dirs
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    if let Ok(cur) = std::env::var("PATH") {
        if !cur.is_empty() {
            new_path_parts.push(cur);
        }
    }
    let path_val = new_path_parts.join(":");

    let pkg_config_val = if !env.pkg_config_dirs.is_empty() {
        let mut parts: Vec<String> = env
            .pkg_config_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        if let Ok(cur) = std::env::var("PKG_CONFIG_PATH") {
            if !cur.is_empty() {
                parts.push(cur);
            }
        }
        Some(parts.join(":"))
    } else {
        None
    };

    let (prog, prog_args): (String, Vec<String>) = if !command.is_empty() {
        (command[0].clone(), command[1..].to_vec())
    } else {
        let sh = preferred_shell
            .map(str::to_string)
            .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "/bin/sh".to_string());
        (sh, Vec::new())
    };

    let mut cmd = if let Some(h) = env.hook.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg(format!("{}\nexec \"$@\"", h))
            .arg("graft-develop")
            .arg(&prog)
            .args(&prog_args);
        c
    } else {
        let mut c = Command::new(&prog);
        c.args(&prog_args);
        c
    };

    cmd.env("PATH", path_val);
    if let Some(pc) = pkg_config_val {
        cmd.env("PKG_CONFIG_PATH", pc);
    }
    for (k, v) in &env.vars {
        cmd.env(k, v);
    }
    cmd.status()
        .map_err(|e| format!("failed spawning '{}' in host overlay: {}", prog, e))
}

fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn fish_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn parse_simple_posix_export(line: &str) -> Option<(&str, String)> {
    let rest = line.strip_prefix("export ")?.trim();
    let (key, raw_val) = rest.split_once('=')?;
    if !runtime::is_valid_shell_ident(key) {
        return None;
    }
    let val = if raw_val.len() >= 2 && raw_val.starts_with('\'') && raw_val.ends_with('\'') {
        let inner = &raw_val[1..raw_val.len() - 1];
        if inner.contains('\'') {
            return None;
        }
        inner.to_string()
    } else if raw_val.len() >= 2 && raw_val.starts_with('"') && raw_val.ends_with('"') {
        let inner = &raw_val[1..raw_val.len() - 1];
        if inner.contains(['$', '`', '\\', '"']) {
            return None;
        }
        inner.to_string()
    } else {
        if raw_val.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '$' | '`' | ';' | '&' | '|' | '>' | '<' | '\'' | '"' | '\\'
                )
        }) {
            return None;
        }
        raw_val.to_string()
    };
    Some((key, val))
}

fn render_fish_hook(hook: &str) -> (String, bool) {
    let mut out = String::new();
    let mut skipped_any = false;
    for raw_line in hook.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(raw_line);
            out.push('\n');
        } else if let Some((k, v)) = parse_simple_posix_export(trimmed) {
            out.push_str(&format!("set -gx {} {}\n", k, fish_quote(&v)));
        } else {
            skipped_any = true;
            out.push_str(&format!(
                "# [graft] skipped POSIX hook line (not valid fish syntax): {}\n",
                trimmed
            ));
        }
    }
    (out, skipped_any)
}

/// Renders shell export statements (or JSON) for `graft env`.
pub fn render_env_exports(env: &HostDevEnv, format: EnvShellFormat) -> Result<String, String> {
    match format {
        EnvShellFormat::Json => {
            let doc = serde_json::json!({
                "shell": env.label,
                "path": env.path_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                "pkg_config_path": env.pkg_config_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                "vars": env.vars,
                "scripts": env.scripts,
                "hook": env.hook,
                "exposed_bins": env.exposed_bins,
                "rootfs": env.primary_rootfs.as_ref().map(|p| p.display().to_string()),
                "lockfile": env.lockfile_path.as_ref().map(|p| p.display().to_string()),
            });
            serde_json::to_string_pretty(&doc)
                .map(|s| format!("{}\n", s))
                .map_err(|e| format!("json serialize error: {}", e))
        }
        EnvShellFormat::Bash | EnvShellFormat::Zsh | EnvShellFormat::Sh => {
            let mut out = String::new();
            if !env.path_dirs.is_empty() {
                let joined = env
                    .path_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                out.push_str(&format!(
                    "export PATH={}${{PATH:+:\"$PATH\"}}\n",
                    sh_single_quote(&joined)
                ));
            }
            if !env.pkg_config_dirs.is_empty() {
                let joined = env
                    .pkg_config_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                out.push_str(&format!(
                    "export PKG_CONFIG_PATH={}${{PKG_CONFIG_PATH:+:\"$PKG_CONFIG_PATH\"}}\n",
                    sh_single_quote(&joined)
                ));
            }
            for (k, v) in &env.vars {
                if !runtime::is_valid_shell_ident(k) {
                    return Err(format!(
                        "invalid environment variable name '{}' for shell export (expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*)",
                        k
                    ));
                }
                out.push_str(&format!("export {}={}\n", k, sh_single_quote(v)));
            }
            if let Some(h) = env.hook.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                out.push_str(h);
                out.push('\n');
            }
            Ok(out)
        }
        EnvShellFormat::Fish => {
            let mut out = String::new();
            if !env.path_dirs.is_empty() {
                let quoted: Vec<String> = env
                    .path_dirs
                    .iter()
                    .map(|p| fish_quote(&p.display().to_string()))
                    .collect();
                out.push_str(&format!(
                    "fish_add_path --prepend --move {}\n",
                    quoted.join(" ")
                ));
            }
            if !env.pkg_config_dirs.is_empty() {
                let joined = env
                    .pkg_config_dirs
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":");
                out.push_str(&format!(
                    "if set -q PKG_CONFIG_PATH; set -gx PKG_CONFIG_PATH {}:$PKG_CONFIG_PATH; else; set -gx PKG_CONFIG_PATH {}; end\n",
                    fish_quote(&joined),
                    fish_quote(&joined)
                ));
            }
            for (k, v) in &env.vars {
                if !runtime::is_valid_shell_ident(k) {
                    return Err(format!(
                        "invalid environment variable name '{}' for shell export (expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*)",
                        k
                    ));
                }
                out.push_str(&format!("set -gx {} {}\n", k, fish_quote(v)));
            }
            if let Some(h) = env.hook.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (rendered, skipped) = render_fish_hook(h);
                if skipped {
                    eprintln!(
                        "  [warn] shell.hook contains POSIX shell syntax that cannot be safely emitted for fish; skipped in fish output"
                    );
                }
                out.push_str("# hook:\n");
                out.push_str(&rendered);
            }
            Ok(out)
        }
    }
}

fn sh_quote_if_needed(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '+'))
    {
        s.to_string()
    } else {
        sh_single_quote(s)
    }
}

/// Renders a ready-to-paste `.envrc` snippet for `direnv`.
pub fn render_direnv_snippet(
    installable: Option<&str>,
    target: Option<&str>,
    all_bins: bool,
    locked: bool,
    cli_env: &[(String, String)],
) -> String {
    let mut cmd = String::from("graft env --shell bash");
    if let Some(inst) = installable {
        cmd.push(' ');
        cmd.push_str(&sh_single_quote(inst));
    }
    if let Some(t) = target {
        cmd.push_str(" --target ");
        cmd.push_str(&sh_single_quote(t));
    }
    if all_bins {
        cmd.push_str(" --all-bins");
    }
    if locked {
        cmd.push_str(" --locked");
    }
    for (k, v) in cli_env {
        cmd.push_str(" -e ");
        cmd.push_str(&sh_single_quote(&format!("{}={}", k, v)));
    }

    let watch_lines = match parse_installable(installable, target) {
        Ok(InstallableRef::File { path, .. }) => {
            let clean_path = path.strip_prefix(".").unwrap_or(&path);
            let lock = default_lock_path(clean_path);
            format!(
                "watch_file {}\nwatch_file {}\n",
                sh_quote_if_needed(&clean_path.display().to_string()),
                sh_quote_if_needed(&lock.display().to_string())
            )
        }
        Ok(InstallableRef::Registry { .. }) => String::new(),
        Err(_) => "watch_file graft.graft\nwatch_file graft.lock\n".to_string(),
    };

    format!(
        "# Add this to `.envrc` and run `direnv allow`:\n\
         {}eval \"$({})\"\n",
        watch_lines, cmd
    )
}

/// `graft env`: emit shell exports (`eval "$(graft env)"`) or JSON for zero-container host/IDE devshells.
#[allow(clippy::too_many_arguments)]
pub fn run_env(
    installable: Option<&str>,
    target: Option<&str>,
    format: EnvShellFormat,
    locked: bool,
    refresh: bool,
    all_bins: bool,
    direnv: bool,
    cli_env: &[(String, String)],
) -> Result<ExitCode, String> {
    if direnv {
        print!(
            "{}",
            render_direnv_snippet(installable, target, all_bins, locked, cli_env)
        );
        return Ok(ExitCode::SUCCESS);
    }
    let parsed = parse_installable(installable, target)?;
    let store = Store::open(Store::default_root())?;

    let host_env = match parsed {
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
                        archive: None,
                    })
                    .collect(),
            };
            let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
            let mut lf = Lockfile::new();
            lf.environments.insert("primary".to_string(), locked_env);
            let label = format!("{}#{}", domain.provider, packages.join(","));
            let val = Value::Env(env_spec);
            prepare_host_dev_env(&label, &val, &lf, None, &store, all_bins, cli_env, None)?
        }
        InstallableRef::File { path, target } => {
            let (name, val) =
                eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            let lock_path = project_lock_path(&path);
            let lockfile = load_or_resolve_lockfile_opts(
                &lock_path, &name, &val, &store, locked, refresh, false,
            )?;
            prepare_host_dev_env(
                &name,
                &val,
                &lockfile,
                Some(&lock_path),
                &store,
                all_bins,
                cli_env,
                None,
            )?
        }
    };

    print!("{}", render_env_exports(&host_env, format)?);
    Ok(ExitCode::SUCCESS)
}

/// `graft task`: list or execute project tasks declared in `shell { scripts = { ... } }`.
#[allow(clippy::too_many_arguments)]
pub fn run_task(
    task_name: Option<&str>,
    file: Option<&str>,
    target: Option<&str>,
    backend: Option<&str>,
    locked: bool,
    refresh: bool,
    pure: bool,
    host: bool,
    json: bool,
    args: &[String],
) -> Result<ExitCode, String> {
    let parsed = parse_installable(file, target)?;
    let (path, target_name) = match parsed {
        InstallableRef::File { path, target } => (path, target),
        InstallableRef::Registry { .. } => {
            return Err(
                "`graft task` requires a local `.graft` file with `shell { scripts = { ... } }`"
                    .to_string(),
            );
        }
    };

    let (binding_name, val) =
        eval_target_with_priority(&path, target_name.as_deref(), TargetMode::Develop)?;
    let Value::Shell(ref sh) = val else {
        return Err(format!(
            "binding '{}' in {} is {}, expected a `shell {{ scripts = {{ ... }} }}`",
            binding_name,
            path.display(),
            val
        ));
    };

    let Some(name) = task_name else {
        if json {
            let doc = serde_json::json!({
                "file": path.display().to_string(),
                "shell": binding_name,
                "tasks": sh.scripts,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc)
                    .map_err(|e| format!("json serialize error: {}", e))?
            );
            return Ok(ExitCode::SUCCESS);
        }
        if sh.scripts.is_empty() {
            println!(
                "No tasks defined in {}#{} (add `scripts = {{ test = \"...\" }}` to `shell {{ ... }}`).",
                path.display(),
                binding_name
            );
            return Ok(ExitCode::SUCCESS);
        }
        println!("Tasks in {}#{}:", path.display(), binding_name);
        let width = sh.scripts.keys().map(|k| k.len()).max().unwrap_or(4).max(4);
        for (k, sc) in &sh.scripts {
            match &sc.desc {
                Some(desc) => println!("  {:<width$}  {}", k, desc, width = width),
                None => {
                    let preview = sc.exec.lines().next().unwrap_or(&sc.exec);
                    println!("  {:<width$}  {}", k, preview, width = width);
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    };

    if !sh.scripts.contains_key(name) {
        let avail: Vec<&str> = sh.scripts.keys().map(String::as_str).collect();
        return Err(if avail.is_empty() {
            format!(
                "task '{}' not found: shell '{}' in {} defines no `scripts`",
                name,
                binding_name,
                path.display()
            )
        } else {
            format!(
                "task '{}' not found in {}#{} (available: {})",
                name,
                path.display(),
                binding_name,
                avail.join(", ")
            )
        });
    }

    let store = Store::open(Store::default_root())?;
    let lock_path = project_lock_path(&path);
    let force_backend = parse_backend(backend)?;

    // Run on host when `--host` is passed or when the shell has no primary `env` (host-overlay shell).
    if host || sh.env.is_none() {
        if pure {
            return Err(
                "`--pure` cannot be combined with `--host` or a shell without `env`".to_string(),
            );
        }
        let lockfile = load_or_resolve_lockfile_opts(
            &lock_path,
            &binding_name,
            &val,
            &store,
            locked,
            refresh,
            true,
        )?;
        let host_env = prepare_host_dev_env(
            &binding_name,
            &val,
            &lockfile,
            Some(&lock_path),
            &store,
            false,
            &[],
            force_backend,
        )?;
        let script_path = host_env
            .scripts_dir
            .as_ref()
            .ok_or("scripts directory was not materialized")?
            .join(name);
        let mut cmd_vec = Vec::with_capacity(args.len() + 1);
        cmd_vec.push(script_path.display().to_string());
        cmd_vec.extend(args.iter().cloned());
        let status = run_in_host_overlay(&host_env, &cmd_vec, None)?;
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }

    let active_backend = force_backend.unwrap_or_else(runtime::detect_backend);
    let lockfile = load_or_resolve_lockfile_opts(
        &lock_path,
        &binding_name,
        &val,
        &store,
        locked,
        refresh,
        true,
    )?;
    let (primary_rootfs, shim_dir) =
        materialize_env_and_shims_opts(&lockfile, &store, active_backend, true)?;

    let mut vars = sh.vars.clone();
    vars.entry("GRAFT_DEV_SHELL".to_string())
        .or_insert_with(|| binding_name.clone());
    let mut mounted_inputs: Vec<(String, PathBuf)> = Vec::new();
    if !sh.inputs.is_empty() {
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dep_results =
            build_shell_inputs(&sh.inputs, &lockfile, base_dir, &store, force_backend)?;
        for dep in dep_results {
            let safe_dir = builder::sanitize_input_dir(&dep.name);
            let env_key = format!("INPUT_{}", builder::sanitize_env_ident(&dep.name));
            if active_backend == IsolationBackend::DirectLoader {
                vars.insert(env_key, dep.output_dir.display().to_string());
            } else {
                vars.insert(env_key, format!("/inputs/{}", safe_dir));
            }
            mounted_inputs.push((safe_dir, dep.output_dir));
        }
    }

    let mut scripts = sh.scripts.clone();
    let mut hook = sh.hook.clone();
    if active_backend == IsolationBackend::DirectLoader {
        for sc in scripts.values_mut() {
            sc.exec = runtime::rewrite_input_path_str(
                &runtime::rewrite_graft_pkg_path_str(&sc.exec, &primary_rootfs),
                &mounted_inputs,
            );
        }
        if let Some(ref mut h) = hook {
            *h = runtime::rewrite_input_path_str(
                &runtime::rewrite_graft_pkg_path_str(h, &primary_rootfs),
                &mounted_inputs,
            );
        }
    }
    let scripts_dir = runtime::materialize_shell_scripts(&store.root, &scripts)?
        .ok_or("scripts directory was not materialized")?;

    // Invoke the materialized task wrapper by its exact path inside the active backend so a
    // `shell.hook` modifying `PATH` or a system utility like `/usr/bin/test` can never shadow it.
    let task_program = match active_backend {
        IsolationBackend::DirectLoader => scripts_dir.join(name).display().to_string(),
        IsolationBackend::Bubblewrap if !pure => format!("/graft-scripts/{}", name),
        IsolationBackend::Bubblewrap | IsolationBackend::UnshareChroot => {
            format!(
                "{}/{}",
                runtime::scripts_mount_target(&primary_rootfs),
                name
            )
        }
    };

    let opts = DevShellOptions {
        pure,
        scripts_dir: Some(scripts_dir),
    };
    let status = runtime::exec_dev_shell(
        &primary_rootfs,
        &task_program,
        args,
        &vars,
        shim_dir.as_deref(),
        &mounted_inputs,
        hook.as_deref(),
        &opts,
        force_backend,
    )?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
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
                        archive: None,
                    })
                    .collect(),
            };
            let locked_env = resolve_and_fetch_env(&env_spec, &store, refresh)?;
            let (_, rootfs) =
                store.materialize_fhs_env(&locked_env.domain, &locked_env.packages)?;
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
            let status =
                runtime::exec_in_rootfs(&rootfs, &bin_name, args, &cli_vars, None, force_backend)?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
        InstallableRef::File { path, target } => {
            let (name, val) = eval_target_with_priority(&path, target.as_deref(), TargetMode::Run)?;
            let lock_path = project_lock_path(&path);

            match val {
                Value::Build(spec) => {
                    let lock_opt = if locked {
                        Some(Lockfile::load_target(&lock_path, &name)?)
                    } else {
                        None
                    };
                    let tc_locked = if let Some(ref lf) = lock_opt {
                        lf.environments
                            .get("toolchain")
                            .or_else(|| {
                                spec.toolchain.as_ref().and_then(|tc| {
                                    lf.environments.values().find(|le| {
                                        crate::commands::resolve::env_matches_locked(tc, le)
                                    })
                                })
                            })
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
                        let lf = Lockfile::load_target(&lock_path, &name)?;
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
                        let lf = Lockfile::load_target(&lock_path, &name)?;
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
                    let bin_name =
                        resolve_run_binary(&store, &locked_env, &rootfs, program, Some(&pkg.name))?;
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
                    let mut mounted_inputs: Vec<(String, PathBuf)> = Vec::new();
                    if let Value::Shell(ShellSpec {
                        inputs,
                        vars: sv,
                        hook: sh_hook,
                        ..
                    }) = &val
                    {
                        vars = sv.clone();
                        hook = sh_hook.clone();
                        if !inputs.is_empty() {
                            let base_dir = path
                                .parent()
                                .filter(|p| !p.as_os_str().is_empty())
                                .unwrap_or_else(|| Path::new("."));
                            let dep_results = build_shell_inputs(
                                inputs,
                                &lockfile,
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
                    }
                    vars.entry("PS1".to_string())
                        .or_insert_with(|| "(graft) $ ".to_string());
                    for (k, v) in cli_env {
                        vars.insert(k.clone(), v.clone());
                    }

                    let (primary_rootfs, shim_dir) =
                        materialize_env_and_shims(&lockfile, &store, active_backend)?;
                    if active_backend == IsolationBackend::DirectLoader {
                        if let Some(ref mut h) = hook {
                            *h = runtime::rewrite_input_path_str(
                                &runtime::rewrite_graft_pkg_path_str(h, &primary_rootfs),
                                &mounted_inputs,
                            );
                        }
                    }
                    let status = runtime::exec_in_rootfs_with_inputs(
                        &primary_rootfs,
                        &args[0],
                        &args[1..],
                        &vars,
                        shim_dir.as_deref(),
                        &mounted_inputs,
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

fn build_shell_inputs(
    inputs: &[BuildSpec],
    lockfile: &Lockfile,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<Vec<builder::BuildResult>, String> {
    let mut results = Vec::with_capacity(inputs.len());
    for (idx, dep) in inputs.iter().enumerate() {
        let key = format!("input-{}-{}", idx, dep.name);
        let tc_locked = if let Some(le) = lockfile.environments.get(&key) {
            le.clone()
        } else {
            let tc = dep
                .toolchain
                .as_ref()
                .ok_or_else(|| format!("build input '{}' is missing a `toolchain`", dep.name))?;
            resolve_and_fetch_env(tc, store, false)?
        };
        let res = builder::run_build_with_lock(
            dep,
            &tc_locked,
            Some(lockfile),
            base_dir,
            store,
            force_backend,
        )?;
        results.push(res);
    }
    Ok(results)
}

pub fn materialize_env_and_shims(
    lockfile: &Lockfile,
    store: &Store,
    active_backend: IsolationBackend,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    materialize_env_and_shims_opts(lockfile, store, active_backend, false)
}

pub fn materialize_env_and_shims_opts(
    lockfile: &Lockfile,
    store: &Store,
    active_backend: IsolationBackend,
    quiet: bool,
) -> Result<(PathBuf, Option<PathBuf>), String> {
    if !quiet {
        eprintln!(
            "==> Materializing zero-patch FHS environment (backend: {})",
            active_backend.label()
        );
    }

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
        if !quiet {
            eprintln!(
                "==> Exposed {} isolated cross-domain shim(s)",
                exposed.len()
            );
        }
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
            for b in store.list_package_bins_for(&lp.sha256, lp.strip) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use graft_core::store::lockfile::LockedPackage;
    use std::os::unix::fs::PermissionsExt;

    fn make_pkg(store: &Store, name: &str, sha: &str, bins: &[&str]) -> LockedPackage {
        let pkg_dir = store.root.join("packages").join(sha);
        fs::create_dir_all(pkg_dir.join("usr/bin")).unwrap();
        for b in bins {
            let p = pkg_dir.join("usr/bin").join(b);
            fs::write(&p, b"#!/bin/sh\n").unwrap();
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
        }
        LockedPackage {
            name: name.to_string(),
            version: "1.0".to_string(),
            arch: "x86_64".to_string(),
            url: String::new(),
            sha256: sha.to_string(),
            upstream_checksum: String::new(),
            size: 0,
            depends: Vec::new(),
            source: None,
            source_version: None,
            alternatives: std::collections::BTreeMap::new(),
            strip: 0,
            prefix: None,
            sig_url: None,
        }
    }

    #[test]
    fn collect_host_allow_bins_preserves_metapackages_and_skips_coreutils() {
        let base = std::env::temp_dir().join(format!("graft-host-bins-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.join("store")).unwrap();
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::write(rootfs.join("usr/bin/python3"), b"#!/bin/sh\n").unwrap();
        fs::write(rootfs.join("usr/bin/git"), b"#!/bin/sh\n").unwrap();
        fs::write(rootfs.join("usr/bin/ls"), b"#!/bin/sh\n").unwrap();

        // `python3` is a metapackage whose own pkg dir has no bins, while `python3-minimal`
        // provides `/usr/bin/python3` in rootfs. `coreutils` provides `ls`. `git` provides `git`.
        let env = LockedEnv {
            domain: "debian:trixie:x86_64".into(),
            provider: "debian".into(),
            release: "trixie".into(),
            arch: "x86_64".into(),
            roots: vec!["coreutils".into(), "python3".into(), "git".into()],
            packages: vec![
                make_pkg(&store, "coreutils", "sha_coreutils", &["ls", "cp"]),
                make_pkg(&store, "python3", "sha_py3_meta", &[]),
                make_pkg(&store, "python3-minimal", "sha_py3_min", &["python3"]),
                make_pkg(&store, "git", "sha_git", &["git"]),
            ],
            variant: None,
        };

        let bins = collect_host_allow_bins(&store, &env, &rootfs, false).unwrap();
        assert_eq!(bins, vec!["git".to_string(), "python3".to_string()]);
        assert!(!bins.iter().any(|b| b == "ls" || b == "cp"));

        // Library-only env (only coreutils + libc6-dev with no bins) returns None rather than
        // leaking `coreutils` binaries via fallback.
        let lib_env = LockedEnv {
            domain: "debian:trixie:x86_64".into(),
            provider: "debian".into(),
            release: "trixie".into(),
            arch: "x86_64".into(),
            roots: vec!["coreutils".into(), "libc6-dev".into()],
            packages: vec![
                make_pkg(&store, "coreutils", "sha_coreutils", &["ls", "cp"]),
                make_pkg(&store, "libc6-dev", "sha_libc_dev", &[]),
            ],
            variant: None,
        };
        assert_eq!(
            collect_host_allow_bins(&store, &lib_env, &rootfs, false),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn render_env_exports_validates_var_names_and_handles_fish_hooks() {
        let mut vars = BTreeMap::new();
        vars.insert("GOOD_VAR".into(), "1".into());
        let env = HostDevEnv {
            label: "dev".into(),
            path_dirs: vec![PathBuf::from("/opt/graft/bin")],
            pkg_config_dirs: Vec::new(),
            vars,
            hook: Some("export SIMPLE_OK='hi'\nif [ -f .env ]; then echo x; fi".into()),
            scripts: BTreeMap::new(),
            scripts_dir: None,
            exposed_bins: Vec::new(),
            primary_rootfs: None,
            lockfile_path: None,
            tool_count: 0,
        };

        let bash = render_env_exports(&env, EnvShellFormat::Bash).unwrap();
        assert!(bash.contains("export PATH='/opt/graft/bin'${PATH:+:\"$PATH\"}\n"));
        assert!(bash.contains("export GOOD_VAR='1'\n"));

        let fish = render_env_exports(&env, EnvShellFormat::Fish).unwrap();
        assert!(fish.contains("set -gx SIMPLE_OK 'hi'\n"), "{}", fish);
        assert!(
            fish.contains("# [graft] skipped POSIX hook line"),
            "non-fish POSIX syntax should be commented out safely: {}",
            fish
        );

        let mut bad = env;
        bad.vars.insert("BAD;rm -rf /".into(), "x".into());
        assert!(render_env_exports(&bad, EnvShellFormat::Bash).is_err());
        assert!(render_env_exports(&bad, EnvShellFormat::Fish).is_err());
    }
}
