use crate::commands::{default_lock_path, eval_lock_targets};
use crate::inspect::collect_build_toolchains;
use graft_core::lang::eval::{AppSpec, EnvSpec, Value};
use graft_core::lang::types::{default_arch, set_arch_override, SUPPORTED_ARCHES};
use graft_core::registry::{self, solver};
use graft_core::runtime;
use graft_core::store::lockfile::{split_target_key, target_key, LockedEnv, Lockfile};
use graft_core::store::Store;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// `graft lock`: resolves the named targets (or every lockable binding) for each architecture in
/// `arches` (or the host's) and writes them to the lockfile, keeping other architectures' entries.
#[allow(clippy::too_many_arguments)]
pub fn cmd_lock(
    file: PathBuf,
    targets: Vec<String>,
    arches: Vec<String>,
    output: Option<PathBuf>,
    refresh: bool,
    recommends: bool,
    check: bool,
) -> Result<ExitCode, String> {
    let output_explicit = output.is_some();
    let output = output.unwrap_or_else(|| default_lock_path(&file));
    graft_core::store::gcroots::set_project(&file, &output);
    let mut rerun_hint = format!("graft lock {}", file.display());
    for t in &targets {
        rerun_hint.push_str(&format!(" -t {}", t));
    }
    for a in &arches {
        rerun_hint.push_str(&format!(" --arch {}", a));
    }
    if output_explicit {
        rerun_hint.push_str(&format!(" -o {}", output.display()));
    }
    for a in &arches {
        if !SUPPORTED_ARCHES.contains(&a.as_str()) {
            return Err(format!(
                "unsupported architecture '{}' (expected x86_64 or aarch64)",
                a
            ));
        }
    }
    let host = default_arch().to_string();
    if check {
        let existing = Lockfile::load(&output)
            .map_err(|e| format!("lockfile check failed: {} (run `{}`)", e, rerun_hint))?;
        return match check_lockfile(&file, &existing, &targets, &arches) {
            Ok(n) => {
                println!(
                    "OK: {} matches {} ({} environment(s)).",
                    output.display(),
                    file.display(),
                    n
                );
                Ok(ExitCode::SUCCESS)
            }
            Err(why) => Err(format!(
                "lockfile {} is out of date with {}: {} (run `{}`)",
                output.display(),
                file.display(),
                why,
                rerun_hint
            )),
        };
    }

    let arches = if arches.is_empty() {
        vec![host.clone()]
    } else {
        arches
    };
    let prev_lock = Lockfile::load(&output).ok();
    let store = Store::open(Store::default_root())?;
    // Another architecture's packages are only recorded, never unpacked here.
    let foreign_store = Store::open(Store::default_root())?.lock_only();
    // (target, arch) -> closure, in locking order; the first target of the host's architecture
    // (else of the first architecture) also becomes the single-target `environments`.
    let mut locked: Vec<(String, String, Lockfile)> = Vec::new();
    for arch in &arches {
        let resolved = with_arch(arch, || -> Result<Vec<(String, Lockfile)>, String> {
            let mut out = Vec::new();
            for (name, val) in eval_lock_targets(&file, &targets)? {
                let store = if *arch == host {
                    &store
                } else {
                    &foreign_store
                };
                let lf = resolve_and_lock_value_opts(&name, &val, store, refresh, recommends)?;
                out.push((name, lf));
            }
            Ok(out)
        })?;
        for (name, lf) in resolved {
            locked.push((name, arch.clone(), lf));
        }
    }

    let mut lockfile = Lockfile::new();
    if let Some(ref prev) = prev_lock {
        // Keep what this run did not lock: other architectures, and with `-t`, other targets.
        lockfile.targets = prev
            .targets
            .iter()
            .filter(|(k, _)| match split_target_key(k) {
                Some((name, arch)) => {
                    !arches.iter().any(|a| a == arch)
                        || (!targets.is_empty() && !targets.iter().any(|t| t == name))
                }
                None => false,
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
    }
    for (name, arch, lf) in &locked {
        lockfile
            .targets
            .insert(target_key(name, arch), lf.environments.clone());
    }
    let primary = locked
        .iter()
        .find(|(_, a, _)| *a == host)
        .or_else(|| locked.first());
    match primary {
        Some((_, _, lf)) => lockfile.environments = lf.environments.clone(),
        None => {
            if let Some(ref prev) = prev_lock {
                lockfile.environments = prev.environments.clone();
            }
        }
    }
    // One target on one architecture is exactly `environments`: keep the old format.
    if lockfile.targets.len() == 1
        && lockfile.targets.values().next() == Some(&lockfile.environments)
    {
        lockfile.targets.clear();
    }
    lockfile.save(&output)?;
    println!(
        "Wrote {} ({} target(s), {} environment(s) locked).",
        output.display(),
        locked.len(),
        locked
            .iter()
            .map(|(_, _, lf)| lf.environments.len())
            .sum::<usize>()
    );
    for (name, arch, lf) in &locked {
        for (k, env) in &lf.environments {
            println!(
                "  [{}@{}] {} domain={} roots={:?} total_pkgs={}",
                name,
                arch,
                k,
                env.domain,
                env.roots,
                env.packages.len()
            );
        }
    }
    if let Some(prev) = prev_lock {
        let diff = prev.render_diff(&lockfile);
        if !diff.is_empty() {
            println!("Lockfile diff:\n{}", diff.trim_end());
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Runs `f` with recipes resolving for `arch` (see [`set_arch_override`]).
fn with_arch<T>(arch: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let override_arch = (arch != std::env::consts::ARCH).then_some(arch);
    set_arch_override(override_arch)?;
    let result = f();
    set_arch_override(None)?;
    result
}

/// Checks `lock` against `file`: with `targets` sections, every lockable target (or those named)
/// on every recorded architecture (or those named); a single-target lockfile is checked against
/// the default lock target, as before. Returns the number of environments checked.
fn check_lockfile(
    file: &Path,
    lock: &Lockfile,
    targets: &[String],
    arches: &[String],
) -> Result<usize, String> {
    if lock.targets.is_empty() {
        let host = default_arch().to_string();
        let arch = arches.first().cloned().unwrap_or(host);
        return with_arch(&arch, || {
            let mut checked = 0;
            for (name, val) in eval_lock_targets(file, targets)?
                .into_iter()
                .take(targets.len().max(1))
            {
                if !lockfile_matches_value(lock, &val) {
                    return Err(format!("target '{}' ({}) does not match", name, arch));
                }
                checked += lock.environments.len();
            }
            Ok(checked)
        });
    }
    let arches: Vec<String> = if arches.is_empty() {
        lock.arches().into_iter().collect()
    } else {
        arches.to_vec()
    };
    let mut checked = 0;
    for arch in &arches {
        checked += with_arch(arch, || {
            let mut n = 0;
            for (name, val) in eval_lock_targets(file, targets)? {
                let envs = lock
                    .targets
                    .get(&target_key(&name, arch))
                    .ok_or_else(|| format!("target '{}' is not locked for {}", name, arch))?;
                if !lockfile_matches_value(&Lockfile::from_environments(envs.clone()), &val) {
                    return Err(format!("target '{}' ({}) does not match", name, arch));
                }
                n += envs.len();
            }
            Ok(n)
        })?;
    }
    Ok(checked)
}

pub fn resolve_and_lock_value_opts(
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
            let empty_vars = BTreeMap::new();
            let locked =
                resolve_and_fetch_app_opts(app, None, &empty_vars, store, refresh, recommends)?;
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
            for (idx, dep) in shell.inputs.iter().enumerate() {
                let mut tcs = Vec::new();
                collect_build_toolchains(dep, &format!("input-{}-{}", idx, dep.name), &mut tcs);
                for (key, tc) in tcs {
                    let locked = resolve_and_fetch_env_opts(&tc, store, refresh, recommends)?;
                    lock.environments.insert(key, locked);
                }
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
        Value::Home(h) => {
            if let Some(ref env) = h.env {
                let locked = resolve_and_fetch_env_opts(env, store, refresh, recommends)?;
                lock.environments.insert("home.env".to_string(), locked);
            }
            for (idx, app) in h.packages.iter().enumerate() {
                let locked = resolve_and_fetch_app_opts(
                    app,
                    h.input_method.as_deref(),
                    &h.vars,
                    store,
                    refresh,
                    recommends,
                )?;
                let key = format!(
                    "home.pkg-{}-{}",
                    idx,
                    app.primary_pkg.as_deref().unwrap_or("app")
                );
                lock.environments.insert(key, locked);
            }
            for (bidx, b) in h.builds.iter().enumerate() {
                let mut tcs = Vec::new();
                collect_build_toolchains(b, &format!("home.build-{}-{}", bidx, b.name), &mut tcs);
                for (key, tc) in tcs {
                    let locked = resolve_and_fetch_env_opts(&tc, store, refresh, recommends)?;
                    lock.environments.insert(key, locked);
                }
            }
        }
        other => {
            return Err(format!(
                "cannot lock value of type {} (expected Env, Shell, Build, App, Pkg, or Home)",
                other
            ))
        }
    }
    Ok(lock)
}

pub fn env_matches_locked(env: &EnvSpec, locked: &LockedEnv) -> bool {
    if locked.domain != env.domain.to_string() {
        return false;
    }
    // Every remote archive in `env` must match its locked URL, SHA-256, strip count, and mount prefix.
    for p in &env.packages {
        if let Some(ref spec) = p.archive {
            if spec.sha256.is_empty() {
                return false;
            }
            let expected_prefix = p.mount_prefix();
            let matched = locked.packages.iter().any(|lp| {
                lp.name == p.name
                    && lp.url == spec.url
                    && lp.sha256.eq_ignore_ascii_case(&spec.sha256)
                    && lp.strip == spec.strip
                    && lp.prefix == expected_prefix
            });
            if !matched {
                return false;
            }
        }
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

pub fn lockfile_matches_value(lock: &Lockfile, val: &Value) -> bool {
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
            let variant = runtime::sandbox::expected_lock_variant(app, None, &BTreeMap::new());
            lock.environments.len() == 1
                && lock
                    .environments
                    .get("primary")
                    .map(|le| env_matches_locked(&app.env, le) && le.variant == variant)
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
        Value::Build(b) => {
            let mut tcs = Vec::new();
            collect_build_toolchains(b, "toolchain", &mut tcs);
            let mut expected: BTreeMap<String, EnvSpec> = BTreeMap::new();
            for (k, tc) in tcs {
                expected.insert(k, tc);
            }
            lock.environments.len() == expected.len()
                && expected.iter().all(|(k, tc)| {
                    lock.environments
                        .get(k)
                        .map(|le| env_matches_locked(tc, le))
                        .unwrap_or(false)
                })
        }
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
                let key = format!(
                    "tool-{}-{}",
                    idx,
                    tool.primary_pkg.as_deref().unwrap_or("app")
                );
                if !lock
                    .environments
                    .get(&key)
                    .map(|le| env_matches_locked(&tool.env, le))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
            let mut input_tcs: BTreeMap<String, EnvSpec> = BTreeMap::new();
            for (idx, dep) in sh.inputs.iter().enumerate() {
                let mut tcs = Vec::new();
                collect_build_toolchains(dep, &format!("input-{}-{}", idx, dep.name), &mut tcs);
                for (k, tc) in tcs {
                    input_tcs.insert(k, tc);
                }
            }
            for (key, tc) in &input_tcs {
                expected_count += 1;
                if !lock
                    .environments
                    .get(key)
                    .map(|le| env_matches_locked(tc, le))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
            lock.environments.len() == expected_count
        }
        Value::Home(h) => {
            let mut expected: BTreeMap<String, EnvSpec> = BTreeMap::new();
            let mut variants: BTreeMap<String, Option<String>> = BTreeMap::new();
            if let Some(ref env) = h.env {
                expected.insert("home.env".to_string(), env.clone());
            }
            for (idx, app) in h.packages.iter().enumerate() {
                let key = format!(
                    "home.pkg-{}-{}",
                    idx,
                    app.primary_pkg.as_deref().unwrap_or("app")
                );
                variants.insert(
                    key.clone(),
                    runtime::sandbox::expected_lock_variant(
                        app,
                        h.input_method.as_deref(),
                        &h.vars,
                    ),
                );
                expected.insert(key, app.env.clone());
            }
            for (bidx, b) in h.builds.iter().enumerate() {
                let mut tcs = Vec::new();
                collect_build_toolchains(b, &format!("home.build-{}-{}", bidx, b.name), &mut tcs);
                for (k, tc) in tcs {
                    expected.insert(k, tc);
                }
            }
            lock.environments.len() == expected.len()
                && expected.iter().all(|(k, env)| {
                    lock.environments
                        .get(k)
                        .map(|le| {
                            env_matches_locked(env, le)
                                && le.variant == variants.get(k).cloned().flatten()
                        })
                        .unwrap_or(false)
                })
        }
        _ => false,
    }
}

pub fn load_or_resolve_lockfile(
    lock_path: &Path,
    name: &str,
    val: &Value,
    store: &Store,
    strict_locked: bool,
    refresh: bool,
) -> Result<Lockfile, String> {
    load_or_resolve_lockfile_opts(lock_path, name, val, store, strict_locked, refresh, false)
}

pub fn load_or_resolve_lockfile_opts(
    lock_path: &Path,
    name: &str,
    val: &Value,
    store: &Store,
    strict_locked: bool,
    refresh: bool,
    quiet: bool,
) -> Result<Lockfile, String> {
    // Host-overlay shells with no `env`, `tools`, or `inputs` have zero packages to lock.
    if matches!(val, Value::Shell(sh) if sh.env.is_none() && sh.tools.is_empty() && sh.inputs.is_empty())
    {
        return Ok(Lockfile::new());
    }
    let arch = default_arch();
    if strict_locked {
        let existing = Lockfile::load_target(lock_path, name)?;
        if !lockfile_matches_value(&existing, val) {
            return Err(format!(
                "lockfile {} does not match target '{}' on {} (run `graft lock --target {}` to update it)",
                lock_path.display(),
                name,
                arch,
                name
            ));
        }
        return Ok(existing);
    }
    let existing = if lock_path.exists() {
        Lockfile::load(lock_path).ok()
    } else {
        None
    };
    if !refresh {
        if let Some(ref ex) = existing {
            let view = ex.for_target(name, arch);
            if lockfile_matches_value(&view, val) {
                if !quiet {
                    eprintln!("==> Using matching lockfile {}", lock_path.display());
                }
                return Ok(view);
            }
        }
    }
    let lf = resolve_and_lock_value_opts(name, val, store, refresh, false)?;
    // A multi-target lockfile gets this target's entry updated, nothing else.
    if let Some(mut ex) = existing.clone().filter(|ex| !ex.targets.is_empty()) {
        ex.targets
            .insert(target_key(name, arch), lf.environments.clone());
        let _ = ex.save(lock_path);
        return Ok(lf);
    }
    // Avoid clobbering an existing Build lockfile (written by `graft lock` for `let default = build`)
    // when resolving a separate `let dev = shell` target without explicit `--refresh`.
    let preserves_build_lock = !refresh
        && existing
            .as_ref()
            .is_some_and(|ex| ex.environments.contains_key("toolchain"))
        && matches!(val, Value::Shell(_));
    if !preserves_build_lock {
        let _ = lf.save(lock_path);
    }
    Ok(lf)
}

pub fn resolve_and_fetch_env(
    env: &EnvSpec,
    store: &Store,
    refresh: bool,
) -> Result<LockedEnv, String> {
    resolve_and_fetch_env_opts(env, store, refresh, false)
}

pub fn resolve_and_fetch_env_opts(
    env: &EnvSpec,
    store: &Store,
    refresh: bool,
    recommends: bool,
) -> Result<LockedEnv, String> {
    let mut distro_reqs: Vec<String> = Vec::new();
    let mut archive_pkgs: Vec<&graft_core::lang::eval::PkgRef> = Vec::new();
    for p in &env.packages {
        if p.archive.is_some() {
            archive_pkgs.push(p);
        } else {
            distro_reqs.push(p.name.clone());
        }
    }

    let mut roots: Vec<String> = Vec::new();
    let mut locked_pkgs = if !distro_reqs.is_empty() {
        let index = registry::load_registry_index(&env.domain, &store.root, refresh)?;
        let resolved = solver::resolve_with_options(
            &index,
            &distro_reqs,
            &solver::ResolveOptions {
                include_recommends: recommends,
            },
        )?;
        roots.extend(resolved.roots);
        store.fetch_and_store_packages(&resolved.packages, 6)?
    } else {
        Vec::new()
    };

    for p in archive_pkgs {
        let spec = p.archive.as_ref().expect("checked is_some");
        let fetch_spec = graft_core::store::ArchiveFetchSpec {
            name: &p.name,
            version: &spec.version,
            arch: &p.domain.arch,
            url: &spec.url,
            expected_sha256: &spec.sha256,
            strip: spec.strip,
            sig_url: spec.sig_url.as_deref(),
            key_path: spec.key_path.as_deref().map(Path::new),
        };
        let lp = store.fetch_and_store_archive(&fetch_spec)?;
        if !roots.contains(&p.name) {
            roots.push(p.name.clone());
        }
        locked_pkgs.push(lp);
    }

    Ok(LockedEnv {
        domain: env.domain.to_string(),
        provider: env.domain.provider.clone(),
        release: env.domain.release.clone(),
        arch: env.domain.arch.clone(),
        roots,
        packages: locked_pkgs,
        variant: None,
    })
}

pub fn resolve_and_fetch_app_opts(
    app: &AppSpec,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
    store: &Store,
    refresh: bool,
    recommends: bool,
) -> Result<LockedEnv, String> {
    let Some(sopts) = app.sandbox_options() else {
        return resolve_and_fetch_env_opts(&app.env, store, refresh, recommends);
    };
    let index = registry::load_registry_index(&app.env.domain, &store.root, refresh)?;
    let orig_roots: Vec<String> = app.env.packages.iter().map(|p| p.name.clone()).collect();
    let augmented =
        runtime::sandbox::augment_sandbox_env(&app.env, sopts, input_method, vars, &index);
    let requested: Vec<String> = augmented.packages.iter().map(|p| p.name.clone()).collect();
    let resolved = solver::resolve_with_options(
        &index,
        &requested,
        &solver::ResolveOptions {
            include_recommends: recommends,
        },
    )?;
    let locked_pkgs = store.fetch_and_store_packages(&resolved.packages, 6)?;
    Ok(LockedEnv {
        domain: app.env.domain.to_string(),
        provider: app.env.domain.provider.clone(),
        release: app.env.domain.release.clone(),
        arch: app.env.domain.arch.clone(),
        roots: orig_roots,
        packages: locked_pkgs,
        variant: Some(runtime::sandbox::sandbox_lock_variant(
            sopts,
            input_method,
            vars,
        )),
    })
}
