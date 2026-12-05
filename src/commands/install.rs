use crate::cli::{parse_installable, HomeAction, InstallableRef, ProfileAction, StoreAction};
use crate::commands::resolve::{resolve_and_fetch_app_opts, resolve_and_fetch_env};
use crate::commands::{default_lock_path, read_source};
use graft_core::builder;
use graft_core::home::HomeManager;
use graft_core::lang;
use graft_core::lang::eval::{EnvSpec, PkgRef, Value};
use graft_core::profile::{InstallRoots, ProfileManager};
use graft_core::runtime;
use graft_core::store::lockfile::Lockfile;
use graft_core::store::Store;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// `graft self-install`: put a `graft` binary into the CAS and the active profile.
///
/// The binary installed is:
/// - with `--release`, or when run from an already-installed copy inside a graft source checkout:
///   a fresh `cargo build --release` of that checkout (so a stale installed `graft` never just
///   reinstalls itself);
/// - otherwise the running executable (e.g. `cargo run -- self-install`).
///
/// When the result is byte-identical to the installed `graft`, no new generation is created.
pub fn cmd_self_install(release: bool) -> Result<ExitCode, String> {
    let store = Store::open(Store::default_root())?;
    let profile = ProfileManager::open(&store)?;

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("failed locating current graft binary: {}", e))?;
    let running_installed = is_under(&current_exe, &store.root);
    let checkout = std::env::current_dir()
        .ok()
        .and_then(|cwd| find_graft_checkout(&cwd));

    let build_from_source = release || (running_installed && checkout.is_some());
    let binary_path = if build_from_source {
        let dir = checkout.ok_or_else(|| {
            "`--release` builds graft from source: run it inside a graft source checkout"
                .to_string()
        })?;
        eprintln!(
            "==> Building graft from {} (`cargo build --release`)...",
            dir.display()
        );
        cargo_build_release_graft(&dir)?
    } else {
        current_exe
    };

    let bytes = fs::read(&binary_path)
        .map_err(|e| format!("failed reading binary {}: {}", binary_path.display(), e))?;
    let new_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    };
    if profile.installed_source_hash("graft").as_deref() == Some(new_hash.as_str()) {
        println!(
            "graft is already installed and up to date [sha256:{}]",
            &new_hash[..16]
        );
        if running_installed && !build_from_source {
            println!(
                "  This is the installed copy itself. To install newer source, run `graft self-install` inside a graft checkout (or `cargo run --release -- self-install` there)."
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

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

/// Whether `path` lies under `root`, comparing canonical paths when they resolve.
fn is_under(path: &Path, root: &Path) -> bool {
    let p = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let r = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    p.starts_with(&r)
}

/// The nearest ancestor of `start` (itself included) that is the graft source tree: a
/// `Cargo.toml` declaring the `graft` package next to `src/main.rs`.
pub fn find_graft_checkout(start: &Path) -> Option<PathBuf> {
    start.ancestors().find_map(|dir| {
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).ok()?;
        let is_graft = manifest_package_name(&manifest).as_deref() == Some("graft");
        (is_graft && dir.join("src/main.rs").is_file()).then(|| dir.to_path_buf())
    })
}

/// `name` of the `[package]` table in a `Cargo.toml`.
fn manifest_package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            let value = rest.trim_start().strip_prefix('=')?.trim();
            return Some(value.trim_matches('"').to_string());
        }
    }
    None
}

/// Builds the `graft` binary of the checkout at `dir` in release mode and returns its path, as
/// cargo reports it (so `CARGO_TARGET_DIR` and build config are honored).
fn cargo_build_release_graft(dir: &Path) -> Result<PathBuf, String> {
    let out = Command::new("cargo")
        .args(["build", "--release", "--bin", "graft"])
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .arg("--message-format=json-render-diagnostics")
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("failed running cargo build --release: {}", e))?;
    if !out.status.success() {
        return Err("cargo build --release failed".to_string());
    }
    graft_executable_from_cargo_messages(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| "cargo build --release did not report a `graft` executable".to_string())
}

/// The `graft` executable path from `cargo build --message-format=json` output.
fn graft_executable_from_cargo_messages(stdout: &str) -> Option<PathBuf> {
    stdout
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "graft")
        .filter_map(|m| m["executable"].as_str().map(PathBuf::from))
        .next()
}

pub fn cmd_profile(action: ProfileAction) -> Result<ExitCode, String> {
    let store = Store::open(Store::default_root())?;
    let profile = ProfileManager::open(&store)?;
    match action {
        ProfileAction::List { json } => {
            let cur = profile.current_generation();
            let gens = profile.list_generations();
            if json {
                let doc = serde_json::json!({
                    "current_generation": cur,
                    "active_bin_dir": profile.active_bin_dir().display().to_string(),
                    "generations": gens,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc)
                        .map_err(|e| format!("json serialize: {}", e))?
                );
            } else if gens.is_empty() {
                println!(
                    "No profile generations yet. Try `graft install debian#jq` or `graft self-install`."
                );
            } else {
                for m in &gens {
                    let mark = if cur == Some(m.generation) { "*" } else { " " };
                    let pkgs: Vec<&str> = m.installed.keys().map(|s| s.as_str()).collect();
                    println!("{} #{} installed={:?}", mark, m.generation, pkgs);
                }
                let active = profile.load_current_manifest();
                if !active.installed.is_empty() {
                    println!("  Active packages:");
                    for entry in active.installed.values() {
                        let origin = entry.origin.as_deref().unwrap_or("(no recorded origin)");
                        println!(
                            "    - {:<20} bins={:?}  origin={}",
                            entry.name, entry.bins, origin
                        );
                    }
                }
                println!("  Active bin dir: {}", profile.active_bin_dir().display());
            }
        }
        ProfileAction::Upgrade { name } => {
            run_upgrade(name.as_deref(), &store, &profile)?;
        }
        ProfileAction::Remove { name } => {
            let origin = profile
                .load_current_manifest()
                .installed
                .get(&name)
                .and_then(|e| e.origin.clone());
            let (gen, bins) = profile.remove_package(&name)?;
            super::world::forget_profile_origin(origin.as_deref());
            println!(
                "REMOVED '{}' -> profile generation #{} (removed bins: {:?})",
                name, gen, bins
            );
        }
        ProfileAction::Diff { from, to } => {
            print!("{}", profile.render_diff(from, to)?);
        }
        ProfileAction::Prune { keep } => {
            let pruned = profile.prune_generations(keep, false)?;
            if pruned.is_empty() {
                println!("No old profile generations to prune.");
            } else {
                println!(
                    "Pruned {} profile generation(s): {:?}",
                    pruned.len(),
                    pruned
                );
            }
        }
        ProfileAction::Rollback { id } => {
            let gen = profile.rollback(id)?;
            println!("Rolled back profile to generation #{}.", gen);
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home(action: HomeAction) -> Result<ExitCode, String> {
    let store = Store::open(Store::default_root())?;
    let hm = HomeManager::open(&store)?;
    match action {
        HomeAction::Status { all, json, no_size } => {
            return super::home_files::cmd_home_status(all, json, !no_size);
        }
        HomeAction::Claim { path, owner } => {
            return super::home_files::cmd_home_claim(&path, &owner);
        }
        HomeAction::Track {
            paths,
            allow_secrets,
        } => return super::home_files::cmd_home_track(&paths, allow_secrets),
        HomeAction::Untrack { paths } => return super::home_files::cmd_home_untrack(&paths),
        HomeAction::Sync { dry_run } => return super::home_files::cmd_home_sync(dry_run),
        HomeAction::Unclaim { paths } => return super::home_files::cmd_home_unclaim(&paths),
        HomeAction::Clean {
            paths,
            cache,
            dry_run,
            yes,
        } => return super::home_files::cmd_home_clean(&paths, cache, dry_run, yes),
        HomeAction::Trash { json } => return super::home_files::cmd_home_trash(json),
        HomeAction::Restore { id } => return super::home_files::cmd_home_restore(id.as_deref()),
        HomeAction::EmptyTrash { older_than, yes } => {
            return super::home_files::cmd_home_empty_trash(older_than, yes);
        }
        HomeAction::Switch {
            file,
            target,
            dry_run,
            locked,
        } => {
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            let (_, output) =
                lang::check_and_eval_file(&src, &file).map_err(|d| d.render(&filename, &src))?;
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
            let lock_opt = if locked {
                Some(Lockfile::load_target(
                    &default_lock_path(&file),
                    target.as_deref().unwrap_or("default"),
                )?)
            } else {
                None
            };
            let res = hm.switch_with_lock(&spec, &store, base_dir, lock_opt.as_ref(), dry_run)?;
            println!(
                "{} Home Generation #{} ({})",
                if res.dry_run {
                    "DRY-RUN"
                } else {
                    "SWITCHED ->"
                },
                res.manifest.generation,
                res.manifest.username
            );
            println!("  Home dir   : {}", res.manifest.home_dir);
            println!("  Bins       : {} executable(s)", res.manifest.bins.len());
            println!(
                "  Files      : {} managed dotfile(s)",
                res.manifest.managed_files.len()
            );
            println!("  Env vars   : {}", res.manifest.vars.len());
            if !res.backed_up_files.is_empty() {
                println!("  Backed up  : {:?}", res.backed_up_files);
            }
            println!(
                "  Shell init : source \"{}/env.sh\"",
                hm.current_link().display()
            );
        }
        HomeAction::Generations { json } => {
            let cur = hm.current_generation();
            let gens = hm.list_generations();
            if json {
                let doc = serde_json::json!({
                    "current_generation": cur,
                    "generations": gens,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc)
                        .map_err(|e| format!("json serialize: {}", e))?
                );
            } else if gens.is_empty() {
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
        HomeAction::Prune { keep } => {
            let pruned = hm.prune_generations(keep, false)?;
            if pruned.is_empty() {
                println!("No old home generations to prune.");
            } else {
                println!("Pruned {} home generation(s): {:?}", pruned.len(), pruned);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Sets of package, env and build hashes that `graft gc` must keep: profile and home
/// generations, GraftOS generations, and project roots (whose stale roots are dropped unless
/// `dry_run`).
pub fn gc_roots(
    store: &Store,
    profile: &ProfileManager,
    hm: &HomeManager,
    dry_run: bool,
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut live_pkgs = BTreeSet::new();
    let mut live_envs = BTreeSet::new();
    let mut live_builds = BTreeSet::new();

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
                    for env in lf.all_environments().into_values() {
                        for p in &env.packages {
                            live_pkgs.insert(p.sha256.clone());
                        }
                    }
                }
            }
        }
    }

    // Roots from projects (`graft develop`, `build`, `task`, ...): their lockfiles' packages
    // and the envs and builds they used under their current lockfile.
    let projects = graft_core::store::gcroots::collect(&store.root, dry_run);
    live_pkgs.extend(projects.packages);
    live_envs.extend(projects.envs);
    live_builds.extend(projects.builds);

    (live_pkgs, live_envs, live_builds)
}

/// What `graft gc` would remove now, without removing anything.
pub fn gc_preview() -> Result<graft_core::store::GcReport, String> {
    let store = Store::open(Store::default_root())?;
    let profile = ProfileManager::open(&store)?;
    let hm = HomeManager::open(&store)?;
    let (pkgs, envs, builds) = gc_roots(&store, &profile, &hm, true);
    store.gc(&pkgs, &envs, &builds, true)
}

pub fn cmd_gc(dry_run: bool, keep_generations: Option<usize>) -> Result<ExitCode, String> {
    let store = Store::open(Store::default_root())?;
    let profile = ProfileManager::open(&store)?;
    let hm = HomeManager::open(&store)?;

    if let Some(keep) = keep_generations {
        let pruned_prof = profile.prune_generations(keep, dry_run)?;
        let pruned_home = hm.prune_generations(keep, dry_run)?;
        if !pruned_prof.is_empty() {
            println!(
                "{} profile generation(s): {:?}",
                if dry_run { "Would prune" } else { "Pruned" },
                pruned_prof
            );
        }
        if !pruned_home.is_empty() {
            println!(
                "{} home generation(s): {:?}",
                if dry_run { "Would prune" } else { "Pruned" },
                pruned_home
            );
        }
    }

    let (live_pkgs, live_envs, live_builds) = gc_roots(&store, &profile, &hm, dry_run);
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

pub fn cmd_store(action: Option<StoreAction>, json: bool) -> Result<ExitCode, String> {
    match action {
        Some(StoreAction::Verify { repair }) => {
            let store = Store::open(Store::default_root())?;
            let rep = store.verify(repair)?;
            println!("Graft CAS verify: {}", store.root.display());
            println!("  Objects checked   : {}", rep.objects_checked);
            println!("  Corrupted objects : {}", rep.corrupted_objects.len());
            for p in rep.corrupted_objects.iter().take(20) {
                println!("    ! {}", p.display());
            }
            println!("  Builds checked    : {}", rep.builds_checked);
            println!("  Corrupted builds  : {}", rep.corrupted_builds.len());
            for p in rep.corrupted_builds.iter().take(20) {
                println!("    ! {}", p.display());
            }
            let any_corrupt = !rep.corrupted_objects.is_empty() || !rep.corrupted_builds.is_empty();
            if rep.repaired {
                println!("  Removed packages  : {}", rep.removed_packages);
                println!("  Removed envs      : {}", rep.removed_envs);
                println!("  Removed builds    : {}", rep.removed_builds);
            } else if any_corrupt {
                println!("  Run `graft store verify --repair` to remove them.");
            }
            Ok(if !any_corrupt || rep.repaired {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Some(StoreAction::CleanCache) => {
            let store = Store::open(Store::default_root())?;
            let (removed, reclaimed) = store.clean_index_cache()?;
            println!(
                "Cleared {} cached index file(s) ({:.2} MB reclaimed).",
                removed,
                reclaimed as f64 / (1024.0 * 1024.0)
            );
            Ok(ExitCode::SUCCESS)
        }
        None => {
            let store = Store::open(Store::default_root())?;
            let stats = store.stats();
            if json {
                let doc = serde_json::json!({
                    "root": store.root.display().to_string(),
                    "package_count": stats.package_count,
                    "object_count": stats.object_count,
                    "objects_bytes": stats.objects_bytes,
                    "env_count": stats.env_count,
                    "build_count": stats.build_count,
                    "index_cache_files": stats.index_cache_files,
                    "index_cache_bytes": stats.index_cache_bytes,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc)
                        .map_err(|e| format!("json serialize: {}", e))?
                );
            } else {
                println!("Graft CAS Store: {}", store.root.display());
                println!("  Packages unpacked : {}", stats.package_count);
                println!(
                    "  Deduplicated blobs: {} ({:.2} MB)",
                    stats.object_count,
                    stats.objects_bytes as f64 / (1024.0 * 1024.0)
                );
                println!("  Composed FHS envs : {}", stats.env_count);
                println!("  Cached builds     : {}", stats.build_count);
                println!(
                    "  Index cache files : {} ({:.2} MB)",
                    stats.index_cache_files,
                    stats.index_cache_bytes as f64 / (1024.0 * 1024.0)
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn run_upgrade(
    name: Option<&str>,
    store: &Store,
    profile: &ProfileManager,
) -> Result<(), String> {
    let manifest = profile.load_current_manifest();
    if manifest.installed.is_empty() {
        println!("No packages installed in active profile.");
        return Ok(());
    }
    let targets: Vec<(String, String)> = if let Some(pkg) = name {
        let entry = manifest
            .installed
            .get(pkg)
            .ok_or_else(|| format!("package '{}' is not installed in active profile", pkg))?;
        let origin = entry.origin.clone().ok_or_else(|| {
            format!(
                "package '{}' has no recorded origin (reinstall it once to enable `graft upgrade`)",
                pkg
            )
        })?;
        vec![(entry.name.clone(), origin)]
    } else {
        let list: Vec<(String, String)> = manifest
            .installed
            .values()
            .filter_map(|e| e.origin.clone().map(|o| (e.name.clone(), o)))
            .collect();
        if list.is_empty() {
            println!("No installed packages have a recorded origin to upgrade.");
            return Ok(());
        }
        list
    };

    let mut refreshed_domains = BTreeSet::new();
    for (_, origin) in targets {
        let should_refresh = match parse_installable(Some(&origin), None) {
            Ok(InstallableRef::Registry { domain, .. }) => {
                refreshed_domains.insert(domain.to_string())
            }
            _ => true,
        };
        install_installable(
            Some(&origin),
            None,
            false,
            should_refresh,
            true,
            store,
            profile,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn install_installable(
    installable: Option<&str>,
    target: Option<&str>,
    locked_mode: bool,
    refresh: bool,
    skip_if_unchanged: bool,
    store: &Store,
    profile: &ProfileManager,
) -> Result<(), String> {
    let parsed = parse_installable(installable, target)?;
    let existing = profile.load_current_manifest();

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            if locked_mode {
                return Err("`--locked` requires a local .graft file with a graft.lock".to_string());
            }
            let mut changed = false;
            for pkg_name in packages {
                let env = EnvSpec {
                    domain: domain.clone(),
                    packages: vec![PkgRef {
                        domain: domain.clone(),
                        name: pkg_name.clone(),
                        version_req: None,
                        archive: None,
                    }],
                };
                let locked = resolve_and_fetch_env(&env, store, refresh)?;
                let (hash, rootfs) = store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                if skip_if_unchanged
                    && existing
                        .installed
                        .get(&pkg_name)
                        .map(|e| e.source_hash == hash)
                        .unwrap_or(false)
                {
                    println!(
                        "UP-TO-DATE '{}' ({}) [{}]",
                        pkg_name,
                        domain,
                        &hash[..12.min(hash.len())]
                    );
                    continue;
                }
                let allow = store.collect_root_bins(&locked, &rootfs);
                let shim_dir = store.root.join("envs").join(&hash).join("profile-shims");
                runtime::materialize_shims_filtered(&shim_dir, &[(hash.clone(), rootfs, allow)])?;
                let origin = Some(format!("{}#{}", domain, pkg_name));
                let (gen, bins) = profile.install_from_bin_dir_with_roots(
                    &pkg_name,
                    &hash,
                    &shim_dir,
                    InstallRoots {
                        env_hash: Some(hash.clone()),
                        build_hash: None,
                        extra_env_hashes: Vec::new(),
                        extra_build_hashes: Vec::new(),
                        locked_pkg_shas: locked.packages.iter().map(|p| p.sha256.clone()).collect(),
                        origin,
                    },
                )?;
                println!(
                    "{} '{}' ({}) into profile generation #{} (bins: {:?})",
                    if skip_if_unchanged {
                        "UPGRADED"
                    } else {
                        "INSTALLED"
                    },
                    pkg_name,
                    domain,
                    gen,
                    bins
                );
                changed = true;
            }
            if changed {
                println!("  PATH entry: {}", profile.active_bin_dir().display());
            }
        }
        InstallableRef::File {
            path: file,
            target: file_target,
        } => {
            let abs_file = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
            let file_origin = Some(match &file_target {
                Some(t) => format!("{}#{}", abs_file.display(), t),
                None => abs_file.display().to_string(),
            });
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            let (_, output) =
                lang::check_and_eval_file(&src, &file).map_err(|d| d.render(&filename, &src))?;
            let (binding_name, val) = if let Some(ref t) = file_target {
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

            let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
            let lock_opt = if locked_mode {
                Some(Lockfile::load_target(
                    &default_lock_path(&file),
                    &binding_name,
                )?)
            } else {
                None
            };

            match val {
                Value::Build(spec) => {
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
                        let tc = spec
                            .toolchain
                            .as_ref()
                            .ok_or("build.toolchain is required")?;
                        resolve_and_fetch_env(tc, store, refresh)?
                    };
                    let (tc_hash, tc_rootfs) =
                        store.materialize_fhs_env(&tc_locked.domain, &tc_locked.packages)?;
                    let res = builder::run_build_with_lock(
                        &spec,
                        &tc_locked,
                        lock_opt.as_ref(),
                        base_dir,
                        store,
                        None,
                    )?;
                    if skip_if_unchanged
                        && existing
                            .installed
                            .get(&spec.name)
                            .map(|e| e.source_hash == res.output_ca_hash)
                            .unwrap_or(false)
                    {
                        println!(
                            "UP-TO-DATE '{}' [ca:{}]",
                            spec.name,
                            &res.output_ca_hash[..12.min(res.output_ca_hash.len())]
                        );
                        return Ok(());
                    }
                    let build_shims = store
                        .root
                        .join("builds")
                        .join(&res.input_hash)
                        .join("host-shims");
                    runtime::materialize_build_shims(&build_shims, &tc_rootfs, &res.output_dir)?;
                    let (gen, bins) = profile.install_from_bin_dir_with_roots(
                        &spec.name,
                        &res.output_ca_hash,
                        &build_shims,
                        InstallRoots {
                            env_hash: Some(tc_hash),
                            build_hash: Some(res.input_hash.clone()),
                            extra_env_hashes: res.dep_env_hashes,
                            extra_build_hashes: res.dep_build_hashes,
                            locked_pkg_shas: res.dep_pkg_shas,
                            origin: file_origin,
                        },
                    )?;
                    println!(
                        "{} '{}' into profile generation #{} (bins: {:?})",
                        if skip_if_unchanged {
                            "UPGRADED"
                        } else {
                            "INSTALLED"
                        },
                        spec.name,
                        gen,
                        bins
                    );
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                Value::App(app) => {
                    let locked = if let Some(ref lf) = lock_opt {
                        lf.environments
                            .get("primary")
                            .or_else(|| lf.environments.values().next())
                            .cloned()
                            .ok_or("no environment found in graft.lock")?
                    } else {
                        let empty_vars = BTreeMap::new();
                        resolve_and_fetch_app_opts(&app, None, &empty_vars, store, refresh, false)?
                    };
                    let (base_hash, base_rootfs) =
                        store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                    let pkg_label = app.primary_pkg.clone().unwrap_or(binding_name);
                    let allow = store.collect_root_bins(&locked, &base_rootfs);
                    let (hash, shim_dir) = if let Some(sopts) = app.sandbox_options() {
                        let exec_dst = store.root.join("bin/graft-exec");
                        if let Some(src_exec) = runtime::sandbox::find_graft_exec_binary(None) {
                            runtime::sandbox::install_exec_binary(&src_exec, &exec_dst)?;
                        } else if !exec_dst.is_file() {
                            return Err(
                                "`graft-exec` binary is required to install `sandbox(...)` apps; build it with `cargo build --release -p graft-exec`."
                                    .to_string(),
                            );
                        }
                        let (act_hash, act_rootfs) =
                            runtime::sandbox::materialize_activated_sandbox_rootfs(
                                &store.root,
                                &base_hash,
                                &base_rootfs,
                            )?;
                        if skip_if_unchanged
                            && existing
                                .installed
                                .get(&pkg_label)
                                .map(|e| e.source_hash == act_hash)
                                .unwrap_or(false)
                        {
                            println!(
                                "UP-TO-DATE '{}' [{}]",
                                pkg_label,
                                &act_hash[..12.min(act_hash.len())]
                            );
                            return Ok(());
                        }
                        let sdir = store
                            .root
                            .join("envs")
                            .join(&act_hash)
                            .join("profile-shims");
                        let spec_dir = store
                            .root
                            .join("envs")
                            .join(&act_hash)
                            .join("profile-specs");
                        runtime::sandbox::write_sandbox_shims(
                            &sdir,
                            &spec_dir,
                            &spec_dir.display().to_string(),
                            &act_rootfs,
                            &[act_rootfs.display().to_string()],
                            &[exec_dst.display().to_string(), "graft-exec".to_string()],
                            allow.as_deref(),
                            sopts,
                            &[],
                        )?;
                        (act_hash, sdir)
                    } else {
                        if skip_if_unchanged
                            && existing
                                .installed
                                .get(&pkg_label)
                                .map(|e| e.source_hash == base_hash)
                                .unwrap_or(false)
                        {
                            println!(
                                "UP-TO-DATE '{}' [{}]",
                                pkg_label,
                                &base_hash[..12.min(base_hash.len())]
                            );
                            return Ok(());
                        }
                        let sdir = store
                            .root
                            .join("envs")
                            .join(&base_hash)
                            .join("profile-shims");
                        runtime::materialize_shims_filtered(
                            &sdir,
                            &[(base_hash.clone(), base_rootfs, allow)],
                        )?;
                        (base_hash, sdir)
                    };
                    let (gen, bins) = profile.install_from_bin_dir_with_roots(
                        &pkg_label,
                        &hash,
                        &shim_dir,
                        InstallRoots {
                            env_hash: Some(hash.clone()),
                            build_hash: None,
                            extra_env_hashes: Vec::new(),
                            extra_build_hashes: Vec::new(),
                            locked_pkg_shas: locked
                                .packages
                                .iter()
                                .map(|p| p.sha256.clone())
                                .collect(),
                            origin: file_origin,
                        },
                    )?;
                    println!(
                        "{} isolated app '{}' into profile generation #{} (bins: {:?})",
                        if skip_if_unchanged {
                            "UPGRADED"
                        } else {
                            "INSTALLED"
                        },
                        pkg_label,
                        gen,
                        bins
                    );
                    println!("  PATH entry: {}", profile.active_bin_dir().display());
                }
                Value::Pkg(pkg) => {
                    let locked = if let Some(ref lf) = lock_opt {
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
                        resolve_and_fetch_env(&env, store, refresh)?
                    };
                    let (hash, rootfs) =
                        store.materialize_fhs_env(&locked.domain, &locked.packages)?;
                    if skip_if_unchanged
                        && existing
                            .installed
                            .get(&pkg.name)
                            .map(|e| e.source_hash == hash)
                            .unwrap_or(false)
                    {
                        println!(
                            "UP-TO-DATE '{}' ({}) [{}]",
                            pkg.name,
                            pkg.domain,
                            &hash[..12.min(hash.len())]
                        );
                        return Ok(());
                    }
                    let allow = store.collect_root_bins(&locked, &rootfs);
                    let shim_dir = store.root.join("envs").join(&hash).join("profile-shims");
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
                            extra_env_hashes: Vec::new(),
                            extra_build_hashes: Vec::new(),
                            locked_pkg_shas: locked
                                .packages
                                .iter()
                                .map(|p| p.sha256.clone())
                                .collect(),
                            origin: file_origin,
                        },
                    )?;
                    println!(
                        "{} '{}' ({}) into profile generation #{} (bins: {:?})",
                        if skip_if_unchanged {
                            "UPGRADED"
                        } else {
                            "INSTALLED"
                        },
                        pkg.name,
                        pkg.domain,
                        gen,
                        bins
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
    Ok(())
}

#[cfg(test)]
mod self_install_tests {
    use super::*;

    #[test]
    fn manifest_package_name_reads_package_table_only() {
        let m =
            "[workspace]\nmembers = [\".\"]\n\n[package]\nname = \"graft\"\nversion = \"0.2.0\"\n";
        assert_eq!(manifest_package_name(m).as_deref(), Some("graft"));
        let dep = "[dependencies]\nname = \"graft\"\n[package]\nname = \"other\"\n";
        assert_eq!(manifest_package_name(dep).as_deref(), Some("other"));
        assert_eq!(manifest_package_name("[workspace]\n"), None);
    }

    #[test]
    fn find_graft_checkout_walks_up_from_subdirectories() {
        let base = std::env::temp_dir().join(format!("graft-checkout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src/commands")).unwrap();
        fs::write(base.join("Cargo.toml"), "[package]\nname = \"graft\"\n").unwrap();
        fs::write(base.join("src/main.rs"), "fn main() {}").unwrap();
        assert_eq!(
            find_graft_checkout(&base.join("src/commands")),
            Some(base.clone())
        );
        fs::write(base.join("Cargo.toml"), "[package]\nname = \"other\"\n").unwrap();
        assert_eq!(find_graft_checkout(&base.join("src/commands")), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn graft_executable_is_taken_from_cargo_json_messages() {
        let msgs = r#"{"reason":"compiler-artifact","target":{"name":"graft"},"executable":null}
{"reason":"compiler-artifact","target":{"name":"graft-exec"},"executable":"/t/release/graft-exec"}
{"reason":"compiler-artifact","target":{"name":"graft"},"executable":"/custom/target/release/graft"}
{"reason":"build-finished","success":true}"#;
        assert_eq!(
            graft_executable_from_cargo_messages(msgs),
            Some(PathBuf::from("/custom/target/release/graft"))
        );
        assert_eq!(graft_executable_from_cargo_messages(""), None);
    }
}
