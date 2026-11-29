mod cli;
mod inspect;

use clap::Parser as ClapParser;
use cli::{
    CheckFormat,
    default_shell_pkg_for, parse_backend, parse_env_overrides, parse_installable, Cli, Commands,
    HomeAction, InstallableRef, PkgbuildAction, ProfileAction, StoreAction,
};
use graft::builder;
use graft::home::HomeManager;
use graft::lang;
use graft::lang::eval::{EnvSpec, PkgRef, ShellSpec, Value};
use graft::profile::{InstallRoots, ProfileManager};
use graft::registry;
use graft::registry::solver;
use graft::runtime;
use graft::runtime::IsolationBackend;
use graft::store::lockfile::{LockedEnv, Lockfile};
use graft::store::Store;
use inspect::{
    collect_build_toolchains, render_completions, run_doctor, run_info, run_init, run_search,
    run_tree,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

thread_local! {
    /// The .graft file the current command evaluated, used to point resolution errors at it.
    static CURRENT_SOURCE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(msg) => {
            let annotated = CURRENT_SOURCE.with(|c| {
                let path = c.borrow().clone()?;
                let src = fs::read_to_string(&path).ok()?;
                lang::annotate_resolution_error(&msg, &path.display().to_string(), &src)
            });
            eprintln!("{}", annotated.unwrap_or(msg));
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Check { files, format } => {
            let targets = if files.is_empty() {
                vec![PathBuf::from("graft.graft")]
            } else {
                files
            };
            let mut total_errors = 0usize;
            let mut failed_files = 0usize;
            let mut json_files = Vec::new();
            for file in &targets {
                let src = read_source(file)?;
                let filename = file.display().to_string();
                let result = lang::check_all_file(&src, file);
                if let Err(diags) = &result {
                    failed_files += 1;
                    total_errors += diags.len();
                }
                match (format, result) {
                    (CheckFormat::Json, result) => {
                        let (types, diags) = match result {
                            Ok(t) => (t, Vec::new()),
                            Err(d) => (Default::default(), d),
                        };
                        json_files.push(serde_json::json!({
                            "file": filename,
                            "ok": diags.is_empty(),
                            "types": types
                                .iter()
                                .map(|(k, t)| (k.clone(), serde_json::Value::String(t.to_string())))
                                .collect::<serde_json::Map<_, _>>(),
                            "diagnostics": diags
                                .iter()
                                .map(|d| d.to_json(&filename, &src))
                                .collect::<Vec<_>>(),
                        }));
                    }
                    (CheckFormat::Github, Err(diags)) => {
                        for d in &diags {
                            println!("{}", d.to_github_annotation(&filename, &src));
                        }
                    }
                    (CheckFormat::Github, Ok(_)) => {}
                    (CheckFormat::Human, Ok(types)) => {
                        println!("OK: {} passed static type check.", filename);
                        for (name, ty) in types {
                            println!("  {} : {}", name, ty);
                        }
                    }
                    (CheckFormat::Human, Err(diags)) => {
                        for d in &diags {
                            eprintln!("{}", d.render(&filename, &src));
                        }
                    }
                }
            }
            if format == CheckFormat::Json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "files": json_files,
                        "errors": total_errors,
                    }))
                    .map_err(|e| e.to_string())?
                );
            }
            if total_errors == 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "error: {} error(s) in {} of {} file(s)",
                    total_errors,
                    failed_files,
                    targets.len()
                );
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Eval { file, hashes, json } => {
            let src = read_source(&file)?;
            let filename = file.display().to_string();
            match lang::check_and_eval_file(&src, &file) {
                Ok((types, output)) => {
                    if json {
                        let mut root = serde_json::Map::new();
                        for (name, val) in &output.bindings {
                            let jv = val
                                .to_json()
                                .map_err(|d| d.render(&filename, &src))?;
                            if hashes {
                                let ty = types
                                    .get(name)
                                    .map(|t| t.to_string())
                                    .unwrap_or_else(|| "?".into());
                                let ast_hash = output.ast_hashes.get(name).cloned();
                                root.insert(
                                    name.clone(),
                                    serde_json::json!({
                                        "type": ty,
                                        "ast_hash": ast_hash,
                                        "value": jv,
                                    }),
                                );
                            } else {
                                root.insert(name.clone(), jv);
                            }
                        }
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::Value::Object(root))
                                .map_err(|e| format!("json serialize: {}", e))?
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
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
            check,
        } => {
            let (name, val) = eval_target_with_priority(&file, target.as_deref(), TargetMode::Lock)?;
            if check {
                let existing = Lockfile::load(&output).map_err(|e| {
                    format!(
                        "lockfile check failed: {} (run `graft lock {} -o {}`)",
                        e,
                        file.display(),
                        output.display()
                    )
                })?;
                if lockfile_matches_value(&existing, &val) {
                    println!(
                        "OK: {} matches {} ({} environment(s)).",
                        output.display(),
                        file.display(),
                        existing.environments.len()
                    );
                    return Ok(ExitCode::SUCCESS);
                } else {
                    return Err(format!(
                        "lockfile {} is out of date with {} (run `graft lock {} -o {}`)",
                        output.display(),
                        file.display(),
                        file.display(),
                        output.display()
                    ));
                }
            }
            let prev_lock = Lockfile::load(&output).ok();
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
            if let Some(prev) = prev_lock {
                let diff = prev.render_diff(&lockfile);
                if !diff.is_empty() {
                    println!("Lockfile diff:\n{}", diff.trim_end());
                }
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
            env_vars,
            command,
        } => {
            let cli_env = parse_env_overrides(&env_vars)?;
            run_develop(
                installable.as_deref(),
                target.as_deref(),
                backend.as_deref(),
                locked,
                refresh,
                shell.as_deref(),
                &cli_env,
                &command,
            )
        }
        Commands::Run {
            installable,
            target,
            program,
            backend,
            locked,
            refresh,
            env_vars,
            args,
        } => {
            let cli_env = parse_env_overrides(&env_vars)?;
            run_installable(
                installable.as_deref(),
                target.as_deref(),
                program.as_deref(),
                backend.as_deref(),
                locked,
                refresh,
                &cli_env,
                &args,
            )
        }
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
            &[],
        ),
        Commands::Build {
            file,
            target,
            backend,
            locked,
            refresh,
            rebuild,
            out_link,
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
        Commands::Install {
            installable,
            target,
            locked,
            refresh,
        } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            install_installable(
                installable.as_deref(),
                target.as_deref(),
                locked,
                refresh,
                false,
                &store,
                &profile,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            run_upgrade(name.as_deref(), &store, &profile)?;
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
            json,
        } => {
            run_search(&query, &reg_spec, limit, refresh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Info {
            installable,
            refresh,
            json,
        } => {
            run_info(&installable, refresh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor { json } => {
            run_doctor(json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Init { force } => {
            run_init(force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Audit {
            installable,
            target,
            lock,
            min_severity,
            fail_on,
            strict,
            fixable,
            refresh,
            json,
        } => inspect::run_audit(&inspect::AuditArgs {
            installable,
            target,
            lock,
            min_severity,
            fail_on,
            strict,
            fixable,
            refresh,
            json,
        }),
        Commands::Tree {
            installable,
            target,
            refresh,
            recommends,
            why,
            json,
        } => {
            run_tree(
                installable.as_deref(),
                target.as_deref(),
                refresh,
                recommends,
                why.as_deref(),
                json,
            )?;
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
                        println!("No profile generations yet. Try `graft install debian#jq` or `graft self-install`.");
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
                                let origin = entry
                                    .origin
                                    .as_deref()
                                    .unwrap_or("(no recorded origin)");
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
                    let (gen, bins) = profile.remove_package(&name)?;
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
                        println!("Pruned {} profile generation(s): {:?}", pruned.len(), pruned);
                    }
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
                    locked,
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
                    let lock_opt = if locked {
                        Some(Lockfile::load(&base_dir.join("graft.lock"))?)
                    } else {
                        None
                    };
                    let res = hm.switch_with_lock(&spec, &store, base_dir, lock_opt.as_ref(), dry_run)?;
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
        Commands::Gc {
            dry_run,
            keep_generations,
        } => {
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
        Commands::Pkgbuild { action } => run_pkgbuild_command(action),
        Commands::Store {
            action: Some(StoreAction::Verify { repair }),
            ..
        } => {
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
            let any_corrupt =
                !rep.corrupted_objects.is_empty() || !rep.corrupted_builds.is_empty();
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
        Commands::Store {
            action: Some(StoreAction::CleanCache),
            ..
        } => {
            let store = Store::open(Store::default_root())?;
            let (removed, reclaimed) = store.clean_index_cache()?;
            println!(
                "Cleared {} cached index file(s) ({:.2} MB reclaimed).",
                removed,
                reclaimed as f64 / (1024.0 * 1024.0)
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Store { action: None, json } => {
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
        Commands::Repl { file } => run_repl(file),
        Commands::Fmt {
            files,
            check,
            stdout,
            diff,
        } => {
            let check = check || diff;
            let targets = if files.is_empty() {
                vec![PathBuf::from("graft.graft")]
            } else {
                files
            };
            let mut unformatted = 0usize;
            let mut errors = 0usize;
            for file in &targets {
                let from_stdin = file.as_os_str() == "-";
                let src = if from_stdin {
                    let mut s = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                        .map_err(|e| format!("failed reading stdin: {}", e))?;
                    s
                } else {
                    read_source(file)?
                };
                let filename = if from_stdin {
                    "<stdin>".to_string()
                } else {
                    file.display().to_string()
                };
                let formatted = match lang::fmt::format_source(&src) {
                    Ok(f) => f,
                    Err(d) => {
                        errors += 1;
                        eprintln!("{}", d.render(&filename, &src));
                        continue;
                    }
                };
                if (stdout || from_stdin) && !check {
                    print!("{}", formatted);
                } else if formatted != src {
                    unformatted += 1;
                    if diff {
                        print!("{}", lang::fmt::unified_diff(&src, &formatted, &filename));
                    } else if check {
                        println!("would reformat {}", filename);
                    } else {
                        fs::write(file, &formatted)
                            .map_err(|e| format!("failed writing {}: {}", filename, e))?;
                        println!("formatted {}", filename);
                    }
                }
            }
            Ok(if errors > 0 || (check && unformatted > 0) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Completions { shell } => {
            print!("{}", render_completions(&shell)?);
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

fn create_out_link(link_path: &Path, target_dir: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir out-link parent {}: {}", parent.display(), e))?;
    }
    if let Ok(meta) = link_path.symlink_metadata() {
        if !meta.file_type().is_symlink() {
            return Err(format!(
                "out-link '{}' already exists and is not a symlink",
                link_path.display()
            ));
        }
    }
    let abs_target = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    let tmp = link_path.with_extension(format!("graft-tmp-{}", std::process::id()));
    if tmp.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&tmp);
    }
    std::os::unix::fs::symlink(&abs_target, &tmp)
        .map_err(|e| format!("symlink {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, link_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit out-link {}: {}", link_path.display(), e)
    })?;
    Ok(())
}

fn run_upgrade(name: Option<&str>, store: &Store, profile: &ProfileManager) -> Result<(), String> {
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

    let mut refreshed_domains = std::collections::BTreeSet::new();
    for (_, origin) in targets {
        let should_refresh = match parse_installable(Some(&origin), None) {
            Ok(InstallableRef::Registry { domain, .. }) => {
                refreshed_domains.insert(domain.to_string())
            }
            _ => true,
        };
        install_installable(Some(&origin), None, false, should_refresh, true, store, profile)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn install_installable(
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
                    println!("UP-TO-DATE '{}' ({}) [{}]", pkg_name, domain, &hash[..12.min(hash.len())]);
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
                    if skip_if_unchanged { "UPGRADED" } else { "INSTALLED" },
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
            let (_, output) = lang::check_and_eval_file(&src, &file)
                .map_err(|d| d.render(&filename, &src))?;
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
                    .ok_or_else(|| {
                        format!("no installable Build/App/Pkg found in {}", filename)
                    })?
            };

            let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
            let lock_opt = if locked_mode {
                Some(Lockfile::load(&base_dir.join("graft.lock"))?)
            } else {
                None
            };

            match val {
                Value::Build(spec) => {
                    let tc_locked = if let Some(ref lf) = lock_opt {
                        lf.environments
                            .get("toolchain")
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
                        if skip_if_unchanged { "UPGRADED" } else { "INSTALLED" },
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
                        let sdir = store.root.join("envs").join(&act_hash).join("profile-shims");
                        let spec_dir =
                            store.root.join("envs").join(&act_hash).join("profile-specs");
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
                        let sdir = store.root.join("envs").join(&base_hash).join("profile-shims");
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
                        if skip_if_unchanged { "UPGRADED" } else { "INSTALLED" },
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
                        if skip_if_unchanged { "UPGRADED" } else { "INSTALLED" },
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

/// `graft develop` (and `graft shell`): Nix-style development shell supporting:
/// - `shell { env, tools, vars, hook }` (executes `hook` / `shellHook` before entering shell or `-c cmd`)
/// - `build { name, toolchain, ... }` (enters interactive shell with the build's toolchain loaded!)
/// - `compose [...]`, `isolate(...)`, `Pkg`, or ad-hoc registry refs like `alpine#jq,curl`
#[allow(clippy::too_many_arguments)]
fn run_develop(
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
                            let env_key = format!("INPUT_{}", builder::sanitize_env_ident(&dep.name));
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
fn run_installable(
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
pub(crate) enum TargetMode {
    Develop,
    Run,
    Build,
    Lock,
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

pub(crate) fn eval_target_with_priority(
    file: &Path,
    target: Option<&str>,
    mode: TargetMode,
) -> Result<(String, Value), String> {
    let src = read_source(file)?;
    let filename = file.display().to_string();
    CURRENT_SOURCE.with(|c| *c.borrow_mut() = Some(file.to_path_buf()));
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
            TargetMode::Lock => matches!(
                v,
                Value::Shell(_)
                    | Value::Build(_)
                    | Value::Env(_)
                    | Value::App(_)
                    | Value::Pkg(_)
                    | Value::Home(_)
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
        TargetMode::Lock => {
            for (k, v) in &output.bindings {
                if matches!(
                    v,
                    Value::Shell(_)
                        | Value::Build(_)
                        | Value::Env(_)
                        | Value::App(_)
                        | Value::Pkg(_)
                        | Value::Home(_)
                ) {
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
            let empty_vars = BTreeMap::new();
            let locked = resolve_and_fetch_app_opts(app, None, &empty_vars, store, refresh, recommends)?;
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
                    runtime::sandbox::expected_lock_variant(app, h.input_method.as_deref(), &h.vars),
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
        variant: None,
    })
}

fn resolve_and_fetch_app_opts(
    app: &graft::lang::eval::AppSpec,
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
        variant: Some(runtime::sandbox::sandbox_lock_variant(sopts, input_method, vars)),
    })
}

fn run_pkgbuild_command(action: PkgbuildAction) -> Result<ExitCode, String> {
    use graft::registry::pkgbuild::{dep_names, fetch_recipe, list_recipes, RecipeSource};
    let carch = graft::lang::types::default_arch();
    match action {
        PkgbuildAction::Fetch {
            source,
            output,
            rev,
            force,
        } => {
            let src = RecipeSource::parse(&source)?;
            let dest = output.unwrap_or_else(|| PathBuf::from("pkgbuilds").join(src.name()));
            let info = fetch_recipe(&src, rev.as_deref(), &dest, force, carch)?;
            println!(
                "Vendored {} {} into {}",
                info.pkgbase,
                info.full_version(),
                dest.display()
            );
            println!("  depends     : {}", dep_names(&info.depends).join(", "));
            println!("  makedepends : {}", dep_names(&info.makedepends).join(", "));
            println!();
            println!("Review {} before building: PKGBUILDs are shell scripts run by makepkg.", dest.join("PKGBUILD").display());
            println!("Then add to your .graft file:");
            println!();
            println!("  import arch from registry.arch {{}}");
            println!(
                "  let {} = pkgbuild {{ src = ./{}, registry = arch }}",
                info.pkgnames[0].replace(['-', '.', '+', '@'], "_"),
                dest.display()
            );
            if matches!(src, RecipeSource::Aur(_)) {
                println!();
                println!("AUR dependencies are not in the Arch repos: vendor them as recipes too, or drop them with `exclude = [...]`.");
            }
            Ok(ExitCode::SUCCESS)
        }
        PkgbuildAction::List { dir } => {
            let root = dir.unwrap_or_else(|| PathBuf::from("pkgbuilds"));
            let recipes = list_recipes(&root, carch);
            if recipes.is_empty() {
                println!("No vendored recipes under {}", root.display());
            }
            for (name, r) in recipes {
                match r {
                    Ok(i) => println!(
                        "  {:<28} {:<20} deps: {}",
                        name,
                        i.full_version(),
                        dep_names(&i.depends)
                            .into_iter()
                            .chain(dep_names(&i.makedepends))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Err(e) => println!("  {:<28} ! {}", name, e),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_repl(file: Option<PathBuf>) -> Result<ExitCode, String> {
    use graft::lang::repl::{Outcome, Session};
    use std::io::{BufRead, IsTerminal, Write};

    let interactive = std::io::stdin().is_terminal();
    let mut session = Session::new(std::env::current_dir().ok());
    if interactive {
        println!("graft repl {} — type :help for commands, :q to quit", env!("CARGO_PKG_VERSION"));
    }
    if let Some(f) = file {
        match session.submit(&format!(":load {}", f.display())) {
            Outcome::Output(o) if !o.is_empty() => println!("{}", o),
            Outcome::Error(e) => eprintln!("{}", e),
            _ => {}
        }
    }
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut buffer = String::new();
    let mut had_error = false;
    loop {
        if interactive {
            print!("{}", if buffer.is_empty() { "graft> " } else { "  ...> " });
            let _ = std::io::stdout().flush();
        }
        let Some(line) = lines.next() else { break };
        let line = line.map_err(|e| format!("failed reading stdin: {}", e))?;
        if !buffer.is_empty() {
            buffer.push('\n');
        }
        buffer.push_str(&line);
        match session.submit(&buffer) {
            Outcome::NeedMore => continue,
            Outcome::Output(o) => {
                if !o.is_empty() {
                    println!("{}", o);
                }
            }
            Outcome::Error(e) => {
                had_error = true;
                eprintln!("{}", e);
            }
            Outcome::Quit => {
                buffer.clear();
                break;
            }
        }
        buffer.clear();
    }
    if !buffer.trim().is_empty() {
        eprintln!("error: unexpected end of input");
        had_error = true;
    }
    // Scripted (piped) sessions report failures through the exit code.
    Ok(if had_error && !interactive {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse_registry_spec;
    use crate::inspect::generate_init_template;
    use graft::lang::types::{default_arch, AbiDomain, Type};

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
            repos: Default::default(),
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
            repos: Default::default(),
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
                    repos: Default::default(),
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
                    repos: Default::default(),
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
                    repos: Default::default(),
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
                    repos: Default::default(),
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
                variant: None,
            },
        );
        assert!(lockfile_matches_value(&lf, val));

        // Changing a package invalidates the match
        lf.environments
            .get_mut("primary")
            .unwrap()
            .roots
            .push("curl".into());
        assert!(!lockfile_matches_value(&lf, val));

        // Build DAG lockfile matching checks recursive input toolchains too
        let (_, dag_eval) = lang::check_and_eval(
            r#"
                import debian from registry.debian { release = "trixie", arch = "x86_64" }
                let gen = build {
                    name = "gen",
                    toolchain = compose debian.{ bash },
                    run = cmd "mkdir -p $OUT/bin",
                }
                let app = build {
                    name = "app",
                    toolchain = compose debian.{ bash, coreutils },
                    inputs = [ gen ],
                    run = cmd "mkdir -p $OUT/bin",
                }
            "#,
        )
        .unwrap();
        let dag_val = dag_eval.bindings.get("app").unwrap();
        let mut dag_lf = Lockfile::new();
        dag_lf.environments.insert(
            "toolchain".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["bash".into(), "coreutils".into()],
                packages: vec![],
                variant: None,
            },
        );
        // Missing upstream input toolchain -> must NOT match!
        assert!(!lockfile_matches_value(&dag_lf, dag_val));
        dag_lf.environments.insert(
            "input-0-gen".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["bash".into()],
                packages: vec![],
                variant: None,
            },
        );
        assert!(lockfile_matches_value(&dag_lf, dag_val));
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
        assert!(Cli::try_parse_from(["graft", "lock", "graft.graft", "--check"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "profile", "diff", "1", "2"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "upgrade"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "upgrade", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "profile", "upgrade", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "build", "graft.graft", "-o", "result"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "store", "clean-cache"]).is_ok());

        // Verify atomic `create_out_link` creates, updates, and refuses to overwrite non-symlinks
        let ol_dir = std::env::temp_dir().join(format!("graft-outlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ol_dir);
        let t1 = ol_dir.join("out1");
        let t2 = ol_dir.join("out2");
        fs::create_dir_all(&t1).unwrap();
        fs::create_dir_all(&t2).unwrap();
        let link = ol_dir.join("result");
        create_out_link(&link, &t1).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), fs::canonicalize(&t1).unwrap());
        create_out_link(&link, &t2).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), fs::canonicalize(&t2).unwrap());
        let plain = ol_dir.join("plain-file");
        fs::write(&plain, b"keep").unwrap();
        assert!(create_out_link(&plain, &t1).is_err());
        let _ = fs::remove_dir_all(&ol_dir);
        assert!(
            Cli::try_parse_from([
                "graft",
                "develop",
                "graft.graft",
                "-e",
                "FOO=bar",
                "--env",
                "BAZ=1=2",
                "-c",
                "env"
            ])
            .is_ok()
        );
        assert_eq!(
            parse_env_overrides(&["FOO=bar".into(), "A=b=c".into()]).unwrap(),
            vec![("FOO".into(), "bar".into()), ("A".into(), "b=c".into())]
        );
        assert!(parse_env_overrides(&["NOEQUALS".into()]).is_err());
        assert!(parse_env_overrides(&["=empty".into()]).is_err());
        assert!(parse_env_overrides(&["BAD-NAME=1".into()]).is_err());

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
