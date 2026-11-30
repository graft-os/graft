use crate::builder;
use crate::lang::eval::{EnvSpec, HomeSpec};
use crate::registry::{self, solver};
use crate::runtime;
use crate::store::lockfile::{LockedEnv, Lockfile};
use crate::store::{sha256_hex, Store, StoreLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HomeManifest {
    pub generation: u64,
    pub username: String,
    pub home_dir: String,
    pub env_hash: Option<String>,
    pub package_hashes: Vec<(String, String)>,
    pub build_hashes: Vec<(String, String)>,
    pub locked_pkg_shas: Vec<String>,
    pub managed_files: BTreeMap<String, String>,
    pub vars: BTreeMap<String, String>,
    pub bins: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HomeSwitchResult {
    pub manifest: HomeManifest,
    pub gen_dir: PathBuf,
    pub backed_up_files: Vec<PathBuf>,
    pub dry_run: bool,
}

/// Declarative Home Manager replacement backed by the Graft CAS store (`~/.graft/home`).
pub struct HomeManager {
    pub root: PathBuf,
}

impl HomeManager {
    pub fn open(store: &Store) -> Result<Self, String> {
        let root = store.root.join("home");
        fs::create_dir_all(root.join("generations"))
            .map_err(|e| format!("mkdir home generations: {}", e))?;
        Ok(Self { root })
    }

    pub fn current_link(&self) -> PathBuf {
        self.root.join("current")
    }

    pub fn gen_dir(&self, id: u64) -> PathBuf {
        self.root.join("generations").join(id.to_string())
    }

    pub fn current_generation(&self) -> Option<u64> {
        let target = fs::read_link(self.current_link()).ok()?;
        target
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
    }

    pub fn load_manifest(&self, id: u64) -> Result<HomeManifest, String> {
        let path = self.gen_dir(id).join("manifest.json");
        let data = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {}", path.display(), e))?;
        serde_json::from_str(&data).map_err(|e| format!("failed parsing {}: {}", path.display(), e))
    }

    pub fn list_generations(&self) -> Vec<HomeManifest> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(self.root.join("generations")) {
            for entry in rd.flatten() {
                let mpath = entry.path().join("manifest.json");
                if let Ok(data) = fs::read_to_string(mpath) {
                    if let Ok(m) = serde_json::from_str::<HomeManifest>(&data) {
                        out.push(m);
                    }
                }
            }
        }
        out.sort_by_key(|m| m.generation);
        out
    }

    fn next_gen_id(&self) -> u64 {
        self.list_generations()
            .into_iter()
            .map(|m| m.generation)
            .max()
            .unwrap_or(0)
            + 1
    }

    pub fn switch(
        &self,
        spec: &HomeSpec,
        store: &Store,
        base_dir: &Path,
        dry_run: bool,
    ) -> Result<HomeSwitchResult, String> {
        self.switch_with_lock(spec, store, base_dir, None, dry_run)
    }

    /// Like `switch`, while optionally replaying environments strictly from `lock` (`--locked`).
    pub fn switch_with_lock(
        &self,
        spec: &HomeSpec,
        store: &Store,
        base_dir: &Path,
        lock: Option<&Lockfile>,
        dry_run: bool,
    ) -> Result<HomeSwitchResult, String> {
        let _lock = if !dry_run {
            Some(StoreLock::acquire(self.root.join(".home.lock"))?)
        } else {
            None
        };
        let next_id = self.next_gen_id();
        let gen_dir = if dry_run {
            self.root.join(format!(".dry-run-{}", std::process::id()))
        } else {
            self.gen_dir(next_id)
        };
        struct DirGuard(Option<PathBuf>);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        let mut gen_guard = DirGuard(Some(gen_dir.clone()));
        let bin_dir = gen_dir.join("bin");
        let files_dir = gen_dir.join("files");
        fs::create_dir_all(&bin_dir).map_err(|e| format!("mkdir home bin: {}", e))?;
        fs::create_dir_all(&files_dir).map_err(|e| format!("mkdir home files: {}", e))?;

        let mut env_hash_opt = None;
        let mut package_hashes = Vec::new();
        let mut build_hashes = Vec::new();
        let mut locked_pkg_shas: BTreeSet<String> = BTreeSet::new();
        let mut bins_set: BTreeSet<String> = BTreeSet::new();

        let host_graphics_domain = solver::detect_host_graphics_domain();

        // 1. Optional shared base environment (`home.env`) — CLI/dev tools only across domains
        if let Some(ref env_spec) = spec.env {
            let locked = if let Some(lf) = lock {
                lf.environments
                    .get("home.env")
                    .cloned()
                    .ok_or("missing 'home.env' in graft.lock (re-run `graft lock`)")?
            } else {
                resolve_and_fetch(env_spec, store)?
            };
            if !solver::domain_matches_host_graphics(
                &locked.domain,
                host_graphics_domain.as_deref(),
            ) {
                let gui_pkgs =
                    solver::detect_gui_or_gpu_packages(locked.packages.iter().map(|p| &p.name));
                if !gui_pkgs.is_empty() {
                    return Err(format!(
                        "home.env ({}) does not match host graphics domain ({}) and pulls GUI/GPU libraries ({}).\n\
                         Keep `home.env` for CLI/dev tools, and move GUI/GPU apps into `home.packages = [ sandbox ... ]`.",
                        locked.domain,
                        host_graphics_domain.as_deref().unwrap_or("unknown"),
                        gui_pkgs.join(", ")
                    ));
                }
            }
            for lp in &locked.packages {
                locked_pkg_shas.insert(lp.sha256.clone());
            }
            let (hash, rootfs) = store.materialize_fhs_env(&locked.domain, &locked.packages)?;
            let allow = store.collect_root_bins(&locked, &rootfs);
            let shim_dir = store.root.join("envs").join(&hash).join("home-shims");
            runtime::materialize_shims_filtered(&shim_dir, &[(hash.clone(), rootfs, allow)])?;
            link_bin_dir(&shim_dir, &bin_dir, &mut bins_set)?;
            env_hash_opt = Some(hash);
        }

        // 2. Isolated & sandboxed packages (`home.packages`) — expose only requested root packages
        let any_sandbox = spec.packages.iter().any(|a| a.is_sandbox());
        let any_host_shell = spec
            .packages
            .iter()
            .any(|a| a.sandbox_options().is_some_and(|o| o.host_shell));
        let home_exec_bin = store.root.join("bin/graft-exec");
        if any_sandbox && !dry_run {
            if let Some(src_exec) = runtime::sandbox::find_graft_exec_binary(None) {
                runtime::sandbox::install_exec_binary(&src_exec, &home_exec_bin)?;
            } else if !home_exec_bin.is_file() {
                return Err(format!(
                    "`graft-exec` binary is required for `sandbox(...)` apps in `home.packages`, \
                     but was not found next to `graft`, in {}, or on $PATH.\n\
                     Build it with `cargo build --release -p graft-exec`.",
                    home_exec_bin.display()
                ));
            }
        }
        // Exports point at the generation-independent `current` link, so rollbacks keep them valid.
        let current_bin_prefix = self.current_link().join("bin").display().to_string();
        let mut sandbox_exports: Vec<(PathBuf, Vec<String>)> = Vec::new();

        for (idx, app) in spec.packages.iter().enumerate() {
            let lock_key = format!(
                "home.pkg-{}-{}",
                idx,
                app.primary_pkg.as_deref().unwrap_or("app")
            );
            let locked = if let Some(lf) = lock {
                lf.environments.get(&lock_key).cloned().ok_or_else(|| {
                    format!("missing '{}' in graft.lock (re-run `graft lock`)", lock_key)
                })?
            } else if let Some(sopts) = app.sandbox_options() {
                resolve_and_fetch_sandbox(
                    &app.env,
                    sopts,
                    spec.input_method.as_deref(),
                    &spec.vars,
                    store,
                )?
            } else {
                resolve_and_fetch(&app.env, store)?
            };
            if !app.is_sandbox()
                && !solver::domain_matches_host_graphics(
                    &locked.domain,
                    host_graphics_domain.as_deref(),
                )
            {
                let gui_pkgs =
                    solver::detect_gui_or_gpu_packages(locked.packages.iter().map(|p| &p.name));
                if !gui_pkgs.is_empty() {
                    let pname = app.primary_pkg.as_deref().unwrap_or("app");
                    return Err(format!(
                        "isolated home package '{}' ({}) pulls GUI/GPU libraries ({}) across host graphics domain ({}).\n\
                         Use `sandbox(...)` instead of `isolate(...)` so it runs in a canonical FHS namespace.",
                        pname,
                        locked.domain,
                        gui_pkgs.join(", "),
                        host_graphics_domain.as_deref().unwrap_or("unknown"),
                    ));
                }
            }
            for lp in &locked.packages {
                locked_pkg_shas.insert(lp.sha256.clone());
            }
            let (base_hash, base_rootfs) =
                store.materialize_fhs_env(&locked.domain, &locked.packages)?;
            let allow = store.collect_root_bins(&locked, &base_rootfs);
            let base_label = app
                .primary_pkg
                .clone()
                .unwrap_or_else(|| format!("pkg-{}", idx));

            if let Some(sopts) = app.sandbox_options() {
                let (act_hash, act_rootfs) =
                    runtime::sandbox::materialize_activated_sandbox_rootfs(
                        &store.root,
                        &base_hash,
                        &base_rootfs,
                    )?;
                let shim_dir = store
                    .root
                    .join("envs")
                    .join(&act_hash)
                    .join("sandbox-shims");
                let spec_dir = store
                    .root
                    .join("envs")
                    .join(&act_hash)
                    .join("sandbox-specs");
                let exec_cands = vec![
                    home_exec_bin.display().to_string(),
                    "graft-exec".to_string(),
                ];
                let exposed = runtime::sandbox::write_sandbox_shims(
                    &shim_dir,
                    &spec_dir,
                    &spec_dir.display().to_string(),
                    &act_rootfs,
                    &[act_rootfs.display().to_string()],
                    &exec_cands,
                    allow.as_deref(),
                    sopts,
                    &[],
                )?;
                link_bin_dir(&shim_dir, &bin_dir, &mut bins_set)?;
                sandbox_exports.push((act_rootfs, exposed));
                package_hashes.push((format!("sandbox:{}", base_label), act_hash));
            } else {
                let shim_dir = store.root.join("envs").join(&base_hash).join("home-shims");
                runtime::materialize_shims_filtered(
                    &shim_dir,
                    &[(base_hash.clone(), base_rootfs, allow)],
                )?;
                link_bin_dir(&shim_dir, &bin_dir, &mut bins_set)?;
                package_hashes.push((base_label, base_hash));
            }
        }

        // 3. Custom builds (`home.builds`)
        for (bidx, bspec) in spec.builds.iter().enumerate() {
            let lock_key = format!("home.build-{}-{}", bidx, bspec.name);
            let tc_locked = if let Some(lf) = lock {
                lf.environments.get(&lock_key).cloned().ok_or_else(|| {
                    format!("missing '{}' in graft.lock (re-run `graft lock`)", lock_key)
                })?
            } else {
                let tc = bspec
                    .toolchain
                    .as_ref()
                    .ok_or_else(|| format!("home build '{}' requires `toolchain`", bspec.name))?;
                resolve_and_fetch(tc, store)?
            };
            for lp in &tc_locked.packages {
                locked_pkg_shas.insert(lp.sha256.clone());
            }
            let (tc_hash, tc_rootfs) =
                store.materialize_fhs_env(&tc_locked.domain, &tc_locked.packages)?;
            let res = builder::run_build_with_lock(bspec, &tc_locked, lock, base_dir, store, None)?;
            let out_bin = res.output_dir.join("bin");
            if out_bin.exists() {
                let build_shims = store
                    .root
                    .join("builds")
                    .join(&res.input_hash)
                    .join("host-shims");
                runtime::materialize_build_shims(&build_shims, &tc_rootfs, &res.output_dir)?;
                link_bin_dir(&build_shims, &bin_dir, &mut bins_set)?;
            }
            package_hashes.push((format!("build-tc-{}", bspec.name), tc_hash));
            for (idx, dep_eh) in res.dep_env_hashes.iter().enumerate() {
                package_hashes.push((
                    format!("build-dep-tc-{}-{}", bspec.name, idx),
                    dep_eh.clone(),
                ));
            }
            for (idx, dep_bh) in res.dep_build_hashes.iter().enumerate() {
                build_hashes.push((format!("build-dep-{}-{}", bspec.name, idx), dep_bh.clone()));
            }
            for sha in &res.dep_pkg_shas {
                locked_pkg_shas.insert(sha.clone());
            }
            build_hashes.push((bspec.name.clone(), res.input_hash));
        }

        // 4. Write shell env loader (`env.sh`) and systemd user `environment.d`
        let current_bin = self.current_link().join("bin");
        let mut env_sh = format!(
            "# Managed by graft home (generation #{})\nexport PATH=\"{}:$PATH\"\n",
            next_id,
            current_bin.display()
        );
        let mut env_d = format!("PATH={}:$PATH\n", current_bin.display());
        if !sandbox_exports.is_empty() {
            // `.desktop`/D-Bus exports of sandbox apps live in the generation (so rollback and
            // removal follow it) and are appended *after* the host's data dirs: they can never
            // shadow host applications or session services.
            let share = self.current_link().join("share");
            env_sh.push_str(&format!(
                "export XDG_DATA_DIRS=\"${{XDG_DATA_DIRS:-/usr/local/share:/usr/share}}:{}\"\n",
                share.display()
            ));
            env_d.push_str(&format!(
                "XDG_DATA_DIRS=${{XDG_DATA_DIRS:-/usr/local/share:/usr/share}}:{}\n",
                share.display()
            ));
        }
        for (k, v) in &spec.vars {
            env_sh.push_str(&format!("export {}='{}'\n", k, v.replace('\'', "'\\''")));
            env_d.push_str(&format!("{}={}\n", k, v));
        }
        fs::write(gen_dir.join("env.sh"), &env_sh)
            .map_err(|e| format!("write home env.sh: {}", e))?;

        // 5. Materialize declared files + auto-generated `environment.d/90-graft-home.conf`
        let mut all_files = spec.files.clone();
        all_files
            .entry(".config/environment.d/90-graft-home.conf".to_string())
            .or_insert(env_d);
        if any_host_shell {
            let exec_str = home_exec_bin.display().to_string();
            all_files
                .entry(".config/systemd/user/graft-hostd.socket".to_string())
                .or_insert_with(|| runtime::sandbox::render_hostd_systemd_socket().to_string());
            all_files
                .entry(".config/systemd/user/graft-hostd.service".to_string())
                .or_insert_with(|| runtime::sandbox::render_hostd_systemd_service(&exec_str));
            all_files
                .entry(".config/autostart/graft-hostd.desktop".to_string())
                .or_insert_with(|| runtime::sandbox::render_hostd_xdg_autostart(&exec_str));
        }

        let mut managed_files = BTreeMap::new();
        for (rel_raw, content) in &all_files {
            let rel = rel_raw.trim_start_matches('/').trim_start_matches("~/");
            if rel.is_empty() || rel.contains("..") {
                return Err(format!("invalid home file path '{}'", rel_raw));
            }
            let staged = files_dir.join(rel);
            if let Some(parent) = staged.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir home file parent: {}", e))?;
            }
            fs::write(&staged, content).map_err(|e| format!("write home file '{}': {}", rel, e))?;
            managed_files.insert(rel.to_string(), sha256_hex(content.as_bytes()));
        }

        let manifest = HomeManifest {
            generation: next_id,
            username: spec.username.clone(),
            home_dir: spec.home_dir.clone(),
            env_hash: env_hash_opt,
            package_hashes,
            build_hashes,
            locked_pkg_shas: locked_pkg_shas.into_iter().collect(),
            managed_files,
            vars: spec.vars.clone(),
            bins: bins_set.into_iter().collect(),
        };

        let mut backed_up_files = Vec::new();
        if !dry_run {
            let prev_manifest = self
                .current_generation()
                .and_then(|g| self.load_manifest(g).ok());
            backed_up_files = self.activate_files(
                Path::new(&spec.home_dir),
                &gen_dir,
                &manifest.managed_files,
                prev_manifest.as_ref().map(|m| &m.managed_files),
            )?;
            let gen_share = gen_dir.join("share");
            for (act_rootfs, exposed) in &sandbox_exports {
                runtime::sandbox::export_sandbox_assets(
                    &gen_share,
                    act_rootfs,
                    &current_bin_prefix,
                    exposed,
                )?;
            }
            let json = serde_json::to_string_pretty(&manifest)
                .map_err(|e| format!("serialize home manifest: {}", e))?;
            fs::write(gen_dir.join("manifest.json"), json + "\n")
                .map_err(|e| format!("write home manifest: {}", e))?;
            self.switch_atomic(next_id)?;
            gen_guard.0 = None;
        } else {
            let _ = fs::remove_dir_all(&gen_dir);
            gen_guard.0 = None;
        }

        Ok(HomeSwitchResult {
            manifest,
            gen_dir,
            backed_up_files,
            dry_run,
        })
    }

    pub fn rollback(&self, target: Option<u64>) -> Result<u64, String> {
        let _lock = StoreLock::acquire(self.root.join(".home.lock"))?;
        let gens = self.list_generations();
        let cur = self.current_generation().unwrap_or(0);
        let chosen = match target {
            Some(id) => {
                if !self.gen_dir(id).join("manifest.json").exists() {
                    return Err(format!("home generation #{} does not exist", id));
                }
                id
            }
            None => gens
                .iter()
                .rev()
                .find(|m| m.generation < cur)
                .map(|m| m.generation)
                .ok_or_else(|| format!("no home generation before #{}", cur))?,
        };
        let target_manifest = self.load_manifest(chosen)?;
        let prev_manifest = self.load_manifest(cur).ok();
        let _ = self.activate_files(
            Path::new(&target_manifest.home_dir),
            &self.gen_dir(chosen),
            &target_manifest.managed_files,
            prev_manifest.as_ref().map(|m| &m.managed_files),
        )?;
        self.switch_atomic(chosen)?;
        Ok(chosen)
    }

    /// Prunes old home generations while ALWAYS preserving the active generation plus the
    /// newest `keep` generations so `graft gc` can reclaim unused builds and packages.
    pub fn prune_generations(&self, keep: usize, dry_run: bool) -> Result<Vec<u64>, String> {
        let _lock = if !dry_run {
            Some(StoreLock::acquire(self.root.join(".home.lock"))?)
        } else {
            None
        };
        let gens = self.list_generations();
        let cur = self.current_generation();
        let mut keep_ids: BTreeSet<u64> =
            gens.iter().rev().take(keep).map(|m| m.generation).collect();
        if let Some(c) = cur {
            keep_ids.insert(c);
        }
        let mut pruned = Vec::new();
        for m in gens {
            if !keep_ids.contains(&m.generation) {
                if !dry_run {
                    let dir = self.gen_dir(m.generation);
                    fs::remove_dir_all(&dir)
                        .map_err(|e| format!("remove home generation #{}: {}", m.generation, e))?;
                }
                pruned.push(m.generation);
            }
        }
        Ok(pruned)
    }

    fn activate_files(
        &self,
        home_dir: &Path,
        gen_dir: &Path,
        new_files: &BTreeMap<String, String>,
        prev_files: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<PathBuf>, String> {
        let mut backed_up = Vec::new();
        let gens_prefix = self.root.join("generations");

        // Remove stale symlinks that belonged to the previous generation
        if let Some(prev) = prev_files {
            for rel in prev.keys() {
                if !new_files.contains_key(rel) {
                    let dst = home_dir.join(rel);
                    if let Ok(target) = fs::read_link(&dst) {
                        if target.starts_with(&gens_prefix) {
                            let _ = fs::remove_file(&dst);
                        }
                    }
                }
            }
        }

        // Link new generation files into `$HOME`
        for rel in new_files.keys() {
            let src = gen_dir.join("files").join(rel);
            let dst = home_dir.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
            if let Ok(meta) = fs::symlink_metadata(&dst) {
                let is_graft_link = meta.file_type().is_symlink()
                    && fs::read_link(&dst)
                        .map(|t| t.starts_with(&gens_prefix))
                        .unwrap_or(false);
                if is_graft_link {
                    let _ = fs::remove_file(&dst);
                } else {
                    let backup = dst.with_extension(format!(
                        "{}graft-backup",
                        dst.extension()
                            .map(|e| format!("{}.", e.to_string_lossy()))
                            .unwrap_or_default()
                    ));
                    if backup.symlink_metadata().is_err() {
                        fs::rename(&dst, &backup).map_err(|e| {
                            format!(
                                "backup existing {} -> {}: {}",
                                dst.display(),
                                backup.display(),
                                e
                            )
                        })?;
                        backed_up.push(backup);
                    } else if meta.file_type().is_dir() {
                        fs::remove_dir_all(&dst)
                            .map_err(|e| format!("remove existing dir {}: {}", dst.display(), e))?;
                    } else {
                        let _ = fs::remove_file(&dst);
                    }
                }
            }
            symlink(&src, &dst)
                .map_err(|e| format!("symlink {} -> {}: {}", dst.display(), src.display(), e))?;
        }

        Ok(backed_up)
    }

    fn switch_atomic(&self, gen_id: u64) -> Result<(), String> {
        let link = self.current_link();
        let tmp = self
            .root
            .join(format!(".current-tmp-{}", std::process::id()));
        if tmp.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&tmp);
        }
        let rel = PathBuf::from("generations").join(gen_id.to_string());
        symlink(&rel, &tmp).map_err(|e| format!("symlink home current: {}", e))?;
        fs::rename(&tmp, &link).map_err(|e| format!("atomic home switch: {}", e))?;
        Ok(())
    }

    pub fn render_diff(&self, from: u64, to: u64) -> Result<String, String> {
        let a = self.load_manifest(from)?;
        let b = self.load_manifest(to)?;
        let mut out = format!(
            "Home Generation Diff: #{} -> #{} ({})\n",
            a.generation, b.generation, b.username
        );

        let bins_a: BTreeSet<&str> = a.bins.iter().map(String::as_str).collect();
        let bins_b: BTreeSet<&str> = b.bins.iter().map(String::as_str).collect();
        for bin in bins_b.difference(&bins_a) {
            out.push_str(&format!("  + bin {}\n", bin));
        }
        for bin in bins_a.difference(&bins_b) {
            out.push_str(&format!("  - bin {}\n", bin));
        }
        for (f, hb) in &b.managed_files {
            match a.managed_files.get(f) {
                None => out.push_str(&format!("  + file ~/{}\n", f)),
                Some(ha) if ha != hb => out.push_str(&format!("  ~ file ~/{}\n", f)),
                _ => {}
            }
        }
        for f in a.managed_files.keys() {
            if !b.managed_files.contains_key(f) {
                out.push_str(&format!("  - file ~/{}\n", f));
            }
        }
        for (k, vb) in &b.vars {
            match a.vars.get(k) {
                None => out.push_str(&format!("  + var {}={}\n", k, vb)),
                Some(va) if va != vb => out.push_str(&format!("  ~ var {}: {} -> {}\n", k, va, vb)),
                _ => {}
            }
        }
        for k in a.vars.keys() {
            if !b.vars.contains_key(k) {
                out.push_str(&format!("  - var {}\n", k));
            }
        }
        Ok(out)
    }

    pub fn collect_live_roots(
        &self,
        live_pkgs: &mut BTreeSet<String>,
        live_envs: &mut BTreeSet<String>,
        live_builds: &mut BTreeSet<String>,
    ) {
        for m in self.list_generations() {
            if let Some(eh) = m.env_hash {
                live_envs.insert(eh);
            }
            for (_, eh) in m.package_hashes {
                live_envs.insert(eh);
            }
            for (_, bh) in m.build_hashes {
                live_builds.insert(bh);
            }
            for sha in m.locked_pkg_shas {
                live_pkgs.insert(sha);
            }
        }
    }
}

fn resolve_and_fetch(env: &EnvSpec, store: &Store) -> Result<LockedEnv, String> {
    let index = registry::load_registry_index(&env.domain, &store.root, false)?;
    let requested: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
    let resolved = solver::resolve(&index, &requested)?;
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

fn resolve_and_fetch_sandbox(
    env: &EnvSpec,
    opts: &crate::lang::eval::SandboxOptions,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
    store: &Store,
) -> Result<LockedEnv, String> {
    let index = registry::load_registry_index(&env.domain, &store.root, false)?;
    let orig_roots: Vec<String> = env.packages.iter().map(|p| p.name.clone()).collect();
    let augmented = runtime::sandbox::augment_sandbox_env(env, opts, input_method, vars, &index);
    let requested: Vec<String> = augmented.packages.iter().map(|p| p.name.clone()).collect();
    let resolved = solver::resolve(&index, &requested)?;
    let locked_pkgs = store.fetch_and_store_packages(&resolved.packages, 6)?;
    Ok(LockedEnv {
        domain: env.domain.to_string(),
        provider: env.domain.provider.clone(),
        release: env.domain.release.clone(),
        arch: env.domain.arch.clone(),
        // Keep only the user's requested packages as `roots` so Mesa/IM helper binaries don't leak to PATH
        roots: orig_roots,
        packages: locked_pkgs,
        variant: Some(runtime::sandbox::sandbox_lock_variant(
            opts,
            input_method,
            vars,
        )),
    })
}

fn link_bin_dir(
    src_bin_dir: &Path,
    dst_bin_dir: &Path,
    bins_set: &mut BTreeSet<String>,
) -> Result<(), String> {
    if let Ok(entries) = fs::read_dir(src_bin_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let dst = dst_bin_dir.join(&name);
            if dst.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dst);
            }
            let abs = fs::canonicalize(&p).unwrap_or(p);
            let _ = fs::set_permissions(&abs, fs::Permissions::from_mode(0o755));
            symlink(&abs, &dst).map_err(|e| format!("symlink home bin {}: {}", name, e))?;
            bins_set.insert(name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_home_switch_backup_diff_rollback_and_gc() {
        let base = std::env::temp_dir().join(format!("graft-home-mgr-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store_dir = base.join("store");
        let fake_home = base.join("userhome");
        fs::create_dir_all(&fake_home).unwrap();
        // Pre-existing user dotfile must be safely backed up, not silently overwritten
        fs::write(fake_home.join(".gitconfig"), "[user]\n\tname = old\n").unwrap();

        let store = Store::open(store_dir).unwrap();
        let hm = HomeManager::open(&store).unwrap();

        let spec1 = HomeSpec {
            username: "jihoo".into(),
            home_dir: fake_home.display().to_string(),
            env: None,
            packages: vec![],
            builds: vec![],
            files: BTreeMap::from([(".gitconfig".into(), "[user]\n\tname = jihoo\n".into())]),
            vars: BTreeMap::from([("EDITOR".into(), "nvim".into())]),
            input_method: None,
        };

        let r1 = hm.switch(&spec1, &store, &base, false).unwrap();
        assert_eq!(r1.manifest.generation, 1);
        assert_eq!(r1.backed_up_files.len(), 1);
        assert!(fake_home.join(".gitconfig.graft-backup").exists());
        assert_eq!(
            fs::read_to_string(fake_home.join(".gitconfig")).unwrap(),
            "[user]\n\tname = jihoo\n"
        );
        assert!(fake_home
            .join(".config/environment.d/90-graft-home.conf")
            .exists());

        let mut spec2 = spec1.clone();
        spec2
            .files
            .insert(".config/test.conf".into(), "hello=world\n".into());
        spec2.vars.insert("RUST_SRC_PATH".into(), "/src".into());
        let r2 = hm.switch(&spec2, &store, &base, false).unwrap();
        assert_eq!(r2.manifest.generation, 2);
        assert!(fake_home.join(".config/test.conf").exists());

        let diff = hm.render_diff(1, 2).unwrap();
        assert!(diff.contains("+ file ~/.config/test.conf"));
        assert!(diff.contains("+ var RUST_SRC_PATH=/src"));

        // Rollback to #1 removes `.config/test.conf` symlink cleanly
        let rolled = hm.rollback(None).unwrap();
        assert_eq!(rolled, 1);
        assert!(!fake_home.join(".config/test.conf").exists());
        assert!(fake_home.join(".gitconfig").exists());

        // GC dry-run succeeds cleanly
        let mut pkgs = BTreeSet::new();
        let mut envs = BTreeSet::new();
        let mut builds = BTreeSet::new();
        hm.collect_live_roots(&mut pkgs, &mut envs, &mut builds);
        let gc = store.gc(&pkgs, &envs, &builds, true).unwrap();
        assert_eq!(gc.removed_packages, 0);

        let _ = fs::remove_dir_all(&base);
    }
}
