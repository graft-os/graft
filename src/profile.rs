use crate::store::{sha256_hex, Store, StoreLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileManifest {
    pub generation: u64,
    pub installed: BTreeMap<String, InstalledEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledEntry {
    pub name: String,
    pub source_hash: String,
    pub bins: Vec<String>,
    /// CAS env hash backing this installed package/app (kept alive by GC)
    #[serde(default)]
    pub env_hash: Option<String>,
    /// CAS build input hash backing this installed build (kept alive by GC)
    #[serde(default)]
    pub build_hash: Option<String>,
    /// Additional transitive CAS env hashes (e.g. from `build.inputs`) kept alive by GC
    #[serde(default)]
    pub extra_env_hashes: Vec<String>,
    /// Additional transitive CAS build input hashes (e.g. from `build.inputs`) kept alive by GC
    #[serde(default)]
    pub extra_build_hashes: Vec<String>,
    /// CAS package sha256s backing this entry (kept alive by GC)
    #[serde(default)]
    pub locked_pkg_shas: Vec<String>,
    /// Original installable ref (e.g. `debian:trixie:x86_64#jq` or `/abs/path/app.graft#target`)
    /// so `graft upgrade` can re-resolve or rebuild cleanly.
    #[serde(default)]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct InstallRoots {
    pub env_hash: Option<String>,
    pub build_hash: Option<String>,
    pub extra_env_hashes: Vec<String>,
    pub extra_build_hashes: Vec<String>,
    pub locked_pkg_shas: Vec<String>,
    pub origin: Option<String>,
}

/// Manages atomic user profile generations under `<store>/profiles/<gen>/bin`
/// with `<store>/profile` symlink pointing to the active generation (Nix-style, CAS-backed).
pub struct ProfileManager {
    pub root: PathBuf,
}

impl ProfileManager {
    pub fn open(store: &Store) -> Result<Self, String> {
        let root = store.root.join("profiles");
        fs::create_dir_all(&root).map_err(|e| format!("mkdir profiles: {}", e))?;
        Ok(Self { root })
    }

    pub fn active_link(&self) -> PathBuf {
        self.root.parent().unwrap_or(&self.root).join("profile")
    }

    pub fn active_bin_dir(&self) -> PathBuf {
        self.active_link().join("bin")
    }

    pub fn current_generation(&self) -> Option<u64> {
        let target = fs::read_link(self.active_link()).ok()?;
        target
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
    }

    pub fn load_current_manifest(&self) -> ProfileManifest {
        if let Some(gen) = self.current_generation() {
            let mpath = self.root.join(gen.to_string()).join("manifest.json");
            if let Ok(data) = fs::read_to_string(mpath) {
                if let Ok(m) = serde_json::from_str::<ProfileManifest>(&data) {
                    return m;
                }
            }
        }
        ProfileManifest {
            generation: 0,
            installed: BTreeMap::new(),
        }
    }

    /// Install all executable binaries from `bin_dir` (e.g. a build's `$OUT/bin` or a shim dir)
    /// into a new atomic profile generation and swap `~/.graft/profile`.
    pub fn install_from_bin_dir(
        &self,
        pkg_name: &str,
        source_hash: &str,
        src_bin_dir: &Path,
    ) -> Result<(u64, Vec<String>), String> {
        self.install_from_bin_dir_with_roots(
            pkg_name,
            source_hash,
            src_bin_dir,
            InstallRoots::default(),
        )
    }

    /// Like `install_from_bin_dir`, while recording exact GC roots (`env_hash`, `build_hash`,
    /// `locked_pkg_shas`) so `graft gc` never deletes artifacts backing live profile binaries.
    pub fn install_from_bin_dir_with_roots(
        &self,
        pkg_name: &str,
        source_hash: &str,
        src_bin_dir: &Path,
        roots: InstallRoots,
    ) -> Result<(u64, Vec<String>), String> {
        let _lock = StoreLock::acquire(self.root.join(".profile.lock"))?;
        let mut manifest = self.load_current_manifest();
        let next_gen = self.next_gen_id();
        let prev_gen_dir = self
            .current_generation()
            .map(|g| self.root.join(g.to_string()));

        let new_gen_dir = self.root.join(next_gen.to_string());
        struct DirGuard(Option<PathBuf>);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        let mut gen_guard = DirGuard(Some(new_gen_dir.clone()));
        let new_bin_dir = new_gen_dir.join("bin");
        fs::create_dir_all(&new_bin_dir).map_err(|e| format!("mkdir profile bin: {}", e))?;

        // Carry forward existing symlinks from previous generation, skipping stale binaries
        // belonging to an earlier version of `pkg_name` if it is being upgraded.
        let prev_pkg_bins: BTreeSet<String> = manifest
            .installed
            .get(pkg_name)
            .map(|e| e.bins.iter().cloned().collect())
            .unwrap_or_default();
        if let Some(prev) = prev_gen_dir {
            let prev_bin = prev.join("bin");
            if let Ok(entries) = fs::read_dir(&prev_bin) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if prev_pkg_bins.contains(&fname) {
                        continue;
                    }
                    let dst = new_bin_dir.join(&fname);
                    if let Ok(target) = fs::read_link(entry.path()) {
                        let _ = symlink(target, &dst);
                    }
                }
            }
        }

        let mut installed_bins = Vec::new();
        if let Ok(entries) = fs::read_dir(src_bin_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file()
                    && !p
                        .symlink_metadata()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let dst = new_bin_dir.join(&name);
                if dst.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&dst);
                }
                let abs_src = fs::canonicalize(&p).unwrap_or(p);
                symlink(&abs_src, &dst).map_err(|e| {
                    format!("symlink {} -> {}: {}", dst.display(), abs_src.display(), e)
                })?;
                installed_bins.push(name);
            }
        }
        installed_bins.sort();

        if installed_bins.is_empty() {
            let _ = fs::remove_dir_all(&new_gen_dir);
            return Err(format!(
                "no binaries found in {} to install for '{}'",
                src_bin_dir.display(),
                pkg_name
            ));
        }

        manifest.generation = next_gen;
        manifest.installed.insert(
            pkg_name.to_string(),
            InstalledEntry {
                name: pkg_name.to_string(),
                source_hash: source_hash.to_string(),
                bins: installed_bins.clone(),
                env_hash: roots.env_hash,
                build_hash: roots.build_hash,
                extra_env_hashes: roots.extra_env_hashes,
                extra_build_hashes: roots.extra_build_hashes,
                locked_pkg_shas: roots.locked_pkg_shas,
                origin: roots.origin,
            },
        );

        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("serialize profile manifest: {}", e))?;
        fs::write(new_gen_dir.join("manifest.json"), json + "\n")
            .map_err(|e| format!("write profile manifest: {}", e))?;

        self.switch_atomic(next_gen)?;
        gen_guard.0 = None;
        Ok((next_gen, installed_bins))
    }

    /// Atomically remove an installed package from the active profile by creating a new
    /// generation without that package's binaries (previous generations remain for rollback).
    pub fn remove_package(&self, pkg_name: &str) -> Result<(u64, Vec<String>), String> {
        let _lock = StoreLock::acquire(self.root.join(".profile.lock"))?;
        let mut manifest = self.load_current_manifest();
        let Some(removed) = manifest.installed.remove(pkg_name) else {
            return Err(format!(
                "package '{}' is not installed in active profile",
                pkg_name
            ));
        };
        let removed_bins: BTreeSet<String> = removed.bins.iter().cloned().collect();
        let next_gen = self.next_gen_id();
        let prev_gen_dir = self
            .current_generation()
            .map(|g| self.root.join(g.to_string()));

        let new_gen_dir = self.root.join(next_gen.to_string());
        struct DirGuard(Option<PathBuf>);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        let mut gen_guard = DirGuard(Some(new_gen_dir.clone()));
        let new_bin_dir = new_gen_dir.join("bin");
        fs::create_dir_all(&new_bin_dir).map_err(|e| format!("mkdir profile bin: {}", e))?;

        // Keep every binary still owned by another remaining package
        let still_owned: BTreeSet<String> = manifest
            .installed
            .values()
            .flat_map(|e| e.bins.iter().cloned())
            .collect();

        if let Some(prev) = prev_gen_dir {
            let prev_bin = prev.join("bin");
            if let Ok(entries) = fs::read_dir(&prev_bin) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if removed_bins.contains(&fname) && !still_owned.contains(&fname) {
                        continue;
                    }
                    let dst = new_bin_dir.join(&fname);
                    if let Ok(target) = fs::read_link(entry.path()) {
                        let _ = symlink(target, &dst);
                    }
                }
            }
        }

        manifest.generation = next_gen;
        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("serialize profile manifest: {}", e))?;
        fs::write(new_gen_dir.join("manifest.json"), json + "\n")
            .map_err(|e| format!("write profile manifest: {}", e))?;

        self.switch_atomic(next_gen)?;
        gen_guard.0 = None;
        Ok((next_gen, removed.bins))
    }

    pub fn collect_live_roots(
        &self,
        live_pkgs: &mut BTreeSet<String>,
        live_envs: &mut BTreeSet<String>,
        live_builds: &mut BTreeSet<String>,
    ) {
        for pm in self.list_generations() {
            for entry in pm.installed.values() {
                if let Some(ref eh) = entry.env_hash {
                    live_envs.insert(eh.clone());
                } else {
                    // Legacy manifests stored env_hash directly in source_hash
                    live_envs.insert(entry.source_hash.clone());
                }
                if let Some(ref bh) = entry.build_hash {
                    live_builds.insert(bh.clone());
                }
                for eh in &entry.extra_env_hashes {
                    live_envs.insert(eh.clone());
                }
                for bh in &entry.extra_build_hashes {
                    live_builds.insert(bh.clone());
                }
                for sha in &entry.locked_pkg_shas {
                    live_pkgs.insert(sha.clone());
                }
                live_pkgs.insert(format!(
                    "self-{}",
                    &entry.source_hash[..entry.source_hash.len().min(24)]
                ));
            }
        }
    }

    /// `source_hash` of `pkg_name` in the active generation, if installed.
    pub fn installed_source_hash(&self, pkg_name: &str) -> Option<String> {
        let gen = self.current_generation()?;
        let manifest = self.load_manifest(gen).ok()?;
        manifest
            .installed
            .get(pkg_name)
            .map(|e| e.source_hash.clone())
    }

    /// Install a single executable binary directly into the CAS store and link it into the active profile.
    /// Used by `graft self-install` so `graft` can install itself!
    pub fn install_single_binary(
        &self,
        store: &Store,
        bin_name: &str,
        binary_path: &Path,
    ) -> Result<(u64, String, PathBuf), String> {
        let bytes = fs::read(binary_path)
            .map_err(|e| format!("failed reading binary {}: {}", binary_path.display(), e))?;
        let hash = sha256_hex(&bytes);
        let cas_bin_dir = store
            .root
            .join("packages")
            .join(format!("self-{}", &hash[..24]))
            .join("bin");
        fs::create_dir_all(&cas_bin_dir).map_err(|e| format!("mkdir cas self bin: {}", e))?;
        let cas_bin = cas_bin_dir.join(bin_name);
        if !cas_bin.exists() {
            fs::write(&cas_bin, &bytes).map_err(|e| format!("write cas binary: {}", e))?;
            let _ = fs::set_permissions(&cas_bin, fs::Permissions::from_mode(0o755));
        }
        let (gen, _) = self.install_from_bin_dir(bin_name, &hash, &cas_bin_dir)?;
        Ok((gen, hash, self.active_bin_dir().join(bin_name)))
    }

    pub fn list_generations(&self) -> Vec<ProfileManifest> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.root) {
            for entry in rd.flatten() {
                let mpath = entry.path().join("manifest.json");
                if let Ok(data) = fs::read_to_string(mpath) {
                    if let Ok(m) = serde_json::from_str::<ProfileManifest>(&data) {
                        out.push(m);
                    }
                }
            }
        }
        out.sort_by_key(|m| m.generation);
        out
    }

    pub fn load_manifest(&self, id: u64) -> Result<ProfileManifest, String> {
        let mpath = self.root.join(id.to_string()).join("manifest.json");
        let data = fs::read_to_string(&mpath)
            .map_err(|e| format!("failed reading profile generation #{}: {}", id, e))?;
        serde_json::from_str(&data)
            .map_err(|e| format!("failed parsing profile generation #{}: {}", id, e))
    }

    pub fn render_diff(&self, from: u64, to: u64) -> Result<String, String> {
        let a = self.load_manifest(from)?;
        let b = self.load_manifest(to)?;
        let mut out = format!(
            "Profile Generation Diff: #{} -> #{}\n",
            a.generation, b.generation
        );
        let mut changed = false;

        for (name, eb) in &b.installed {
            match a.installed.get(name) {
                None => {
                    out.push_str(&format!("  + {} (bins: {:?})\n", name, eb.bins));
                    changed = true;
                }
                Some(ea) if ea.source_hash != eb.source_hash || ea.bins != eb.bins => {
                    out.push_str(&format!(
                        "  ~ {} ({} -> {}, bins: {:?})\n",
                        name,
                        &ea.source_hash[..ea.source_hash.len().min(12)],
                        &eb.source_hash[..eb.source_hash.len().min(12)],
                        eb.bins
                    ));
                    changed = true;
                }
                _ => {}
            }
        }
        for (name, ea) in &a.installed {
            if !b.installed.contains_key(name) {
                out.push_str(&format!("  - {} (bins: {:?})\n", name, ea.bins));
                changed = true;
            }
        }
        if !changed {
            out.push_str("  (no differences)\n");
        }
        Ok(out)
    }

    pub fn rollback(&self, target: Option<u64>) -> Result<u64, String> {
        let _lock = StoreLock::acquire(self.root.join(".profile.lock"))?;
        let gens = self.list_generations();
        let cur = self.current_generation().unwrap_or(0);
        let chosen = match target {
            Some(id) => {
                if !self
                    .root
                    .join(id.to_string())
                    .join("manifest.json")
                    .exists()
                {
                    return Err(format!("profile generation #{} does not exist", id));
                }
                id
            }
            None => gens
                .iter()
                .rev()
                .find(|m| m.generation < cur)
                .map(|m| m.generation)
                .ok_or_else(|| format!("no profile generation before #{}", cur))?,
        };
        self.switch_atomic(chosen)?;
        Ok(chosen)
    }

    /// Prunes old profile generations while ALWAYS keeping the active generation plus the
    /// newest `keep` generations (so `graft gc` can reclaim space from removed/upgraded packages).
    pub fn prune_generations(&self, keep: usize, dry_run: bool) -> Result<Vec<u64>, String> {
        let _lock = if !dry_run {
            Some(StoreLock::acquire(self.root.join(".profile.lock"))?)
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
                    let dir = self.root.join(m.generation.to_string());
                    fs::remove_dir_all(&dir).map_err(|e| {
                        format!("remove profile generation #{}: {}", m.generation, e)
                    })?;
                }
                pruned.push(m.generation);
            }
        }
        Ok(pruned)
    }

    fn next_gen_id(&self) -> u64 {
        self.list_generations()
            .into_iter()
            .map(|m| m.generation)
            .max()
            .unwrap_or(0)
            + 1
    }

    fn switch_atomic(&self, gen_id: u64) -> Result<(), String> {
        let link = self.active_link();
        let tmp = self
            .root
            .parent()
            .unwrap_or(&self.root)
            .join(format!(".profile-tmp-{}", std::process::id()));
        if tmp.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&tmp);
        }
        let rel = PathBuf::from("profiles").join(gen_id.to_string());
        symlink(&rel, &tmp).map_err(|e| format!("symlink profile: {}", e))?;
        fs::rename(&tmp, &link).map_err(|e| format!("atomic profile swap: {}", e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roots_protect_installed_builds_envs_and_packages_from_gc() {
        let base = std::env::temp_dir().join(format!("graft-profile-gc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.clone()).unwrap();
        let pm = ProfileManager::open(&store).unwrap();

        // Create a live build dir, a transitive DAG input build dir, and an unreferenced stale build dir
        let live_build = store.root.join("builds/livebuild123/out/bin");
        fs::create_dir_all(&live_build).unwrap();
        fs::write(live_build.join("mytool"), "#!/bin/sh\necho ok\n").unwrap();
        let dep_build = store.root.join("builds/depbuild456/out/bin");
        fs::create_dir_all(&dep_build).unwrap();
        fs::write(dep_build.join("codegen"), "gen").unwrap();
        let stale_build = store.root.join("builds/stalebuild999/out/bin");
        fs::create_dir_all(&stale_build).unwrap();
        fs::write(stale_build.join("old"), "old").unwrap();

        pm.install_from_bin_dir_with_roots(
            "mytool",
            "ca_hash_xyz",
            &live_build,
            InstallRoots {
                env_hash: Some("tc_env_123".into()),
                build_hash: Some("livebuild123".into()),
                extra_env_hashes: vec!["dep_tc_env_456".into()],
                extra_build_hashes: vec!["depbuild456".into()],
                locked_pkg_shas: vec!["pkg_sha_abc".into()],
                origin: Some("debian:trixie:x86_64#mytool".into()),
            },
        )
        .unwrap();

        let mut live_pkgs = BTreeSet::new();
        let mut live_envs = BTreeSet::new();
        let mut live_builds = BTreeSet::new();
        pm.collect_live_roots(&mut live_pkgs, &mut live_envs, &mut live_builds);
        assert!(live_envs.contains("dep_tc_env_456"));

        let rep = store
            .gc(&live_pkgs, &live_envs, &live_builds, false)
            .unwrap();
        assert_eq!(rep.removed_builds, 1);
        assert!(store
            .root
            .join("builds/livebuild123/out/bin/mytool")
            .exists());
        assert!(store
            .root
            .join("builds/depbuild456/out/bin/codegen")
            .exists());
        assert!(!store.root.join("builds/stalebuild999").exists());

        // Remove package atomically and verify diff + rollback restores it
        let (gen_rm, removed_bins) = pm.remove_package("mytool").unwrap();
        assert_eq!(gen_rm, 2);
        assert_eq!(removed_bins, vec!["mytool"]);
        assert!(!pm.active_bin_dir().join("mytool").exists());

        let diff = pm.render_diff(1, 2).unwrap();
        assert!(diff.contains("- mytool"), "{}", diff);

        let rolled = pm.rollback(None).unwrap();
        assert_eq!(rolled, 1);
        assert!(pm.active_bin_dir().join("mytool").exists());

        // Switch back to gen #2 (where mytool was removed), prune keeping 1 -> gen #1 pruned,
        // and now GC reclaims `livebuild123` + `depbuild456` cleanly!
        assert_eq!(pm.rollback(Some(2)).unwrap(), 2);
        let pruned = pm.prune_generations(1, false).unwrap();
        assert_eq!(pruned, vec![1]);
        let mut live_pkgs2 = BTreeSet::new();
        let mut live_envs2 = BTreeSet::new();
        let mut live_builds2 = BTreeSet::new();
        pm.collect_live_roots(&mut live_pkgs2, &mut live_envs2, &mut live_builds2);
        let rep2 = store
            .gc(&live_pkgs2, &live_envs2, &live_builds2, false)
            .unwrap();
        assert_eq!(rep2.removed_builds, 2);
        assert!(!store.root.join("builds/livebuild123").exists());
        assert!(!store.root.join("builds/depbuild456").exists());

        // Verify StoreLock reclaims stale PID locks and serializes concurrent installs
        let lock_file = pm.root.join(".profile.lock");
        fs::write(&lock_file, "99999999\n").unwrap(); // non-existent PID
        let bin_a = base.join("bin_a");
        let bin_b = base.join("bin_b");
        fs::create_dir_all(&bin_a).unwrap();
        fs::create_dir_all(&bin_b).unwrap();
        fs::write(bin_a.join("tool-a"), "#!/bin/sh\necho a\n").unwrap();
        fs::write(bin_b.join("tool-b"), "#!/bin/sh\necho b\n").unwrap();
        std::thread::scope(|s| {
            let pm1 = &pm;
            let pm2 = &pm;
            let ba = &bin_a;
            let bb = &bin_b;
            let h1 = s.spawn(move || pm1.install_from_bin_dir("pkg-a", "hash-a", ba).unwrap());
            let h2 = s.spawn(move || pm2.install_from_bin_dir("pkg-b", "hash-b", bb).unwrap());
            h1.join().unwrap();
            h2.join().unwrap();
        });
        let final_m = pm.load_current_manifest();
        assert!(final_m.installed.contains_key("pkg-a"));
        assert!(final_m.installed.contains_key("pkg-b"));
        assert!(pm.active_bin_dir().join("tool-a").exists());
        assert!(pm.active_bin_dir().join("tool-b").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
