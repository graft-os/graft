use crate::store::{sha256_hex, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
        let mut manifest = self.load_current_manifest();
        let next_gen = self.next_gen_id();
        let prev_gen_dir = self
            .current_generation()
            .map(|g| self.root.join(g.to_string()));

        let new_gen_dir = self.root.join(next_gen.to_string());
        let new_bin_dir = new_gen_dir.join("bin");
        fs::create_dir_all(&new_bin_dir).map_err(|e| format!("mkdir profile bin: {}", e))?;

        // Carry forward existing symlinks from previous generation
        if let Some(prev) = prev_gen_dir {
            let prev_bin = prev.join("bin");
            if let Ok(entries) = fs::read_dir(&prev_bin) {
                for entry in entries.flatten() {
                    let dst = new_bin_dir.join(entry.file_name());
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
                if !p.is_file() && !p.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let dst = new_bin_dir.join(&name);
                if dst.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&dst);
                }
                let abs_src = fs::canonicalize(&p).unwrap_or(p);
                symlink(&abs_src, &dst)
                    .map_err(|e| format!("symlink {} -> {}: {}", dst.display(), abs_src.display(), e))?;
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
            },
        );

        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("serialize profile manifest: {}", e))?;
        fs::write(new_gen_dir.join("manifest.json"), json + "\n")
            .map_err(|e| format!("write profile manifest: {}", e))?;

        self.switch_atomic(next_gen)?;
        Ok((next_gen, installed_bins))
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

    pub fn rollback(&self, target: Option<u64>) -> Result<u64, String> {
        let gens = self.list_generations();
        let cur = self.current_generation().unwrap_or(0);
        let chosen = match target {
            Some(id) => {
                if !self.root.join(id.to_string()).join("manifest.json").exists() {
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
