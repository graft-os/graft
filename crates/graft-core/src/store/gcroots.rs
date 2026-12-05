//! Project GC roots: what `graft gc` must keep for the projects on this machine.
//!
//! A project command (`develop`, `build`, `task`, `run`, `env`, `lock`) names its project with
//! [`set_project`]. Every env it materializes and every build it runs or reuses is then noted in
//! `<store>/gcroots/<id>.json`, together with a digest of the project's `graft.lock` at that
//! moment. `graft gc` keeps, for each project whose recipe still exists, every package its
//! lockfile pins and the envs and builds noted under the lockfile it has now; whatever was
//! used under an older lockfile can go, and so can the root of a deleted project.

use super::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The recipe and lockfile of the project this process works on, if any.
static PROJECT: Mutex<Option<(PathBuf, PathBuf)>> = Mutex::new(None);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Root {
    recipe: PathBuf,
    lock: PathBuf,
    /// Env hash -> digest of the lockfile it was used with.
    #[serde(default)]
    envs: BTreeMap<String, String>,
    /// Build input hash -> digest of the lockfile it was used with.
    #[serde(default)]
    builds: BTreeMap<String, String>,
}

/// What a project root keeps alive.
#[derive(Debug, Default)]
pub struct Live {
    pub packages: BTreeSet<String>,
    pub envs: BTreeSet<String>,
    pub builds: BTreeSet<String>,
}

/// Names the project (its recipe and lockfile) whose envs and builds this process notes.
pub fn set_project(recipe: &Path, lock: &Path) {
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    *PROJECT.lock().unwrap() = Some((abs(recipe), abs(lock)));
}

/// Notes that the current project used env `hash`.
pub fn note_env(store_root: &Path, hash: &str) {
    note(store_root, |r| &mut r.envs, hash);
}

/// Notes that the current project used build `input_hash`.
pub fn note_build(store_root: &Path, input_hash: &str) {
    note(store_root, |r| &mut r.builds, input_hash);
}

fn note(store_root: &Path, field: fn(&mut Root) -> &mut BTreeMap<String, String>, hash: &str) {
    let Some((recipe, lock)) = PROJECT.lock().unwrap().clone() else {
        return;
    };
    let digest = lock_digest(&lock);
    let path = root_path(store_root, &lock);
    // One process at a time per store, so concurrent graft runs do not drop each other's notes.
    let Ok(_guard) = super::StoreLock::acquire(store_root.join(".gcroots.lock")) else {
        return;
    };
    let mut root: Root = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if field(&mut root).get(hash) == Some(&digest) && root.recipe == recipe {
        return;
    }
    root.recipe = recipe;
    root.lock = lock;
    field(&mut root).insert(hash.to_string(), digest.clone());
    // Entries from older lockfiles are dead already; drop them as we go.
    root.envs.retain(|_, d| *d == digest);
    root.builds.retain(|_, d| *d == digest);
    if let Ok(bytes) = serde_json::to_vec_pretty(&root) {
        let _ = fs::create_dir_all(store_root.join("gcroots"));
        let _ = crate::registry::write_cache_atomic(&path, &bytes);
    }
}

/// Everything the project roots under `store_root` keep alive. Roots of projects whose recipe
/// is gone are deleted unless `dry_run`.
pub fn collect(store_root: &Path, dry_run: bool) -> Live {
    let mut live = Live::default();
    let Ok(rd) = fs::read_dir(store_root.join("gcroots")) else {
        return live;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(root) = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Root>(&b).ok())
        else {
            continue;
        };
        if !root.recipe.exists() {
            if !dry_run {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if let Ok(lf) = super::lockfile::Lockfile::load(&root.lock) {
            // Another architecture's packages are never used here (`graft lock` no longer
            // unpacks them, but older versions did).
            let here = std::env::consts::ARCH;
            for env in lf
                .all_environments()
                .into_values()
                .filter(|e| e.arch == here)
            {
                live.packages
                    .extend(env.packages.iter().map(|p| p.sha256.clone()));
            }
        }
        let digest = lock_digest(&root.lock);
        live.envs.extend(
            root.envs
                .into_iter()
                .filter(|(_, d)| *d == digest)
                .map(|(h, _)| h),
        );
        live.builds.extend(
            root.builds
                .into_iter()
                .filter(|(_, d)| *d == digest)
                .map(|(h, _)| h),
        );
    }
    live
}

/// The lockfile's content digest, or empty when the project has none.
fn lock_digest(lock: &Path) -> String {
    fs::read(lock).map(|b| sha256_hex(&b)).unwrap_or_default()
}

fn root_path(store_root: &Path, lock: &Path) -> PathBuf {
    let id = sha256_hex(lock.as_os_str().as_encoded_bytes());
    store_root
        .join("gcroots")
        .join(format!("{}.json", &id[..16]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_keep_what_the_current_lockfile_used() {
        let base = std::env::temp_dir().join(format!("graft-gcroots-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = base.join("store");
        let proj = base.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&store).unwrap();
        let recipe = proj.join("graft.graft");
        let lock = proj.join("graft.lock");
        fs::write(&recipe, "let x = 1\n").unwrap();
        fs::write(&lock, r#"{"version":1,"environments":{}}"#).unwrap();

        set_project(&recipe, &lock);
        note_env(&store, "env-old");
        note_build(&store, "build-old");
        let live = collect(&store, true);
        assert!(live.envs.contains("env-old") && live.builds.contains("build-old"));

        // A new lockfile: what was used under the old one is no longer live.
        fs::write(&lock, r#"{"version":1,"environments":{},"targets":{}}"#).unwrap();
        let live = collect(&store, true);
        assert!(live.envs.is_empty() && live.builds.is_empty());
        note_env(&store, "env-new");
        let live = collect(&store, true);
        assert_eq!(live.envs.into_iter().collect::<Vec<_>>(), ["env-new"]);

        // The project is deleted: its root goes too.
        fs::remove_file(&recipe).unwrap();
        assert!(collect(&store, false).envs.is_empty());
        assert_eq!(fs::read_dir(store.join("gcroots")).unwrap().count(), 0);

        *PROJECT.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&base);
    }
}
