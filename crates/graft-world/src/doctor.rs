//! `graft doctor` checks for the world record, tracked dotfiles, the trash, and the npm shim.

use super::node::WorldDirs;
use super::trash::Trash;
use super::{contract_home, dotfiles, track, world_path};
use graft_core::profile::ProfileManager;
use graft_core::store::Store;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

fn check(name: &'static str, ok: bool, detail: String) -> Check {
    Check { name, ok, detail }
}

/// The first `name` on `path` (a `PATH`-style list).
fn first_on_path(name: &str, path: &str) -> Option<std::path::PathBuf> {
    std::env::split_paths(path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

pub fn run(store: &Store, profile: &ProfileManager) -> Vec<Check> {
    let mut out = Vec::new();

    let wpath = world_path();
    let record = match super::load(&wpath) {
        Ok(r) => {
            let detail = if wpath.exists() {
                format!(
                    "{} ({} npm, {} apt, {} dnf, {} cargo, {} install, {} tools, {} dotfiles)",
                    contract_home(&wpath),
                    r.npm.len(),
                    r.apt.len(),
                    r.dnf.len(),
                    r.cargo.len(),
                    r.install.len(),
                    r.vendor.len(),
                    r.dotfiles.len()
                )
            } else {
                format!(
                    "{} not created yet (`graft adopt --all` starts it)",
                    contract_home(&wpath)
                )
            };
            out.push(check("world record", true, detail));
            r
        }
        Err(e) => {
            let first = e.lines().next().unwrap_or("").to_string();
            out.push(check(
                "world record",
                false,
                format!("{} does not parse: {}", contract_home(&wpath), first),
            ));
            return out;
        }
    };

    // The graft-managed npm must come first, or `npm install -g` bypasses the record.
    if let Ok(dirs) = WorldDirs::open(store) {
        if dirs.load_state().node.is_some() {
            let path = std::env::var("PATH").unwrap_or_default();
            let bin = profile.active_bin_dir();
            match first_on_path("npm", &path) {
                Some(p) if p.parent() == Some(bin.as_path()) => {
                    out.push(check("npm shim", true, "graft's npm comes first on PATH".into()))
                }
                Some(p) => out.push(check(
                    "npm shim",
                    false,
                    format!(
                        "{} comes before graft's npm on PATH, so its `npm install -g` is not recorded; put {} earlier",
                        p.display(),
                        bin.display()
                    ),
                )),
                None => out.push(check(
                    "npm shim",
                    false,
                    format!("no npm on PATH; add {}", bin.display()),
                )),
            }
        }
    }

    if !record.dotfiles.is_empty() {
        let paths = track::tracked_paths(&record.dotfiles);
        let off: Vec<String> = paths
            .iter()
            .filter(|p| track::state(p) != track::State::Linked)
            .map(|p| contract_home(p))
            .collect();
        out.push(if off.is_empty() {
            check(
                "dotfiles",
                true,
                format!("{} tracked, all linked", paths.len()),
            )
        } else {
            check(
                "dotfiles",
                false,
                format!("not linked: {} (run `graft home sync`)", off.join(", ")),
            )
        });
        let repo_git = track::repo_dir()
            .parent()
            .is_some_and(|d| Path::new(d).join(".git").exists());
        if !repo_git {
            out.push(check(
                "dotfiles repo",
                false,
                format!(
                    "{} is not a git repository (`git -C {} init`)",
                    contract_home(track::repo_dir().parent().unwrap_or(Path::new("."))),
                    contract_home(track::repo_dir().parent().unwrap_or(Path::new(".")))
                ),
            ));
        }
    }

    let trash = Trash::open(&store.root);
    let batches = trash.list();
    if !batches.is_empty() {
        let bytes: u64 = batches.iter().flat_map(|b| &b.items).map(|i| i.size).sum();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let oldest_days = (now - batches[0].created) / 86400;
        let big = bytes > 1 << 30 || oldest_days > 30;
        out.push(check(
            "trash",
            !big,
            format!(
                "{} batch(es), {}, oldest {} day(s){}",
                batches.len(),
                dotfiles::human_size(bytes),
                oldest_days,
                if big {
                    " (`graft home empty-trash --older-than 30` frees space)"
                } else {
                    ""
                }
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_on_path_picks_the_earliest() {
        let base = std::env::temp_dir().join(format!("graft-doctor-{}", std::process::id()));
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("npm"), "").unwrap();
        let path = format!("{}:{}", a.display(), b.display());
        assert_eq!(first_on_path("npm", &path), Some(b.join("npm")));
        std::fs::write(a.join("npm"), "").unwrap();
        assert_eq!(first_on_path("npm", &path), Some(a.join("npm")));
        assert_eq!(first_on_path("nope", &path), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}
