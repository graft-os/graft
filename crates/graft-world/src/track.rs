//! Tracked dotfiles: settings you care about, kept in a directory you can put under git.
//!
//! `graft home track ~/.config/nvim` moves the real directory to
//! `~/.config/graft/dotfiles/.config/nvim` (next to `world.graft`) and leaves a symlink in its
//! place, the way GNU Stow does. Programs keep reading and writing their settings as before, and
//! every change shows up in the repository right away; nothing has to be re-applied, unlike the
//! read-only files of `home { files }` and `graft home switch`.
//!
//! Some programs save a file by writing a new one and renaming it over the old, which replaces the
//! symlink with a regular file. Such an entry is *drifted*: `graft home sync` takes the new
//! content back into the repository and restores the link.

use super::trash::Trash;
use super::{contract_home, expand_home, home_dir, world_path};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// Where tracked dotfiles live: `dotfiles/` beside the world file.
pub fn repo_dir() -> PathBuf {
    world_path()
        .parent()
        .map(|p| p.join("dotfiles"))
        .unwrap_or_else(|| home_dir().join(".config/graft/dotfiles"))
}

/// `~/.config/nvim` -> `<repo>/.config/nvim`.
pub fn repo_path_for(path: &Path) -> Result<PathBuf, String> {
    let rel = path
        .strip_prefix(home_dir())
        .map_err(|_| format!("{} is not inside $HOME", path.display()))?;
    if rel.as_os_str().is_empty() {
        return Err("cannot track $HOME itself".into());
    }
    Ok(repo_dir().join(rel))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The home path is a symlink to the repository copy.
    Linked,
    /// A regular file or directory sits at the home path (a program replaced the link, or the
    /// repository came from another machine).
    Drifted,
    /// Nothing at the home path; the repository copy exists.
    Unlinked,
    /// The repository copy is gone.
    Lost,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Linked => "linked",
            State::Drifted => "drifted",
            State::Unlinked => "not linked",
            State::Lost => "missing from the repository",
        }
    }
}

pub fn state(path: &Path) -> State {
    let Ok(repo) = repo_path_for(path) else {
        return State::Lost;
    };
    let repo_exists = repo.symlink_metadata().is_ok();
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            if fs::read_link(path).ok().as_deref() == Some(repo.as_path()) && repo_exists {
                State::Linked
            } else if repo_exists {
                State::Drifted
            } else {
                State::Lost
            }
        }
        Ok(_) if repo_exists => State::Drifted,
        Ok(_) => State::Lost,
        Err(_) if repo_exists => State::Unlinked,
        Err(_) => State::Lost,
    }
}

/// Names that usually hold credentials, which should not end up in a git repository.
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_lowercase();
    (n.starts_with("id_") && !n.ends_with(".pub"))
        || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".gpg", ".asc"]
            .iter()
            .any(|s| n.ends_with(s))
        || ["secret", "token", "credential", "password", "passwd"]
            .iter()
            .any(|s| n.contains(s))
        || [
            "auth.json",
            ".netrc",
            ".git-credentials",
            "hosts.yml",
            ".pgpass",
            ".gnupg",
            ".ssh",
            "private-keys-v1.d",
            "cookies",
            "cookies.sqlite",
            "login data",
        ]
        .contains(&n.as_str())
}

/// Files under `path` that look like credentials (up to `limit` of them).
pub fn find_secrets(path: &Path, limit: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0usize;
    while let Some(p) = stack.pop() {
        seen += 1;
        if out.len() >= limit || seen > 20_000 {
            break;
        }
        if p.file_name()
            .is_some_and(|n| looks_secret(&n.to_string_lossy()))
        {
            out.push(p.clone());
            continue;
        }
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            if let Ok(rd) = fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
    out
}

/// Renames, falling back to copy-and-delete across filesystems.
pub fn move_path(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(18) => {
            copy_tree(src, dst)?;
            remove_tree(src)
        }
        Err(e) => Err(format!(
            "move {} -> {}: {}",
            src.display(),
            dst.display(),
            e
        )),
    }
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("{}: {}", src.display(), e))?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src).map_err(|e| e.to_string())?;
        symlink(target, dst).map_err(|e| format!("symlink {}: {}", dst.display(), e))
    } else if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
        for e in fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
            copy_tree(&e.path(), &dst.join(e.file_name()))?;
        }
        fs::set_permissions(dst, meta.permissions()).map_err(|e| e.to_string())
    } else {
        fs::copy(src, dst).map_err(|e| format!("copy {}: {}", src.display(), e))?;
        Ok(())
    }
}

fn remove_tree(p: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
    let r = if meta.is_dir() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    r.map_err(|e| format!("delete {}: {}", p.display(), e))
}

fn link(path: &Path, repo: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    symlink(repo, path).map_err(|e| format!("symlink {}: {}", path.display(), e))
}

/// What `track` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Tracked {
    /// Moved into the repository and linked.
    New,
    /// It was already linked.
    AlreadyLinked,
    /// The home copy replaced the repository copy (which went to the trash), and was linked.
    Absorbed { old_batch: String },
    /// Nothing was at the home path; linked to the existing repository copy.
    Relinked,
}

/// Moves `path` into the repository and leaves a symlink behind. When the repository already has
/// a copy and `path` is a regular file or directory, the home copy wins and the old repository
/// copy goes to `trash`.
pub fn track(path: &Path, trash: &Trash) -> Result<Tracked, String> {
    let repo = repo_path_for(path)?;
    match state(path) {
        State::Linked => Ok(Tracked::AlreadyLinked),
        State::Unlinked => {
            link(path, &repo)?;
            Ok(Tracked::Relinked)
        }
        State::Drifted => {
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "{} is a symlink to {}; remove it or point it at {} first",
                    contract_home(path),
                    fs::read_link(path)
                        .map(|t| t.display().to_string())
                        .unwrap_or_default(),
                    repo.display()
                ));
            }
            let batch = trash.put(
                std::slice::from_ref(&repo),
                &format!(
                    "graft home track {} (old repository copy)",
                    contract_home(path)
                ),
            )?;
            move_path(path, &repo)?;
            link(path, &repo)?;
            Ok(Tracked::Absorbed {
                old_batch: batch.id,
            })
        }
        State::Lost => {
            let meta = fs::symlink_metadata(path)
                .map_err(|_| format!("{} does not exist", contract_home(path)))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is already a symlink (to {}); track its target instead",
                    contract_home(path),
                    fs::read_link(path)
                        .map(|t| t.display().to_string())
                        .unwrap_or_default()
                ));
            }
            move_path(path, &repo)?;
            if let Err(e) = link(path, &repo) {
                let _ = move_path(&repo, path);
                return Err(e);
            }
            Ok(Tracked::New)
        }
    }
}

/// Puts the repository copy back at `path` (replacing the link).
pub fn untrack(path: &Path) -> Result<(), String> {
    let repo = repo_path_for(path)?;
    match state(path) {
        State::Linked => {
            fs::remove_file(path).map_err(|e| format!("unlink {}: {}", path.display(), e))?;
            move_path(&repo, path)
        }
        State::Unlinked => move_path(&repo, path),
        // The home copy is the live one: the repository copy is left for the caller to trash.
        State::Drifted | State::Lost => Ok(()),
    }
}

/// Whether a path may be tracked at all.
pub fn check_trackable(path: &Path, protected: impl Fn(&Path) -> bool) -> Result<(), String> {
    let home = home_dir();
    if !path.starts_with(&home) || path == home {
        return Err(format!("{} is not inside $HOME", path.display()));
    }
    if protected(path) {
        return Err(format!(
            "{} is a shared directory; track the entries inside it instead",
            contract_home(path)
        ));
    }
    let repo = repo_dir();
    let wdir = world_path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    if path.starts_with(&repo)
        || repo.starts_with(path)
        || wdir.starts_with(path)
        || path.starts_with(&wdir)
    {
        return Err(format!(
            "{} holds graft's own record and dotfiles repository",
            contract_home(path)
        ));
    }
    let store = graft_core::store::Store::default_root();
    if path.starts_with(&store) || store.starts_with(path) {
        return Err(format!("{} holds the graft store", contract_home(path)));
    }
    Ok(())
}

/// Expands the record's `dotfiles` list.
pub fn tracked_paths(list: &[String]) -> Vec<PathBuf> {
    list.iter().map(|p| expand_home(p)).collect()
}

/// Newest modification time anywhere under `p` (seconds since the epoch).
pub fn newest_mtime(p: &Path) -> i64 {
    let mut newest = 0i64;
    let mut stack = vec![p.to_path_buf()];
    let mut seen = 0usize;
    while let Some(x) = stack.pop() {
        seen += 1;
        if seen > 50_000 {
            break;
        }
        let Ok(m) = fs::symlink_metadata(&x) else {
            continue;
        };
        if let Ok(t) = m.modified() {
            if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
                newest = newest.max(d.as_secs() as i64);
            }
        }
        if m.is_dir() {
            if let Ok(rd) = fs::read_dir(&x) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
    newest
}

/// For `graft apply`: the repository copy wins over a drifted home copy, which goes to `trash`.
pub fn link_from_repo(path: &Path, trash: &Trash, reason: &str) -> Result<(), String> {
    let repo = repo_path_for(path)?;
    if fs::symlink_metadata(path).is_ok() {
        trash.put(&[path.to_path_buf()], reason)?;
    }
    link(path, &repo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names() {
        for s in [
            "id_ed25519",
            "id_rsa",
            "server.pem",
            "hosts.yml",
            "auth.json",
            ".netrc",
            "api_token",
            ".ssh",
        ] {
            assert!(looks_secret(s), "{}", s);
        }
        for s in [
            "id_ed25519.pub",
            "init.lua",
            "kwinrc",
            "config.toml",
            "keybindings.json",
        ] {
            assert!(!looks_secret(s), "{}", s);
        }
    }
}
