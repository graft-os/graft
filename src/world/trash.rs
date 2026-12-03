//! graft's own trash for files it removes from `$HOME` (`graft home clean`, `graft remove
//! --purge`): everything is moved, never deleted, into `<store>/trash/<id>/` and can be put back
//! with `graft home restore` until `graft home empty-trash`.

use super::{contract_home, dotfiles};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Batch {
    pub id: String,
    /// Seconds since the epoch.
    pub created: i64,
    /// What moved the files here (`graft home clean`, `graft remove claude --purge`).
    pub reason: String,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub original: PathBuf,
    /// Name under the batch's `items/` directory.
    pub stored: String,
    pub size: u64,
}

pub struct Trash {
    pub root: PathBuf,
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub restored: Vec<PathBuf>,
    /// Originals that exist again; left in the trash.
    pub skipped: Vec<PathBuf>,
}

impl Trash {
    pub fn open(store_root: &Path) -> Trash {
        Trash {
            root: store_root.join("trash"),
        }
    }

    fn batch_dir(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    /// Moves `paths` into a new batch. Nothing is moved if any path fails to move (already-moved
    /// ones are put back).
    pub fn put(&self, paths: &[PathBuf], reason: &str) -> Result<Batch, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let offset = dotfiles::local_utc_offset();
        let stamp = dotfiles::format_datetime(now, offset)
            .replace(['-', ':'], "")
            .replace(' ', "-");
        let mut id = stamp.clone();
        let mut n = 1;
        while self.batch_dir(&id).exists() {
            n += 1;
            id = format!("{}-{}", stamp, n);
        }
        let dir = self.batch_dir(&id);
        let items_dir = dir.join("items");
        fs::create_dir_all(&items_dir)
            .map_err(|e| format!("mkdir {}: {}", items_dir.display(), e))?;

        let mut batch = Batch {
            id: id.clone(),
            created: now,
            reason: reason.to_string(),
            items: Vec::new(),
        };
        for (i, p) in paths.iter().enumerate() {
            let stored = format!(
                "{}-{}",
                i,
                p.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default()
            );
            let size = dotfiles::disk_usage(p);
            if let Err(e) = fs::rename(p, items_dir.join(&stored)) {
                for it in batch.items.iter().rev() {
                    let _ = fs::rename(items_dir.join(&it.stored), &it.original);
                }
                let _ = fs::remove_dir_all(&dir);
                let hint = if e.raw_os_error() == Some(18) {
                    " (it is on another filesystem than the graft store; set GRAFT_STORE to one on the same filesystem)"
                } else {
                    ""
                };
                return Err(format!(
                    "could not move {} to the trash: {}{}",
                    p.display(),
                    e,
                    hint
                ));
            }
            batch.items.push(Item {
                original: p.clone(),
                stored,
                size,
            });
        }
        self.write_manifest(&batch)?;
        Ok(batch)
    }

    fn write_manifest(&self, batch: &Batch) -> Result<(), String> {
        let path = self.batch_dir(&batch.id).join("manifest.json");
        let json = serde_json::to_string_pretty(batch).map_err(|e| e.to_string())?;
        fs::write(&path, json + "\n").map_err(|e| format!("write {}: {}", path.display(), e))
    }

    /// Batches, oldest first.
    pub fn list(&self) -> Vec<Batch> {
        let mut out: Vec<Batch> = fs::read_dir(&self.root)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| fs::read_to_string(e.path().join("manifest.json")).ok())
                    .filter_map(|s| serde_json::from_str::<Batch>(&s).ok())
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        out
    }

    pub fn find(&self, id: &str) -> Result<Batch, String> {
        let batches = self.list();
        let found = if id == "latest" {
            batches.last().cloned()
        } else {
            batches.into_iter().find(|b| b.id == id)
        };
        found.ok_or_else(|| {
            if id == "latest" {
                "the trash is empty".to_string()
            } else {
                format!("no trash batch '{}' (see `graft home trash`)", id)
            }
        })
    }

    /// Moves a batch's items back. Items whose original path exists again stay in the trash.
    pub fn restore(&self, id: &str) -> Result<RestoreReport, String> {
        let mut batch = self.find(id)?;
        let items_dir = self.batch_dir(&batch.id).join("items");
        let mut report = RestoreReport::default();
        let mut left = Vec::new();
        for it in batch.items.drain(..) {
            if it.original.symlink_metadata().is_ok() {
                report.skipped.push(it.original.clone());
                left.push(it);
                continue;
            }
            if let Some(parent) = it.original.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
            fs::rename(items_dir.join(&it.stored), &it.original)
                .map_err(|e| format!("could not restore {}: {}", contract_home(&it.original), e))?;
            report.restored.push(it.original);
        }
        if left.is_empty() {
            let _ = fs::remove_dir_all(self.batch_dir(&batch.id));
        } else {
            batch.items = left;
            self.write_manifest(&batch)?;
        }
        Ok(report)
    }

    /// Permanently deletes batches older than `older_than_secs` (all when `None`).
    pub fn empty(&self, older_than_secs: Option<i64>) -> Result<(usize, u64), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (mut n, mut bytes) = (0, 0);
        for b in self.list() {
            if older_than_secs.is_some_and(|age| now - b.created < age) {
                continue;
            }
            let dir = self.batch_dir(&b.id);
            make_writable(&dir);
            fs::remove_dir_all(&dir).map_err(|e| format!("delete {}: {}", dir.display(), e))?;
            n += 1;
            bytes += b.items.iter().map(|i| i.size).sum::<u64>();
        }
        Ok((n, bytes))
    }
}

/// Adds owner write permission to every directory under `p`, so read-only trees (Go's module
/// cache, for one) can be deleted.
fn make_writable(p: &Path) {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return;
    };
    if meta.is_dir() {
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                make_writable(&e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("graft-trash-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn put_restore_and_empty() {
        let base = tmp("cycle");
        let trash = Trash::open(&base.join("store"));
        let a = base.join("home/.foo");
        let b = base.join("home/.config/bar");
        fs::create_dir_all(b.join("sub")).unwrap();
        fs::write(&a, "x").unwrap();
        fs::write(b.join("sub/f"), "y").unwrap();

        let batch = trash.put(&[a.clone(), b.clone()], "test").unwrap();
        assert!(!a.exists() && !b.exists());
        assert_eq!(trash.list().len(), 1);

        // `a` comes back meanwhile: it stays in the trash, `b` is restored.
        fs::write(&a, "new").unwrap();
        let r = trash.restore(&batch.id).unwrap();
        assert_eq!(r.restored, vec![b.clone()]);
        assert_eq!(r.skipped, vec![a.clone()]);
        assert_eq!(fs::read_to_string(b.join("sub/f")).unwrap(), "y");
        assert_eq!(fs::read_to_string(&a).unwrap(), "new");
        assert_eq!(trash.find("latest").unwrap().items.len(), 1);

        // Read-only directories are still deleted.
        let c = base.join("home/ro");
        fs::create_dir_all(c.join("d")).unwrap();
        fs::write(c.join("d/f"), "z").unwrap();
        fs::set_permissions(c.join("d"), fs::Permissions::from_mode(0o555)).unwrap();
        trash.put(std::slice::from_ref(&c), "ro").unwrap();
        assert_eq!(
            trash.empty(Some(3600)).unwrap().0,
            0,
            "nothing is an hour old"
        );
        assert_eq!(trash.empty(None).unwrap().0, 2);
        assert!(trash.list().is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_put_moves_nothing() {
        let base = tmp("fail");
        let trash = Trash::open(&base.join("store"));
        let a = base.join("a");
        fs::write(&a, "x").unwrap();
        let missing = base.join("missing");
        assert!(trash.put(&[a.clone(), missing], "t").is_err());
        assert!(a.exists(), "the first item was put back");
        assert!(trash.list().is_empty());
        let _ = fs::remove_dir_all(&base);
    }
}
