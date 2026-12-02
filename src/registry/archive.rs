//! Direct remote binary archives (`archive { ... }` and `github { ... }`).
//!
//! Handles OpenPGP signature verification (`gpgv` over detached `.sig`/`.asc` files, reusing
//! Graft's existing `dearmor_keyring` helper) and per-URL signature policies so `--locked`
//! lockfile replays on a fresh store still enforce the key pinned in the recipe.

use crate::registry::debian::dearmor_keyring;
use crate::registry::http_get_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Recorded signature requirement for a remote archive URL.
#[derive(Debug, Clone)]
pub struct ArchiveSignaturePolicy {
    pub key_path: PathBuf,
    pub sig_url: String,
}

static ARCHIVE_SIG_POLICIES: Mutex<BTreeMap<String, ArchiveSignaturePolicy>> =
    Mutex::new(BTreeMap::new());

/// Registers an explicit OpenPGP signature policy for `url` so lockfile replay (`ensure_locked_package`)
/// enforces the recipe's pinned `key` even when resolving strictly from `graft.lock`.
pub fn register_archive_signature_policy(url: &str, key_path: &Path, sig_url: &str) {
    let mut map = ARCHIVE_SIG_POLICIES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.insert(
        url.to_string(),
        ArchiveSignaturePolicy {
            key_path: key_path.to_path_buf(),
            sig_url: sig_url.to_string(),
        },
    );
}

/// Looks up a previously registered signature policy for `url`.
pub fn lookup_archive_signature_policy(url: &str) -> Option<ArchiveSignaturePolicy> {
    let map = ARCHIVE_SIG_POLICIES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.get(url).cloned()
}

/// Verifies a detached OpenPGP signature (`sig_url`) over an already-downloaded archive file
/// `archive_path` on disk using `gpgv` and the pinned public key `key_path` (`.asc` armored or
/// `.gpg` binary).
///
/// The archive is passed directly to `gpgv` by path so multi-gigabyte archives are streamed by
/// `gpgv` from disk and never buffered in memory.
pub fn verify_archive_signature(
    name: &str,
    url: &str,
    sig_url: &str,
    key_path: &Path,
    archive_path: &Path,
    cache_dir: &Path,
) -> Result<(), String> {
    let gpgv = crate::runtime::find_host_binary("gpgv");
    if !(gpgv.is_absolute() && gpgv.exists()) {
        return Err(format!(
            "archive '{}' sets `key` ({}) but `gpgv` is not installed on the host",
            name,
            key_path.display()
        ));
    }
    if !key_path.exists() {
        return Err(format!(
            "archive '{}' signing key not found: {}",
            name,
            key_path.display()
        ));
    }

    let sig_bytes = http_get_bytes(sig_url).map_err(|e| {
        format!(
            "failed fetching detached signature for archive '{}' ({}): {}",
            name, sig_url, e
        )
    })?;
    if sig_bytes.is_empty() {
        return Err(format!(
            "detached signature for archive '{}' ({}) is empty",
            name, sig_url
        ));
    }

    let keyring_cache_anchor = cache_dir.join("archive-sig-anchor");
    let keyring = dearmor_keyring(key_path, &keyring_cache_anchor)?;

    let sig_tmp = archive_path.with_extension("sig-unverified");
    fs::write(&sig_tmp, &sig_bytes)
        .map_err(|e| format!("failed staging signature {}: {}", sig_tmp.display(), e))?;

    let status = std::process::Command::new(&gpgv)
        .arg("--keyring")
        .arg(&keyring)
        .arg(&sig_tmp)
        .arg(archive_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    let _ = fs::remove_file(&sig_tmp);

    match status {
        Ok(s) if s.success() => {
            eprintln!(
                "  [ok] archive '{}' signature verified with {}",
                name,
                key_path.display()
            );
            Ok(())
        }
        Ok(_) => Err(format!(
            "OpenPGP signature verification FAILED for archive '{}' ({}) using key {}",
            name,
            url,
            key_path.display()
        )),
        Err(e) => Err(format!("failed running gpgv for archive '{}': {}", name, e)),
    }
}

/// Derives a safe package name from an archive URL when the user omits `name`.
pub fn derive_archive_name(url: &str) -> String {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let file = without_query.rsplit('/').next().unwrap_or("archive");
    let mut stem = file;
    for suffix in [
        ".tar.zst", ".tar.xz", ".tar.gz", ".tgz", ".txz", ".tzst", ".tar",
    ] {
        if let Some(s) = stem.strip_suffix(suffix) {
            stem = s;
            break;
        }
    }
    let clean: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "archive".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_archive_name_strips_extensions_and_sanitizes() {
        assert_eq!(
            derive_archive_name("https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.3/LLVM-23.1.3-Linux-X64.tar.zst"),
            "LLVM-23.1.3-Linux-X64"
        );
        assert_eq!(
            derive_archive_name("file:///tmp/my-tool-1.0.tar.gz?foo=1#bar"),
            "my-tool-1.0"
        );
        assert_eq!(derive_archive_name("https://example.com/tool.tgz"), "tool");
    }
}
