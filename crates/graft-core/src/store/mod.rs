pub mod gcroots;
pub mod lockfile;

use crate::registry::PackageMeta;
use flate2::bufread::GzDecoder;
use lockfile::{LockedEnv, LockedPackage};
use ruzstd::StreamingDecoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, IsTerminal, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tar::{Archive, EntryType};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_tmp_tag() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

const XZ_PIPE_CHUNK: usize = 256 * 1024;
const XZ_PIPE_DEPTH: usize = 8;

/// Write half of the bounded decompression pipe used by [`Store::extract_xz_tar_reader`].
struct ChannelWriter(std::sync::mpsc::SyncSender<Vec<u8>>);

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0
            .send(buf.to_vec())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Read half of the bounded decompression pipe; EOF once the writer is dropped.
struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    cur: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len() - self.pos);
        buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Formats a byte count into a compact human-readable string (`512 B`, `14.2 KiB`, `18.6 MiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

/// TTY-aware concurrent fetch progress reporter.
/// On interactive terminals, renders a throttled single-line status bar with package count,
/// transferred bytes, and throughput. When stderr is piped/redirected (CI, scripts, tests),
/// falls back to clean line-by-line `[fetch]` log lines with no ANSI escapes.
struct FetchProgress {
    is_tty: bool,
    total_pkgs: usize,
    done_pkgs: AtomicUsize,
    total_bytes: AtomicU64,
    downloaded_bytes: AtomicU64,
    started_at: Instant,
    draw_state: Mutex<(Instant, String)>,
}

impl FetchProgress {
    fn new(total_pkgs: usize, total_bytes: u64) -> Self {
        let now = Instant::now();
        Self {
            is_tty: std::io::stderr().is_terminal(),
            total_pkgs,
            done_pkgs: AtomicUsize::new(0),
            total_bytes: AtomicU64::new(total_bytes),
            downloaded_bytes: AtomicU64::new(0),
            started_at: now,
            draw_state: Mutex::new((now - Duration::from_secs(1), String::new())),
        }
    }

    fn start_pkg(&self, name: &str, version: &str, url: &str) {
        if !self.is_tty {
            eprintln!("  [fetch] {}-{} ({})", name, version, url);
            return;
        }
        let mut st = self.draw_state.lock().unwrap_or_else(|p| p.into_inner());
        st.1 = name.to_string();
        self.draw_locked(&mut st, false);
    }

    fn add_bytes(&self, delta: u64, current_pkg: &str) {
        if delta == 0 {
            return;
        }
        self.downloaded_bytes.fetch_add(delta, Ordering::Relaxed);
        if !self.is_tty {
            return;
        }
        let mut st = self.draw_state.lock().unwrap_or_else(|p| p.into_inner());
        if st.0.elapsed() >= Duration::from_millis(80) {
            st.1 = current_pkg.to_string();
            self.draw_locked(&mut st, false);
        }
    }

    fn sub_bytes(&self, delta: u64) {
        if delta == 0 {
            return;
        }
        let mut cur = self.downloaded_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(delta);
            match self.downloaded_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn finish_pkg(&self, name: &str) {
        self.done_pkgs.fetch_add(1, Ordering::Relaxed);
        if !self.is_tty {
            return;
        }
        let mut st = self.draw_state.lock().unwrap_or_else(|p| p.into_inner());
        st.1 = name.to_string();
        self.draw_locked(&mut st, true);
    }

    fn finish_all(&self) {
        if !self.is_tty || self.total_pkgs == 0 {
            return;
        }
        let done = self.done_pkgs.load(Ordering::Relaxed);
        let bytes = self.downloaded_bytes.load(Ordering::Relaxed);
        let elapsed = self.started_at.elapsed().as_secs_f64().max(0.001);
        let rate = (bytes as f64 / elapsed) as u64;
        let _st = self.draw_state.lock().unwrap_or_else(|p| p.into_inner());
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "\r\x1b[2K  [fetch] {}/{} pkg(s) ({} in {:.1}s, {}/s)",
            done,
            self.total_pkgs,
            format_bytes(bytes),
            elapsed,
            format_bytes(rate)
        );
        let _ = stderr.flush();
    }

    fn draw_locked(&self, st: &mut (Instant, String), force: bool) {
        if !force && st.0.elapsed() < Duration::from_millis(80) {
            return;
        }
        st.0 = Instant::now();
        let done = self.done_pkgs.load(Ordering::Relaxed);
        let bytes = self.downloaded_bytes.load(Ordering::Relaxed);
        let total_b = self.total_bytes.load(Ordering::Relaxed).max(bytes);
        let elapsed = self.started_at.elapsed().as_secs_f64().max(0.001);
        let rate = (bytes as f64 / elapsed) as u64;
        let bytes_part = if total_b > 0 {
            format!("{}/{}", format_bytes(bytes), format_bytes(total_b))
        } else {
            format_bytes(bytes)
        };
        let mut stderr = std::io::stderr().lock();
        let _ = write!(
            stderr,
            "\r\x1b[2K  [fetch] {}/{} pkg(s) ({}, {}/s) — {}",
            done,
            self.total_pkgs,
            bytes_part,
            format_bytes(rate),
            st.1
        );
        let _ = stderr.flush();
    }
}

/// Content-Addressed Store (CAS) layout:
/// `<root>/`
///   `objects/<2hex>/<sha256>-<mode>`  -- file-level deduplicated content blobs
///   `packages/<pkg-sha256>/`          -- unpacked immutable package trees (hardlinked to objects/)
///   `envs/<env-sha256>/rootfs/`       -- composed virtual FHS views (hardlinked from packages/)
///   `builds/<build-sha256>/out/`      -- cached custom build outputs + `.graft-ca-hash`
///   `indices/`                        -- cached upstream registry indices
/// On-disk package format version. Bumped when extraction starts recording new metadata
/// (v2: tar ownership in `.graft-owners.json`, Debian control scripts in `.graft-meta/`).
/// Packages unpacked by an older format are transparently re-fetched.
pub const PACKAGE_FORMAT: u32 = 2;

static LOCK_RECLAIM_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// RAII multi-process advisory lockfile using atomic `hard_link` (so the PID is always present
/// before the lockfile appears) with automatic stale-PID recovery.
pub struct StoreLock {
    path: PathBuf,
}

impl StoreLock {
    pub fn acquire(lock_path: PathBuf) -> Result<Self, String> {
        Self::acquire_with_timeout(lock_path, Some(std::time::Duration::from_secs(30)))
    }

    /// Like [`StoreLock::acquire`], but `timeout = None` waits indefinitely (locks held by dead
    /// processes are still reclaimed). Used for long-running work such as sandboxed builds.
    pub fn acquire_with_timeout(
        lock_path: PathBuf,
        timeout: Option<std::time::Duration>,
    ) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir lock dir: {}", e))?;
        }
        let pid = std::process::id();
        let tmp_path = lock_path.with_extension(format!("lock-tmp-{}", next_tmp_tag()));
        fs::write(&tmp_path, format!("{}\n", pid))
            .map_err(|e| format!("failed staging lock {}: {}", tmp_path.display(), e))?;

        let deadline = timeout.map(|t| std::time::Instant::now() + t);
        loop {
            match fs::hard_link(&tmp_path, &lock_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Ok(Self { path: lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    {
                        let _guard = LOCK_RECLAIM_GUARD.lock().unwrap_or_else(|p| p.into_inner());
                        if is_lock_stale(&lock_path) {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(format!(
                            "timed out waiting for store lock {} (another graft process is active)",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "failed acquiring lock {}: {}",
                        lock_path.display(),
                        e
                    ));
                }
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn is_lock_stale(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let trimmed = content.trim();
    if let Ok(pid) = trimmed.parse::<u32>() {
        if pid == std::process::id() {
            return false;
        }
        return Path::new("/proc").is_dir() && !Path::new(&format!("/proc/{}", pid)).exists();
    }
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mt| mt.elapsed().ok())
        .map(|age| age > std::time::Duration::from_secs(5))
        .unwrap_or(false)
}

/// Names of per-package metadata entries that must never be linked into a rootfs.
pub fn is_graft_metadata_name(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy().starts_with(".graft-")
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub objects_checked: usize,
    pub corrupted_objects: Vec<PathBuf>,
    pub builds_checked: usize,
    pub corrupted_builds: Vec<PathBuf>,
    pub removed_packages: usize,
    pub removed_envs: usize,
    pub removed_builds: usize,
    pub repaired: bool,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
    /// Record packages for a lockfile without unpacking them (see [`Store::lock_only`]).
    lock_only: bool,
}

#[derive(Debug, Clone)]
pub struct StoreStats {
    pub package_count: usize,
    pub object_count: usize,
    pub env_count: usize,
    pub build_count: usize,
    pub objects_bytes: u64,
    pub index_cache_files: usize,
    pub index_cache_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct GcReport {
    pub removed_envs: usize,
    pub removed_builds: usize,
    pub removed_packages: usize,
    pub removed_objects: usize,
    pub reclaimed_bytes: u64,
}

/// Specification for fetching and unpacking a direct remote binary archive into the CAS.
#[derive(Debug, Clone)]
pub struct ArchiveFetchSpec<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub arch: &'a str,
    pub url: &'a str,
    /// Expected lowercase 64-char hex SHA-256, or `""` to refuse committing and print the actual hash.
    pub expected_sha256: &'a str,
    pub strip: u32,
    pub sig_url: Option<&'a str>,
    pub key_path: Option<&'a Path>,
}

/// Computes the deterministic rootfs mount prefix for a remote archive package.
pub fn archive_mount_prefix(name: &str, sha256: &str) -> String {
    let safe_name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let safe_name = safe_name.trim_matches(['-', '.']);
    let label = if safe_name.is_empty() {
        "archive"
    } else {
        safe_name
    };
    let tag = if sha256.len() >= 12 {
        &sha256[..12]
    } else if !sha256.is_empty() {
        sha256
    } else {
        "unpinned"
    };
    format!("/graft/pkg/{}-{}", label, tag)
}

impl Store {
    pub fn open(root: PathBuf) -> Result<Self, String> {
        for sub in ["objects", "packages", "envs", "builds", "indices"] {
            fs::create_dir_all(root.join(sub))
                .map_err(|e| format!("failed initializing store dir: {}", e))?;
        }
        Ok(Self {
            root,
            lock_only: false,
        })
    }

    /// A store that locks without unpacking: for an architecture this machine does not run,
    /// nothing it fetches would ever be used here. A package whose index gives its SHA-256
    /// (the index itself is signature-checked) is not downloaded at all; anything else (remote
    /// archives, whose hash a recipe author typed) is downloaded and hashed, then dropped. The
    /// machine that runs it fetches, verifies and unpacks it then.
    pub fn lock_only(mut self) -> Self {
        self.lock_only = true;
        self
    }

    /// The lock entry for `meta` from its index's SHA-256 alone, when [`Store::lock_only`] lets
    /// it skip the download.
    fn lock_only_entry(&self, meta: &PackageMeta) -> Option<LockedPackage> {
        let up = &meta.upstream_checksum;
        if !self.lock_only || up.len() != 64 || !up.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        Some(LockedPackage {
            name: meta.name.clone(),
            version: meta.version.clone(),
            arch: meta.arch.clone(),
            url: meta.download_url.clone(),
            sha256: up.to_ascii_lowercase(),
            upstream_checksum: meta.upstream_checksum.clone(),
            size: meta.size,
            depends: meta.depends.clone(),
            source: meta.source.clone(),
            source_version: meta.source_version.clone(),
            alternatives: meta.alternatives.clone(),
            strip: 0,
            prefix: None,
            sig_url: None,
        })
    }

    pub fn default_root() -> PathBuf {
        if let Ok(p) = std::env::var("GRAFT_STORE") {
            return PathBuf::from(p);
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".graft");
        }
        PathBuf::from(".graft")
    }

    pub fn package_dir(&self, sha256: &str) -> PathBuf {
        self.package_dir_for(sha256, 0)
    }

    pub fn package_dir_for(&self, sha256: &str, strip: u32) -> PathBuf {
        if strip == 0 {
            self.root.join("packages").join(sha256)
        } else {
            self.root
                .join("packages")
                .join(format!("{}-strip{}", sha256, strip))
        }
    }

    /// A package directory is usable only if it was fully committed by the current extraction format.
    pub fn package_ready(&self, sha256: &str) -> bool {
        self.package_ready_for(sha256, 0)
    }

    pub fn package_ready_for(&self, sha256: &str, strip: u32) -> bool {
        let dir = self.package_dir_for(sha256, strip);
        if !dir.join(".graft-complete").exists() {
            return false;
        }
        fs::read_to_string(dir.join(".graft-format"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(|v| v >= PACKAGE_FORMAT)
            .unwrap_or(false)
    }

    /// Directory holding the package's control metadata (Debian `postinst`, `conffiles`, ...).
    pub fn package_meta_dir(&self, sha256: &str) -> PathBuf {
        self.package_dir(sha256).join(".graft-meta")
    }

    /// List executable binaries provided directly by a single unpacked CAS package.
    /// Useful for `graft run` to discover the main binary of a package whose binary name
    /// differs from the distro package name (e.g. `ripgrep` -> `rg`).
    pub fn list_package_bins(&self, sha256: &str) -> Vec<String> {
        self.list_package_bins_for(sha256, 0)
    }

    pub fn list_package_bins_for(&self, sha256: &str, strip: u32) -> Vec<String> {
        let pkg_dir = self.package_dir_for(sha256, strip);
        let mut bins = Vec::new();
        for sub in ["usr/bin", "bin", "usr/sbin", "sbin"] {
            let dir = pkg_dir.join(sub);
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let meta = match entry.path().symlink_metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    if meta.file_type().is_dir() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !bins.contains(&name) {
                        bins.push(name);
                    }
                }
            }
        }
        bins.sort();
        bins
    }

    /// Collects the executable binary names belonging to the requested `locked.roots` packages,
    /// including binaries literally named after a root metapackage (e.g. Debian `python3` whose
    /// `/usr/bin/python3` symlink lives in `python3-minimal`, or `vim-tiny` -> `vim` via
    /// alternatives) while preventing unrelated transitive dependency tools from leaking.
    pub fn collect_root_bins(&self, locked: &LockedEnv, rootfs: &Path) -> Option<Vec<String>> {
        let mut bins = Vec::new();
        for root in &locked.roots {
            let mut found_for_root = false;
            for lp in &locked.packages {
                if &lp.name == root {
                    for b in self.list_package_bins_for(&lp.sha256, lp.strip) {
                        found_for_root = true;
                        if !bins.contains(&b) {
                            bins.push(b);
                        }
                    }
                    // Also expose executable symlinks declared via XBPS `alternatives`
                    // (e.g. `dash` -> `sh`, `gawk` -> `awk`).
                    for entries in lp.alternatives.values() {
                        for raw in entries {
                            if let Some((rel_link, _)) = resolve_alternative_entry(raw) {
                                let in_bin_dir = rel_link
                                    .parent()
                                    .and_then(|p| p.to_str())
                                    .map(|d| matches!(d, "usr/bin" | "bin" | "usr/sbin" | "sbin"))
                                    .unwrap_or(false);
                                if in_bin_dir && rootfs.join(&rel_link).symlink_metadata().is_ok() {
                                    if let Some(fname) =
                                        rel_link.file_name().and_then(|f| f.to_str())
                                    {
                                        found_for_root = true;
                                        let name = fname.to_string();
                                        if !bins.contains(&name) {
                                            bins.push(name);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Always expose a binary matching the requested root package name itself if present
            // in the materialized rootfs (handles Debian metapackages like `python3` -> `python3-minimal`).
            if rootfs.join("usr/bin").join(root).symlink_metadata().is_ok()
                || rootfs.join("bin").join(root).symlink_metadata().is_ok()
            {
                found_for_root = true;
                if !bins.contains(root) {
                    bins.push(root.clone());
                }
            }
            if !found_for_root {
                if let Some((prefix, _)) = root.split_once('-') {
                    if rootfs
                        .join("usr/bin")
                        .join(prefix)
                        .symlink_metadata()
                        .is_ok()
                        || rootfs.join("bin").join(prefix).symlink_metadata().is_ok()
                    {
                        let p = prefix.to_string();
                        if !bins.contains(&p) {
                            bins.push(p);
                        }
                    }
                }
            }
        }
        if bins.is_empty() {
            None
        } else {
            bins.sort();
            Some(bins)
        }
    }

    /// Download any supported distro package archive (`.apk`, `.deb`, `.pkg.tar.zst`, `.pkg.tar.xz`, `.pkg.tar.gz`),
    /// stream to disk while verifying SHA256, and unpack into `<store>/packages/<sha256>/` with
    /// file-level CAS deduplication.
    pub fn fetch_and_store_package(
        &self,
        meta: &PackageMeta,
        expected_sha256: Option<&str>,
    ) -> Result<LockedPackage, String> {
        if let Some(lp) = self.lock_only_entry(meta) {
            return Ok(lp);
        }
        let cached_sha = expected_sha256
            .map(|s| s.to_string())
            .or_else(|| self.lookup_cached_sha(&meta.download_url, &meta.upstream_checksum));

        if let Some(sha) = cached_sha {
            if self.package_ready(&sha) || self.lock_only {
                return Ok(LockedPackage {
                    name: meta.name.clone(),
                    version: meta.version.clone(),
                    arch: meta.arch.clone(),
                    url: meta.download_url.clone(),
                    sha256: sha,
                    upstream_checksum: meta.upstream_checksum.clone(),
                    size: meta.size,
                    depends: meta.depends.clone(),
                    source: meta.source.clone(),
                    source_version: meta.source_version.clone(),
                    alternatives: meta.alternatives.clone(),
                    strip: 0,
                    prefix: None,
                    sig_url: None,
                });
            }
        }

        let progress = FetchProgress::new(1, meta.size);
        let locked =
            self.fetch_and_store_package_streamed(meta, expected_sha256, Some(&progress))?;
        progress.finish_all();

        if expected_sha256.is_none() {
            self.record_cached_sha(&meta.download_url, &meta.upstream_checksum, &locked.sha256);
        }

        Ok(locked)
    }

    /// Download and unpack a slice of packages into CAS in parallel (bounded concurrency),
    /// preserving the input order and updating `sha-cache.json` atomically once at the end.
    pub fn fetch_and_store_packages(
        &self,
        metas: &[PackageMeta],
        max_concurrency: usize,
    ) -> Result<Vec<LockedPackage>, String> {
        if metas.is_empty() {
            return Ok(Vec::new());
        }
        // Preload cached SHA map once so worker threads never race on sha-cache.json.
        let sha_map: BTreeMap<String, String> = fs::read_to_string(self.cache_index_path())
            .ok()
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or_default();

        // Pre-compute uncached work so the TTY progress bar displays accurate totals.
        let mut uncached_count = 0usize;
        let mut uncached_bytes = 0u64;
        for meta in metas {
            let key = format!("{}|{}", meta.download_url, meta.upstream_checksum);
            let ready = self.lock_only_entry(meta).is_some()
                || sha_map
                    .get(&key)
                    .map(|sha| self.lock_only || self.package_ready(sha))
                    .unwrap_or(false);
            if !ready {
                uncached_count += 1;
                uncached_bytes = uncached_bytes.saturating_add(meta.size);
            }
        }
        let progress = FetchProgress::new(uncached_count, uncached_bytes);

        let workers = max_concurrency.clamp(1, 8).min(metas.len());
        let next_idx = AtomicU64::new(0);
        let results: Mutex<Vec<Option<LockedPackage>>> = Mutex::new(vec![None; metas.len()]);
        let new_cache_entries: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
        let first_err: Mutex<Option<String>> = Mutex::new(None);

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                    if idx >= metas.len() {
                        break;
                    }
                    let meta = &metas[idx];
                    let key = format!("{}|{}", meta.download_url, meta.upstream_checksum);
                    let cached_sha = sha_map.get(&key).cloned();
                    let res = if let Some(lp) = self.lock_only_entry(meta) {
                        Ok((lp, false))
                    } else if let Some(ref sha) = cached_sha {
                        if self.lock_only || self.package_ready(sha) {
                            Ok((
                                LockedPackage {
                                    name: meta.name.clone(),
                                    version: meta.version.clone(),
                                    arch: meta.arch.clone(),
                                    url: meta.download_url.clone(),
                                    sha256: sha.clone(),
                                    upstream_checksum: meta.upstream_checksum.clone(),
                                    size: meta.size,
                                    depends: meta.depends.clone(),
                                    source: meta.source.clone(),
                                    source_version: meta.source_version.clone(),
                                    alternatives: meta.alternatives.clone(),
                                    strip: 0,
                                    prefix: None,
                                    sig_url: None,
                                },
                                false,
                            ))
                        } else {
                            self.fetch_and_store_package_streamed(meta, None, Some(&progress))
                                .map(|lp| (lp, true))
                        }
                    } else {
                        self.fetch_and_store_package_streamed(meta, None, Some(&progress))
                            .map(|lp| (lp, true))
                    };
                    match res {
                        Ok((lp, newly_fetched)) => {
                            if newly_fetched {
                                new_cache_entries
                                    .lock()
                                    .unwrap()
                                    .push((key, lp.sha256.clone()));
                            }
                            results.lock().unwrap()[idx] = Some(lp);
                        }
                        Err(e) => {
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.is_none() {
                                *err_slot = Some(e);
                            }
                            break;
                        }
                    }
                });
            }
        });

        progress.finish_all();

        if let Some(err) = first_err.into_inner().unwrap() {
            return Err(err);
        }

        let entries = new_cache_entries.into_inner().unwrap();
        if !entries.is_empty() {
            self.record_cached_shas_batch(&entries);
        }

        let locked: Vec<LockedPackage> = results
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|o| o.expect("all package slots filled"))
            .collect();
        Ok(locked)
    }

    fn fetch_and_store_package_streamed(
        &self,
        meta: &PackageMeta,
        expected_sha256: Option<&str>,
        progress: Option<&FetchProgress>,
    ) -> Result<LockedPackage, String> {
        if let Some(p) = progress {
            p.start_pkg(&meta.name, &meta.version, &meta.download_url);
        } else {
            eprintln!(
                "  [fetch] {}-{} ({})",
                meta.name, meta.version, meta.download_url
            );
        }

        let dl_path = self
            .root
            .join("packages")
            .join(format!(".tmp-dl-{}", next_tmp_tag()));
        let _dl_guard = TempFileGuard(dl_path.clone());

        let mut last_seen = 0u64;
        let mut on_progress = |written: u64, _total: Option<u64>| {
            if let Some(p) = progress {
                if written < last_seen {
                    p.sub_bytes(last_seen - written);
                } else if written > last_seen {
                    p.add_bytes(written - last_seen, &meta.name);
                }
                last_seen = written;
            }
        };
        // A snapshot-pinned `.deb` comes from the live mirror while it is still there and has the
        // bytes the lock (or the index) expects; otherwise from the snapshot itself.
        let want = expected_sha256.map(str::to_string).or_else(|| {
            let up = &meta.upstream_checksum;
            (up.len() == 64 && up.chars().all(|c| c.is_ascii_hexdigit()))
                .then(|| up.to_ascii_lowercase())
        });
        let from_mirror = match (
            crate::registry::debian::live_mirror_url(&meta.download_url),
            &want,
        ) {
            (Some(live), Some(want)) => {
                crate::registry::http_get_to_file_with_progress(&live, &dl_path, &mut on_progress)
                    .ok()
                    .filter(|d| d.sha256.eq_ignore_ascii_case(want))
            }
            _ => None,
        };
        let downloaded = match from_mirror {
            Some(d) => d,
            None => crate::registry::http_get_to_file_with_progress(
                &meta.download_url,
                &dl_path,
                &mut on_progress,
            )?,
        };
        let sha256 = downloaded.sha256;

        if let Some(expected) = expected_sha256 {
            if expected != sha256 {
                return Err(format!(
                    "SHA256 mismatch for {}: expected {}, got {}",
                    meta.name, expected, sha256
                ));
            }
        }
        // Also verify upstream SHA256 if it looks like a 64-char hex digest (Debian & Arch provide this!)
        if meta.upstream_checksum.len() == 64
            && meta
                .upstream_checksum
                .chars()
                .all(|c| c.is_ascii_hexdigit())
            && !meta.upstream_checksum.eq_ignore_ascii_case(&sha256)
        {
            return Err(format!(
                "upstream SHA256 mismatch for {}: upstream {}, got {}",
                meta.name, meta.upstream_checksum, sha256
            ));
        }
        // RPM-MD repositories may publish SHA-512 package digests instead (128 hex chars).
        if meta.upstream_checksum.len() == 128
            && meta
                .upstream_checksum
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            let sha512 = sha512_file_hex(&dl_path)?;
            if !meta.upstream_checksum.eq_ignore_ascii_case(&sha512) {
                return Err(format!(
                    "upstream SHA512 mismatch for {}: upstream {}, got {}",
                    meta.name, meta.upstream_checksum, sha512
                ));
            }
        }

        if meta.download_url.ends_with(".xbps") {
            crate::registry::void::verify_package_signature(&meta.download_url, &dl_path)?;
        }
        if meta.download_url.ends_with(".rpm") {
            crate::registry::rpm::verify_rpm_package_signature(
                &meta.download_url,
                &dl_path,
                &self.root.join("indices"),
            )?;
        }

        let pkg_dir = self.package_dir(&sha256);
        if !self.lock_only && !self.package_ready(&sha256) {
            let tmp_dir =
                self.root
                    .join("packages")
                    .join(format!(".tmp-{}-{}", sha256, next_tmp_tag()));
            if tmp_dir.exists() {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            fs::create_dir_all(&tmp_dir)
                .map_err(|e| format!("failed creating temp extract dir: {}", e))?;

            self.extract_package_file(&meta.download_url, &dl_path, &tmp_dir)?;
            fs::write(tmp_dir.join(".graft-format"), PACKAGE_FORMAT.to_string())
                .map_err(|e| format!("failed writing format marker: {}", e))?;
            fs::write(tmp_dir.join(".graft-complete"), &sha256)
                .map_err(|e| format!("failed writing completion marker: {}", e))?;

            if let Err(e) = fs::rename(&tmp_dir, &pkg_dir) {
                if self.package_ready(&sha256) {
                    // Another thread/process already committed this exact content-addressed package.
                    let _ = fs::remove_dir_all(&tmp_dir);
                } else {
                    let _ = fs::remove_dir_all(&pkg_dir);
                    fs::rename(&tmp_dir, &pkg_dir).map_err(|e2| {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        format!("failed committing CAS package dir: {} ({})", e2, e)
                    })?;
                }
            }
        }

        if let Some(p) = progress {
            p.finish_pkg(&meta.name);
        }

        Ok(LockedPackage {
            name: meta.name.clone(),
            version: meta.version.clone(),
            arch: meta.arch.clone(),
            url: meta.download_url.clone(),
            sha256,
            upstream_checksum: meta.upstream_checksum.clone(),
            size: downloaded.bytes,
            depends: meta.depends.clone(),
            source: meta.source.clone(),
            source_version: meta.source_version.clone(),
            alternatives: meta.alternatives.clone(),
            strip: 0,
            prefix: None,
            sig_url: None,
        })
    }

    /// Streams a remote binary archive (`.tar.zst`, `.tar.xz`, `.tar.gz`, `.tgz`, `.tar`) to disk,
    /// verifies its required SHA-256 (printing the computed hash on missing/mismatched hashes
    /// without unpacking into CAS), verifies an optional detached OpenPGP signature via `gpgv`,
    /// and unpacks into the kernel-immutable CAS with optional `strip` of leading components.
    pub fn fetch_and_store_archive(
        &self,
        spec: &ArchiveFetchSpec<'_>,
    ) -> Result<LockedPackage, String> {
        let expected_sha = spec.expected_sha256.trim().to_ascii_lowercase();
        if !expected_sha.is_empty() && self.package_ready_for(&expected_sha, spec.strip) {
            let pkg_dir = self.package_dir_for(&expected_sha, spec.strip);
            let cached_size = fs::read_to_string(pkg_dir.join(".graft-size"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            return Ok(LockedPackage {
                name: spec.name.to_string(),
                version: spec.version.to_string(),
                arch: spec.arch.to_string(),
                url: spec.url.to_string(),
                sha256: expected_sha.clone(),
                upstream_checksum: expected_sha.clone(),
                size: cached_size,
                depends: Vec::new(),
                source: None,
                source_version: None,
                alternatives: BTreeMap::new(),
                strip: spec.strip,
                prefix: Some(archive_mount_prefix(spec.name, &expected_sha)),
                sig_url: spec.sig_url.map(str::to_string),
            });
        }

        let progress = FetchProgress::new(1, 0);
        progress.start_pkg(spec.name, spec.version, spec.url);

        let dl_path = self
            .root
            .join("packages")
            .join(format!(".tmp-archive-dl-{}", next_tmp_tag()));
        let _dl_guard = TempFileGuard(dl_path.clone());

        let mut last_seen = 0u64;
        let downloaded = crate::registry::http_get_to_file_with_progress(
            spec.url,
            &dl_path,
            |written, total| {
                if let Some(t) = total {
                    progress.total_bytes.store(t, Ordering::Relaxed);
                }
                if written < last_seen {
                    progress.sub_bytes(last_seen - written);
                } else if written > last_seen {
                    progress.add_bytes(written - last_seen, spec.name);
                }
                last_seen = written;
            },
        )?;
        progress.finish_pkg(spec.name);
        progress.finish_all();

        let actual_sha = downloaded.sha256;
        if expected_sha.is_empty() {
            return Err(format!(
                "missing sha256 for archive '{}' ({}): refusing to unpack unverified archive.\n  \
                 actual sha256: {}\n  \
                 paste into your recipe: sha256 = \"{}\"",
                spec.name, spec.url, actual_sha, actual_sha
            ));
        }
        if expected_sha != actual_sha {
            return Err(format!(
                "SHA256 mismatch for archive '{}' ({}):\n  \
                 expected: {}\n  \
                 actual  : {}\n  \
                 if this update is intended, set: sha256 = \"{}\"",
                spec.name, spec.url, expected_sha, actual_sha, actual_sha
            ));
        }

        if let Some(key_path) = spec.key_path {
            let default_sig = format!("{}.sig", spec.url);
            let sig_url = spec.sig_url.unwrap_or(&default_sig);
            crate::registry::archive::verify_archive_signature(
                spec.name,
                spec.url,
                sig_url,
                key_path,
                &dl_path,
                &self.root.join("indices"),
            )?;
        }

        let pkg_dir = self.package_dir_for(&actual_sha, spec.strip);
        if !self.lock_only && !self.package_ready_for(&actual_sha, spec.strip) {
            let tmp_dir = self.root.join("packages").join(format!(
                ".tmp-archive-{}-{}",
                &actual_sha[..16],
                next_tmp_tag()
            ));
            if tmp_dir.exists() {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            fs::create_dir_all(&tmp_dir)
                .map_err(|e| format!("failed creating temp extract dir: {}", e))?;

            self.extract_archive_file(spec.url, &dl_path, &tmp_dir, spec.strip)?;
            fs::write(tmp_dir.join(".graft-format"), PACKAGE_FORMAT.to_string())
                .map_err(|e| format!("failed writing format marker: {}", e))?;
            fs::write(tmp_dir.join(".graft-size"), downloaded.bytes.to_string())
                .map_err(|e| format!("failed writing size marker: {}", e))?;
            fs::write(tmp_dir.join(".graft-complete"), &actual_sha)
                .map_err(|e| format!("failed writing completion marker: {}", e))?;

            if let Err(e) = fs::rename(&tmp_dir, &pkg_dir) {
                if self.package_ready_for(&actual_sha, spec.strip) {
                    let _ = fs::remove_dir_all(&tmp_dir);
                } else {
                    let _ = fs::remove_dir_all(&pkg_dir);
                    fs::rename(&tmp_dir, &pkg_dir).map_err(|e2| {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        format!("failed committing CAS archive dir: {} ({})", e2, e)
                    })?;
                }
            }
        }

        Ok(LockedPackage {
            name: spec.name.to_string(),
            version: spec.version.to_string(),
            arch: spec.arch.to_string(),
            url: spec.url.to_string(),
            sha256: actual_sha.clone(),
            upstream_checksum: actual_sha.clone(),
            size: downloaded.bytes,
            depends: Vec::new(),
            source: None,
            source_version: None,
            alternatives: BTreeMap::new(),
            strip: spec.strip,
            prefix: Some(archive_mount_prefix(spec.name, &actual_sha)),
            sig_url: spec.sig_url.map(str::to_string),
        })
    }

    fn record_cached_shas_batch(&self, entries: &[(String, String)]) {
        let path = self.cache_index_path();
        let mut map: BTreeMap<String, String> = fs::read_to_string(&path)
            .ok()
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or_default();
        for (k, v) in entries {
            map.insert(k.clone(), v.clone());
        }
        if let Ok(json) = serde_json::to_string_pretty(&map) {
            let tmp = path.with_extension(format!("json.tmp-{}", next_tmp_tag()));
            if fs::write(&tmp, json + "\n").is_ok() && fs::rename(&tmp, &path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    fn cache_index_path(&self) -> PathBuf {
        self.root.join("indices").join("sha-cache.json")
    }

    fn lookup_cached_sha(&self, url: &str, upstream_checksum: &str) -> Option<String> {
        let data = fs::read_to_string(self.cache_index_path()).ok()?;
        let map: BTreeMap<String, String> = serde_json::from_str(&data).ok()?;
        let key = format!("{}|{}", url, upstream_checksum);
        map.get(&key).cloned()
    }

    fn record_cached_sha(&self, url: &str, upstream_checksum: &str, sha256: &str) {
        let path = self.cache_index_path();
        let mut map: BTreeMap<String, String> = fs::read_to_string(&path)
            .ok()
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or_default();
        let key = format!("{}|{}", url, upstream_checksum);
        map.insert(key, sha256.to_string());
        if let Ok(json) = serde_json::to_string_pretty(&map) {
            let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
            if fs::write(&tmp, json + "\n").is_ok() && fs::rename(&tmp, &path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
    }

    /// Ensure a `LockedPackage` is materialized in the CAS store (used for `--locked` offline replay).
    pub fn ensure_locked_package(&self, locked: &LockedPackage) -> Result<PathBuf, String> {
        let pkg_dir = self.package_dir_for(&locked.sha256, locked.strip);
        if self.package_ready_for(&locked.sha256, locked.strip) {
            return Ok(pkg_dir);
        }
        if locked.prefix.is_some() || locked.strip > 0 || locked.sig_url.is_some() {
            let policy = crate::registry::archive::lookup_archive_signature_policy(&locked.url);
            let sig_url = locked
                .sig_url
                .as_deref()
                .or_else(|| policy.as_ref().map(|p| p.sig_url.as_str()));
            let key_path = policy.as_ref().map(|p| p.key_path.as_path());
            let spec = ArchiveFetchSpec {
                name: &locked.name,
                version: &locked.version,
                arch: &locked.arch,
                url: &locked.url,
                expected_sha256: &locked.sha256,
                strip: locked.strip,
                sig_url,
                key_path,
            };
            self.fetch_and_store_archive(&spec)?;
            return Ok(pkg_dir);
        }
        let meta = PackageMeta {
            name: locked.name.clone(),
            version: locked.version.clone(),
            arch: locked.arch.clone(),
            description: String::new(),
            license: String::new(),
            size: locked.size,
            installed_size: 0,
            upstream_checksum: locked.upstream_checksum.clone(),
            download_url: locked.url.clone(),
            depends: locked.depends.clone(),
            recommends: Vec::new(),
            provides: Vec::new(),
            provider_priority: 0,
            conflicts: Vec::new(),
            essential: false,
            source: locked.source.clone(),
            source_version: locked.source_version.clone(),
            alternatives: locked.alternatives.clone(),
        };
        self.fetch_and_store_package(&meta, Some(&locked.sha256))?;
        Ok(pkg_dir)
    }

    /// Streams a remote tar archive (`.tar.zst`, `.tar.xz`, `.tar.gz`, `.tgz`, `.tar`) directly
    /// from disk into `dest_dir`, stripping `strip` leading path components without buffering the
    /// archive in memory.
    pub fn extract_archive_file(
        &self,
        url: &str,
        archive_path: &Path,
        dest_dir: &Path,
        strip: u32,
    ) -> Result<(), String> {
        let mut magic = [0u8; 8];
        let magic_len = {
            let mut f = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            f.read(&mut magic)
                .map_err(|e| format!("read magic {}: {}", archive_path.display(), e))?
        };
        let magic = &magic[..magic_len];
        let clean_url = url.split(['?', '#']).next().unwrap_or(url);

        if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
            || clean_url.ends_with(".tar.zst")
            || clean_url.ends_with(".tzst")
        {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            let dec = StreamingDecoder::new(BufReader::new(file))
                .map_err(|e| format!("zstd init error: {}", e))?;
            self.extract_tar_reader_stripped(dec, dest_dir, strip)
        } else if magic.starts_with(b"\xfd7zXZ\x00")
            || clean_url.ends_with(".tar.xz")
            || clean_url.ends_with(".txz")
        {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            with_xz_stream(BufReader::new(file), |pipe| {
                self.extract_tar_reader_stripped(pipe, dest_dir, strip)
            })
        } else if magic.starts_with(&[0x1f, 0x8b])
            || clean_url.ends_with(".tar.gz")
            || clean_url.ends_with(".tgz")
        {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            let dec = GzDecoder::new(BufReader::new(file));
            self.extract_tar_reader_stripped(dec, dest_dir, strip)
        } else if clean_url.ends_with(".tar") {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            self.extract_tar_reader_stripped(BufReader::new(file), dest_dir, strip)
        } else {
            Err(format!(
                "unsupported archive format for '{}' (supported: .tar.zst, .tar.xz, .tar.gz, .tgz, .tar)",
                url
            ))
        }
    }

    /// Streams an archive file on disk directly into `dest_dir` (decompressing and hashing each
    /// regular file into CAS without buffering the entire archive or tar stream in RAM).
    fn extract_package_file(
        &self,
        url: &str,
        archive_path: &Path,
        dest_dir: &Path,
    ) -> Result<(), String> {
        if crate::registry::nix::is_nar_url(url) {
            let bytes = fs::read(archive_path)
                .map_err(|e| format!("read {}: {}", archive_path.display(), e))?;
            let tar_bytes = crate::registry::nix::nar_download_to_tar(url, &bytes)?;
            return self.extract_tar_bytes(&tar_bytes, dest_dir);
        }

        let mut magic = [0u8; 8];
        let magic_len = {
            let mut f = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            f.read(&mut magic)
                .map_err(|e| format!("read magic {}: {}", archive_path.display(), e))?
        };
        let magic = &magic[..magic_len];

        if url.ends_with(".deb") || magic.starts_with(b"!<arch>\n") {
            self.extract_deb_file(archive_path, dest_dir)
        } else if url.ends_with(".rpm") || magic.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
            self.extract_rpm_file(archive_path, dest_dir)
        } else if url.ends_with(".apk")
            || url.ends_with(".tar.gz")
            || url.ends_with(".tgz")
            || magic.starts_with(&[0x1f, 0x8b])
        {
            self.extract_apk_file(archive_path, dest_dir)
        } else if url.ends_with(".zst") || magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            let dec = StreamingDecoder::new(BufReader::new(file))
                .map_err(|e| format!("zstd init error: {}", e))?;
            self.extract_tar_reader(dec, dest_dir)
        } else if url.ends_with(".xz") || magic.starts_with(b"\xfd7zXZ\x00") {
            let file = fs::File::open(archive_path)
                .map_err(|e| format!("open {}: {}", archive_path.display(), e))?;
            self.extract_xz_tar_reader(BufReader::new(file), dest_dir)
        } else {
            Err(format!(
                "unsupported package archive format for '{}' (expected .deb, .rpm, .xbps, .pkg.tar.zst/.xz/.gz, or .apk)",
                url
            ))
        }
    }

    /// Streams an XZ-compressed tar reader straight into the CAS tar extractor (see
    /// [`with_xz_stream`]), so large `.tar.xz` archives (compilers/LLVM) are never fully
    /// buffered in RAM nor spilled to a temporary tar on disk.
    fn extract_xz_tar_reader<R: BufRead + Send>(
        &self,
        reader: R,
        dest_dir: &Path,
    ) -> Result<(), String> {
        with_xz_stream(reader, |pipe| self.extract_tar_reader(pipe, dest_dir))
    }

    /// Streaming `.deb` (`ar`) extractor that reads `ar` member headers from disk and streams
    /// `data.tar.*` directly into the CAS tar extractor.
    fn extract_deb_file(&self, deb_path: &Path, dest_dir: &Path) -> Result<(), String> {
        let mut file =
            fs::File::open(deb_path).map_err(|e| format!("open {}: {}", deb_path.display(), e))?;
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)
            .map_err(|_| "invalid .deb archive: missing ar magic header".to_string())?;
        if &magic != b"!<arch>\n" {
            return Err("invalid .deb archive: missing ar magic header".to_string());
        }

        let file_len = file
            .metadata()
            .map_err(|e| format!("stat {}: {}", deb_path.display(), e))?
            .len();
        let mut pos = 8u64;
        let mut found_data = false;

        while pos + 60 <= file_len {
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| format!("seek .deb: {}", e))?;
            let mut header = [0u8; 60];
            file.read_exact(&mut header)
                .map_err(|e| format!("read .deb ar header: {}", e))?;
            pos += 60;

            let name_raw = std::str::from_utf8(&header[0..16])
                .unwrap_or("")
                .trim()
                .trim_end_matches('/')
                .to_string();
            let size_str = std::str::from_utf8(&header[48..58]).unwrap_or("0").trim();
            let size: u64 = size_str
                .parse()
                .map_err(|_| format!("invalid ar member size '{}'", size_str))?;

            if pos + size > file_len {
                return Err("truncated .deb ar member".to_string());
            }

            if name_raw.starts_with("control.tar") {
                let mut data = Vec::with_capacity(size as usize);
                (&mut file)
                    .take(size)
                    .read_to_end(&mut data)
                    .map_err(|e| format!("read control.tar: {}", e))?;
                let tar_bytes = decompress_member(&name_raw, &data)?;
                extract_control_tar(&tar_bytes, &dest_dir.join(".graft-meta"))?;
            } else if name_raw.starts_with("data.tar") {
                let mut member = (&mut file).take(size);
                if name_raw.ends_with(".zst") {
                    let dec = StreamingDecoder::new(BufReader::new(member))
                        .map_err(|e| format!("zstd init error in {}: {}", name_raw, e))?;
                    self.extract_tar_reader(dec, dest_dir)?;
                } else if name_raw.ends_with(".gz") {
                    let dec = GzDecoder::new(BufReader::new(member));
                    self.extract_tar_reader(dec, dest_dir)?;
                } else if name_raw.ends_with(".xz") {
                    self.extract_xz_tar_reader(BufReader::new(member), dest_dir)?;
                } else if name_raw == "data.tar" {
                    self.extract_tar_reader(BufReader::new(member), dest_dir)?;
                } else {
                    let mut data = Vec::with_capacity(size as usize);
                    member
                        .read_to_end(&mut data)
                        .map_err(|e| format!("read {}: {}", name_raw, e))?;
                    let tar_bytes = decompress_member(&name_raw, &data)?;
                    self.extract_tar_bytes(&tar_bytes, dest_dir)?;
                }
                found_data = true;
            }

            pos += size;
            if pos % 2 == 1 && pos < file_len {
                pos += 1; // ar 2-byte alignment padding
            }
        }
        if found_data {
            Ok(())
        } else {
            Err("data.tar.* not found inside .deb archive".to_string())
        }
    }

    /// Streaming `.rpm` extractor (RPM v3/v4 Lead + Signature Header + Main Header + compressed CPIO `newc` payload).
    fn extract_rpm_file(&self, rpm_path: &Path, dest_dir: &Path) -> Result<(), String> {
        let file =
            fs::File::open(rpm_path).map_err(|e| format!("open {}: {}", rpm_path.display(), e))?;
        self.extract_rpm_reader(BufReader::new(file), dest_dir)
    }

    /// Unpack an `.rpm` archive from memory into `dest_dir`, pure Rust.
    pub fn extract_rpm_to_dir(&self, rpm_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        self.extract_rpm_reader(Cursor::new(rpm_bytes), dest_dir)
    }

    fn extract_rpm_reader<R: BufRead + Send>(
        &self,
        mut reader: R,
        dest_dir: &Path,
    ) -> Result<(), String> {
        let mut lead = [0u8; 96];
        reader
            .read_exact(&mut lead)
            .map_err(|e| format!("invalid .rpm archive: truncated lead ({})", e))?;
        if lead[0..4] != [0xed, 0xab, 0xee, 0xdb] {
            return Err("invalid .rpm archive: missing RPM magic header".to_string());
        }

        // 1. Signature header (padded to 8-byte boundary)
        skip_rpm_header(&mut reader, true)?;
        // 2. Main header (payload follows immediately with no padding); extract any FILECAPS metadata.
        let main_hdr = crate::registry::rpm::read_rpm_header_bytes(&mut reader, false)?;
        let file_caps = crate::registry::rpm::extract_rpm_file_caps(&main_hdr);

        // 3. Detect payload compression from magic bytes and stream CPIO directly into CAS
        let magic = reader
            .fill_buf()
            .map_err(|e| format!("failed reading .rpm payload magic: {}", e))?
            .to_vec();
        let res = if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let dec = StreamingDecoder::new(reader)
                .map_err(|e| format!("rpm zstd payload init error: {}", e))?;
            self.extract_cpio_reader(dec, dest_dir)
        } else if magic.starts_with(b"\xfd7zXZ\x00") {
            with_xz_stream(reader, |pipe| self.extract_cpio_reader(pipe, dest_dir))
        } else if magic.starts_with(&[0x1f, 0x8b]) {
            let dec = GzDecoder::new(reader);
            self.extract_cpio_reader(dec, dest_dir)
        } else if magic.starts_with(b"070701") || magic.starts_with(b"070702") {
            self.extract_cpio_reader(reader, dest_dir)
        } else {
            let preview: Vec<String> = magic.iter().take(6).map(|b| format!("{:02x}", b)).collect();
            Err(format!(
                "unsupported .rpm payload format (magic: {})",
                preview.join(" ")
            ))
        };
        res?;
        if !file_caps.is_empty() {
            let caps_path = dest_dir.join(".graft-caps.json");
            if let Ok(json) = serde_json::to_string_pretty(&file_caps) {
                let _ = fs::write(&caps_path, json + "\n");
            }
        }
        Ok(())
    }

    /// Streaming SVR4 CPIO (`newc` `070701` / `crc` `070702`) extractor into CAS.
    ///
    /// Regular files, directories, symlinks, and hardlink groups are unpacked; special permission
    /// bits (`0o7000`) and non-root `(uid, gid)` ownership are recorded in `.graft-modes.json` and
    /// `.graft-owners.json` (and RPM `FILECAPS` in `.graft-caps.json`). Device nodes, sockets, and
    /// FIFOs are intentionally skipped, matching `.deb`/tar extraction for unprivileged CAS stores.
    fn extract_cpio_reader<R: Read>(&self, mut reader: R, dest_dir: &Path) -> Result<(), String> {
        use std::os::unix::ffi::OsStrExt;

        let mut special_modes: BTreeMap<String, u32> = BTreeMap::new();
        let mut owners: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        // In SVR4 newc CPIO, hardlinked regular files share (devmajor, devminor, ino); earlier
        // entries carry filesize == 0 and the final entry carries the actual content.
        type InoKey = (u32, u32, u32);
        struct DeferredLink {
            target_path: PathBuf,
            rel_str: String,
            raw_mode: u32,
            uid: u64,
            gid: u64,
        }
        let mut pending_hardlinks: BTreeMap<InoKey, Vec<DeferredLink>> = BTreeMap::new();

        let mut header = [0u8; 110];
        loop {
            match read_exact_or_eof(&mut reader, &mut header) {
                Ok(false) => break,
                Ok(true) => {}
                Err(e) => return Err(format!("cpio header read error: {}", e)),
            }
            let magic = &header[0..6];
            if magic != b"070701" && magic != b"070702" {
                return Err(format!(
                    "invalid cpio magic '{:?}' (expected 070701/070702)",
                    String::from_utf8_lossy(magic)
                ));
            }
            let ino = parse_cpio_hex(&header[6..14])?;
            let mode = parse_cpio_hex(&header[14..22])?;
            let uid = parse_cpio_hex(&header[22..30])? as u64;
            let gid = parse_cpio_hex(&header[30..38])? as u64;
            let nlink = parse_cpio_hex(&header[38..46])?;
            let filesize = parse_cpio_hex(&header[54..62])? as u64;
            let devmajor = parse_cpio_hex(&header[62..70])?;
            let devminor = parse_cpio_hex(&header[70..78])?;
            let namesize = parse_cpio_hex(&header[94..102])? as usize;

            if namesize == 0 || namesize > 64 * 1024 {
                return Err(format!("invalid cpio namesize {}", namesize));
            }
            let mut name_buf = vec![0u8; namesize];
            reader
                .read_exact(&mut name_buf)
                .map_err(|e| format!("cpio name read error: {}", e))?;
            let name_pad = (4 - ((110 + namesize) % 4)) % 4;
            skip_exact(&mut reader, name_pad as u64)?;

            while name_buf.last() == Some(&0) {
                name_buf.pop();
            }
            let data_pad = (4 - (filesize % 4)) % 4;
            if name_buf == b"TRAILER!!!" {
                break;
            }

            let raw_path = Path::new(std::ffi::OsStr::from_bytes(&name_buf));
            let Some(rel_path) = sanitize_rel_path(raw_path) else {
                skip_exact(&mut reader, filesize + data_pad)?;
                continue;
            };

            let target_path = if has_symlink_ancestor(dest_dir, &rel_path) {
                match resolve_entry_in_root(dest_dir, &rel_path) {
                    Some(resolved) => resolved,
                    None => {
                        eprintln!(
                            "  [warn] skipping cpio entry '{}' (symlink escapes package root)",
                            rel_path.display()
                        );
                        skip_exact(&mut reader, filesize + data_pad)?;
                        continue;
                    }
                }
            } else {
                dest_dir.join(&rel_path)
            };

            let file_type = mode & 0o170000;
            let raw_mode = mode & 0o7777;
            let perm_mode = raw_mode & 0o777;
            let rel_str = rel_path.to_string_lossy().to_string();

            match file_type {
                0o040000 => {
                    // Directory
                    if uid != 0 || gid != 0 {
                        owners.insert(rel_str.clone(), (uid, gid));
                    }
                    if (raw_mode & 0o7000) != 0 {
                        special_modes.insert(rel_str, raw_mode);
                    }
                    if let Ok(m) = target_path.symlink_metadata() {
                        if !m.file_type().is_dir() && !m.file_type().is_symlink() {
                            remove_any(&target_path);
                        }
                    }
                    fs::create_dir_all(&target_path)
                        .map_err(|e| format!("mkdir {}: {}", target_path.display(), e))?;
                    skip_exact(&mut reader, filesize + data_pad)?;
                }
                0o120000 => {
                    // Symlink (target is stored as the entry payload)
                    if uid != 0 || gid != 0 {
                        owners.insert(rel_str.clone(), (uid, gid));
                    }
                    if filesize > 64 * 1024 {
                        return Err(format!(
                            "cpio symlink '{}' has an implausible target length {}",
                            rel_path.display(),
                            filesize
                        ));
                    }
                    let mut link_buf = vec![0u8; filesize as usize];
                    reader
                        .read_exact(&mut link_buf)
                        .map_err(|e| format!("cpio symlink read error: {}", e))?;
                    skip_exact(&mut reader, data_pad)?;
                    let link_target = Path::new(std::ffi::OsStr::from_bytes(&link_buf));
                    if let Some(parent) = target_path.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir symlink parent: {}", e))?;
                    }
                    if target_path.symlink_metadata().is_ok() {
                        remove_any(&target_path);
                    }
                    symlink(link_target, &target_path).map_err(|e| {
                        format!(
                            "symlink {} -> {}: {}",
                            target_path.display(),
                            link_target.display(),
                            e
                        )
                    })?;
                }
                0o100000 => {
                    // Regular file (handle CPIO hardlink groups)
                    let ino_key = (devmajor, devminor, ino);
                    if nlink > 1 && filesize == 0 {
                        pending_hardlinks
                            .entry(ino_key)
                            .or_default()
                            .push(DeferredLink {
                                target_path,
                                rel_str,
                                raw_mode,
                                uid,
                                gid,
                            });
                        skip_exact(&mut reader, data_pad)?;
                    } else {
                        if uid != 0 || gid != 0 {
                            owners.insert(rel_str.clone(), (uid, gid));
                        }
                        if (raw_mode & 0o7000) != 0 {
                            special_modes.insert(rel_str, raw_mode);
                        }
                        if let Some(parent) = target_path.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("mkdir parent: {}", e))?;
                        }
                        let mut limited = (&mut reader).take(filesize);
                        let obj_path = self
                            .store_object_from_reader(&mut limited, perm_mode)
                            .map_err(|e| {
                                format!("store cpio entry {}: {}", rel_path.display(), e)
                            })?;
                        skip_exact(&mut reader, data_pad)?;
                        if target_path.symlink_metadata().is_ok() {
                            remove_any(&target_path);
                        }
                        if fs::hard_link(&obj_path, &target_path).is_err() {
                            fs::copy(&obj_path, &target_path)
                                .map_err(|e| format!("copy object: {}", e))?;
                        }
                        if let Some(deferred) = pending_hardlinks.remove(&ino_key) {
                            for link in deferred {
                                if link.uid != 0 || link.gid != 0 {
                                    owners.insert(link.rel_str.clone(), (link.uid, link.gid));
                                }
                                if (link.raw_mode & 0o7000) != 0 {
                                    special_modes.insert(link.rel_str, link.raw_mode);
                                }
                                if let Some(parent) = link.target_path.parent() {
                                    fs::create_dir_all(parent)
                                        .map_err(|e| format!("mkdir hardlink parent: {}", e))?;
                                }
                                if link.target_path.symlink_metadata().is_ok() {
                                    remove_any(&link.target_path);
                                }
                                if fs::hard_link(&obj_path, &link.target_path).is_err() {
                                    fs::copy(&obj_path, &link.target_path)
                                        .map_err(|e| format!("copy hardlink object: {}", e))?;
                                }
                            }
                        }
                    }
                }
                _ => {
                    skip_exact(&mut reader, filesize + data_pad)?;
                }
            }
        }

        // Flush any hardlink groups whose real content was 0 bytes.
        for (_ino_key, links) in pending_hardlinks {
            for link in links {
                if link.uid != 0 || link.gid != 0 {
                    owners.insert(link.rel_str.clone(), (link.uid, link.gid));
                }
                if (link.raw_mode & 0o7000) != 0 {
                    special_modes.insert(link.rel_str, link.raw_mode);
                }
                if let Some(parent) = link.target_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {}", e))?;
                }
                let obj_path = self
                    .store_object_from_reader(&mut Cursor::new(&[][..]), link.raw_mode & 0o777)
                    .map_err(|e| format!("store empty cpio entry: {}", e))?;
                if link.target_path.symlink_metadata().is_ok() {
                    remove_any(&link.target_path);
                }
                if fs::hard_link(&obj_path, &link.target_path).is_err() {
                    fs::copy(&obj_path, &link.target_path)
                        .map_err(|e| format!("copy object: {}", e))?;
                }
            }
        }

        if !owners.is_empty() {
            let owners_path = dest_dir.join(".graft-owners.json");
            let mut merged: BTreeMap<String, (u64, u64)> = fs::read_to_string(&owners_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            merged.extend(owners);
            if let Ok(json) = serde_json::to_string_pretty(&merged) {
                let _ = fs::write(&owners_path, json + "\n");
            }
        }
        if !special_modes.is_empty() {
            let modes_path = dest_dir.join(".graft-modes.json");
            let mut merged: BTreeMap<String, u32> = fs::read_to_string(&modes_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            merged.extend(special_modes);
            if let Ok(json) = serde_json::to_string_pretty(&merged) {
                let _ = fs::write(&modes_path, json + "\n");
            }
        }
        Ok(())
    }

    /// Streaming `.apk` / `.tar.gz` extractor handling concatenated gzip tar streams directly from disk.
    fn extract_apk_file(&self, apk_path: &Path, dest_dir: &Path) -> Result<(), String> {
        let file =
            fs::File::open(apk_path).map_err(|e| format!("open {}: {}", apk_path.display(), e))?;
        let mut reader = BufReader::new(file);
        loop {
            let buf = reader
                .fill_buf()
                .map_err(|e| format!("read {}: {}", apk_path.display(), e))?;
            if buf.len() < 2 || buf[0] != 0x1f || buf[1] != 0x8b {
                break;
            }
            let mut decoder = GzDecoder::new(&mut reader);
            self.extract_tar_reader(&mut decoder, dest_dir)?;
            // Drain any trailing zero padding blocks in this gzip member so the cursor advances
            // to the next concatenated gzip stream header.
            std::io::copy(&mut decoder, &mut std::io::sink())
                .map_err(|e| format!("gzip decode error in {}: {}", apk_path.display(), e))?;
        }
        Ok(())
    }

    /// Unpack a Debian `.deb` (`ar` archive containing `control.tar.*` + `data.tar.*`), pure Rust.
    /// Control scripts (`postinst`, `conffiles`, ...) are kept under `.graft-meta/` so that
    /// image builders can replay their declarative effects (alternatives, etc.).
    pub fn extract_deb_to_dir(&self, deb_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        if !deb_bytes.starts_with(b"!<arch>\n") {
            return Err("invalid .deb archive: missing ar magic header".to_string());
        }
        let mut pos = 8usize;
        let mut found_data = false;
        while pos + 60 <= deb_bytes.len() {
            let header = &deb_bytes[pos..pos + 60];
            pos += 60;
            let name_raw = std::str::from_utf8(&header[0..16])
                .unwrap_or("")
                .trim()
                .trim_end_matches('/')
                .to_string();
            let size_str = std::str::from_utf8(&header[48..58]).unwrap_or("0").trim();
            let size: usize = size_str
                .parse()
                .map_err(|_| format!("invalid ar member size '{}'", size_str))?;

            if pos + size > deb_bytes.len() {
                return Err("truncated .deb ar member".to_string());
            }
            let data = &deb_bytes[pos..pos + size];
            pos += size;
            if pos % 2 == 1 && pos < deb_bytes.len() {
                pos += 1; // ar 2-byte alignment padding
            }

            if name_raw.starts_with("control.tar") {
                let tar_bytes = decompress_member(&name_raw, data)?;
                extract_control_tar(&tar_bytes, &dest_dir.join(".graft-meta"))?;
            } else if name_raw.starts_with("data.tar") {
                let tar_bytes = decompress_member(&name_raw, data)?;
                self.extract_tar_bytes(&tar_bytes, dest_dir)?;
                found_data = true;
            }
        }
        if found_data {
            Ok(())
        } else {
            Err("data.tar.* not found inside .deb archive".to_string())
        }
    }

    fn extract_tar_bytes(&self, tar_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        self.extract_tar_reader(Cursor::new(tar_bytes), dest_dir)
    }

    fn extract_tar_reader<R: Read>(&self, reader: R, dest_dir: &Path) -> Result<(), String> {
        self.extract_tar_reader_stripped(reader, dest_dir, 0)
    }

    fn extract_tar_reader_stripped<R: Read>(
        &self,
        reader: R,
        dest_dir: &Path,
        strip: u32,
    ) -> Result<(), String> {
        let mut archive = Archive::new(reader);
        let entries = archive
            .entries()
            .map_err(|e| format!("tar read error: {}", e))?;

        let mut special_modes: BTreeMap<String, u32> = BTreeMap::new();
        let mut owners: BTreeMap<String, (u64, u64)> = BTreeMap::new();

        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
            let raw_path = entry
                .path()
                .map_err(|e| format!("tar path error: {}", e))?
                .into_owned();

            let Some(rel_path) = sanitize_and_strip_rel_path(&raw_path, strip) else {
                continue;
            };

            // Skip package manager metadata files (.SIGN.*, .PKGINFO, .MTREE, .BUILDINFO, .INSTALL,
            // .pre-*, .post-*, .trigger, and XBPS root props.plist/files.plist/INSTALL/REMOVE*)
            if let Some(first) = rel_path.components().next() {
                let s = first.as_os_str().to_string_lossy();
                let is_root_only = rel_path.components().count() == 1;
                if s.starts_with(".SIGN.")
                    || s == ".PKGINFO"
                    || s == ".MTREE"
                    || s == ".BUILDINFO"
                    || s == ".INSTALL"
                    || s.starts_with(".pre-")
                    || s.starts_with(".post-")
                    || s == ".trigger"
                    || (is_root_only
                        && matches!(
                            s.as_ref(),
                            "props.plist"
                                | "files.plist"
                                | "INSTALL"
                                | "REMOVE"
                                | "INSTALL.msg"
                                | "REMOVE.msg"
                        ))
                {
                    continue;
                }
            }

            // If any parent component is a symlink (e.g. Debian usrmerge `bin -> usr/bin`),
            // resolve it strictly inside `dest_dir`; refuse anything that escapes `dest_dir`.
            let target_path = if has_symlink_ancestor(dest_dir, &rel_path) {
                match resolve_entry_in_root(dest_dir, &rel_path) {
                    Some(resolved) => resolved,
                    None => {
                        eprintln!(
                            "  [warn] skipping archive entry '{}' (symlink escapes package root)",
                            rel_path.display()
                        );
                        continue;
                    }
                }
            } else {
                dest_dir.join(&rel_path)
            };
            let entry_type = entry.header().entry_type();
            let uid = entry.header().uid().unwrap_or(0);
            let gid = entry.header().gid().unwrap_or(0);
            if (uid != 0 || gid != 0)
                && matches!(
                    entry_type,
                    EntryType::Directory | EntryType::Regular | EntryType::Symlink
                )
            {
                owners.insert(rel_path.to_string_lossy().to_string(), (uid, gid));
            }
            let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            if (raw_mode & 0o7000) != 0 {
                special_modes.insert(rel_path.to_string_lossy().to_string(), raw_mode);
            }
            let mode = raw_mode & 0o777;

            match entry_type {
                EntryType::Directory => {
                    if let Ok(m) = target_path.symlink_metadata() {
                        if !m.file_type().is_dir() && !m.file_type().is_symlink() {
                            remove_any(&target_path);
                        }
                    }
                    fs::create_dir_all(&target_path)
                        .map_err(|e| format!("mkdir {}: {}", target_path.display(), e))?;
                }
                EntryType::Regular => {
                    if let Some(parent) = target_path.parent() {
                        fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {}", e))?;
                    }
                    let obj_path = self
                        .store_object_from_reader(&mut entry, mode)
                        .map_err(|e| format!("store entry {}: {}", rel_path.display(), e))?;
                    if target_path.symlink_metadata().is_ok() {
                        remove_any(&target_path);
                    }
                    if fs::hard_link(&obj_path, &target_path).is_err() {
                        fs::copy(&obj_path, &target_path)
                            .map_err(|e| format!("copy object: {}", e))?;
                    }
                }
                EntryType::Symlink => {
                    if let Ok(Some(link_target)) = entry.link_name() {
                        if let Some(parent) = target_path.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("mkdir symlink parent: {}", e))?;
                        }
                        if target_path.symlink_metadata().is_ok() {
                            remove_any(&target_path);
                        }
                        symlink(link_target.as_ref(), &target_path).map_err(|e| {
                            format!(
                                "symlink {} -> {}: {}",
                                target_path.display(),
                                link_target.display(),
                                e
                            )
                        })?;
                    }
                }
                EntryType::Link => {
                    if let Ok(Some(link_target)) = entry.link_name() {
                        if let Some(link_rel) =
                            sanitize_and_strip_rel_path(link_target.as_ref(), strip)
                        {
                            let src = if has_symlink_ancestor(dest_dir, &link_rel) {
                                match resolve_entry_in_root(dest_dir, &link_rel) {
                                    Some(p) => p,
                                    None => continue,
                                }
                            } else {
                                dest_dir.join(&link_rel)
                            };
                            if let Some(parent) = target_path.parent() {
                                fs::create_dir_all(parent)
                                    .map_err(|e| format!("mkdir hardlink parent: {}", e))?;
                            }
                            if target_path.symlink_metadata().is_ok() {
                                remove_any(&target_path);
                            }
                            let src_is_file = src.starts_with(dest_dir)
                                && fs::symlink_metadata(&src)
                                    .map(|m| m.is_file())
                                    .unwrap_or(false);
                            if src_is_file {
                                let _ = fs::hard_link(&src, &target_path);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !owners.is_empty() {
            let owners_path = dest_dir.join(".graft-owners.json");
            let mut merged: BTreeMap<String, (u64, u64)> = fs::read_to_string(&owners_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            merged.extend(owners);
            if let Ok(json) = serde_json::to_string_pretty(&merged) {
                let _ = fs::write(&owners_path, json + "\n");
            }
        }
        if !special_modes.is_empty() {
            let modes_path = dest_dir.join(".graft-modes.json");
            let mut merged: BTreeMap<String, u32> = fs::read_to_string(&modes_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            merged.extend(special_modes);
            if let Ok(json) = serde_json::to_string_pretty(&merged) {
                let _ = fs::write(&modes_path, json + "\n");
            }
        }
        Ok(())
    }

    /// Reads any recorded special permission bits (`0o7000`: setuid/setgid/sticky) for an unpacked CAS package.
    pub fn load_package_special_modes(&self, pkg_sha256: &str) -> BTreeMap<String, u32> {
        let p = self.package_dir(pkg_sha256).join(".graft-modes.json");
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Reads recorded non-root ownership (`uid`, `gid`) for files of an unpacked CAS package.
    pub fn load_package_owners(&self, pkg_sha256: &str) -> BTreeMap<String, (u64, u64)> {
        let p = self.package_dir(pkg_sha256).join(".graft-owners.json");
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Reads recorded POSIX file capabilities (from RPM `FILECAPS`) for an unpacked CAS package.
    pub fn load_package_file_caps(&self, pkg_sha256: &str) -> BTreeMap<String, String> {
        let p = self.package_dir(pkg_sha256).join(".graft-caps.json");
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Re-hashes every CAS object and reports blobs whose content no longer matches their name
    /// (e.g. because a hardlinked copy was written to in place). With `repair`, every package
    /// and env that shares a corrupted inode is removed (it will be re-fetched on next use) and
    /// the corrupted blobs are deleted.
    pub fn verify(&self, repair: bool) -> Result<VerifyReport, String> {
        use std::collections::BTreeSet;
        use std::os::unix::fs::MetadataExt;
        let mut report = VerifyReport {
            repaired: repair,
            ..Default::default()
        };
        let mut bad_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
        if let Ok(shards) = fs::read_dir(self.root.join("objects")) {
            for shard in shards.flatten() {
                let Ok(objs) = fs::read_dir(shard.path()) else {
                    continue;
                };
                for obj in objs.flatten() {
                    let name = obj.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') || name.len() < 64 {
                        continue;
                    }
                    let Ok(meta) = obj.metadata() else { continue };
                    if !meta.is_file() {
                        continue;
                    }
                    report.objects_checked += 1;
                    if sha256_file(&obj.path())? != name[..64] {
                        bad_inodes.insert((meta.dev(), meta.ino()));
                        report.corrupted_objects.push(obj.path());
                    }
                }
            }
        }
        // Also verify every cached build output directory against its `.graft-ca-hash` marker!
        if let Ok(rd) = fs::read_dir(self.root.join("builds")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let bdir = entry.path();
                let out_dir = bdir.join("out");
                let marker = bdir.join(".graft-ca-hash");
                if !out_dir.is_dir() || !marker.is_file() {
                    continue;
                }
                report.builds_checked += 1;
                let expected = fs::read_to_string(&marker).unwrap_or_default();
                let expected = expected.trim();
                let actual = crate::builder::hash_path_tree(&out_dir).unwrap_or_default();
                if expected.is_empty() || actual != expected {
                    report.corrupted_builds.push(bdir);
                }
            }
        }

        if !repair || (bad_inodes.is_empty() && report.corrupted_builds.is_empty()) {
            return Ok(report);
        }
        if !bad_inodes.is_empty() {
            for (sub, counter) in [("packages", 0usize), ("envs", 1usize)] {
                let Ok(rd) = fs::read_dir(self.root.join(sub)) else {
                    continue;
                };
                for entry in rd.flatten() {
                    if tree_contains_inode(&entry.path(), &bad_inodes) {
                        remove_any(&entry.path());
                        if counter == 0 {
                            report.removed_packages += 1;
                        } else {
                            report.removed_envs += 1;
                        }
                    }
                }
            }
            for obj in &report.corrupted_objects {
                let _ = fs::remove_file(obj);
            }
        }
        for bdir in &report.corrupted_builds {
            remove_any(bdir);
            report.removed_builds += 1;
        }
        Ok(report)
    }

    fn normalize_ro_mode(mode: u32) -> u32 {
        // Strip all write bits (e.g. 0755 -> 0555, 0644 -> 0444) so hardlinked CAS blobs
        // are immutable at the kernel level and can never be corrupted in place.
        let ro_mode = (mode & 0o777) & !0o222;
        if (ro_mode & 0o400) == 0 {
            ro_mode | 0o444
        } else {
            ro_mode
        }
    }

    fn store_object_from_reader<R: Read>(
        &self,
        reader: &mut R,
        mode: u32,
    ) -> Result<PathBuf, String> {
        let objects_root = self.root.join("objects");
        fs::create_dir_all(&objects_root).map_err(|e| format!("mkdir objects: {}", e))?;
        let tmp = objects_root.join(format!(".tmp-stream-{}", next_tmp_tag()));
        let mut hasher = Sha256::new();
        {
            let mut file =
                fs::File::create(&tmp).map_err(|e| format!("create temp CAS object: {}", e))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        let _ = fs::remove_file(&tmp);
                        return Err(format!("read CAS stream: {}", e));
                    }
                };
                hasher.update(&buf[..n]);
                if let Err(e) = file.write_all(&buf[..n]) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write CAS object: {}", e));
                }
            }
            if let Err(e) = file.flush() {
                let _ = fs::remove_file(&tmp);
                return Err(format!("flush CAS object: {}", e));
            }
        }
        let hash = hex::encode(hasher.finalize());
        let shard = &hash[..2];
        let dir = objects_root.join(shard);
        fs::create_dir_all(&dir).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("mkdir objects shard: {}", e)
        })?;
        let ro_mode = Self::normalize_ro_mode(mode);
        let obj_path = dir.join(format!("{}-{:03o}", hash, ro_mode));
        if obj_path.exists() {
            let _ = fs::remove_file(&tmp);
        } else {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(ro_mode));
            if fs::rename(&tmp, &obj_path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
        Ok(obj_path)
    }

    #[cfg(test)]
    fn store_object(&self, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
        let hash = sha256_hex(bytes);
        let shard = &hash[..2];
        let dir = self.root.join("objects").join(shard);
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir objects shard: {}", e))?;
        let ro_mode = Self::normalize_ro_mode(mode);
        let obj_path = dir.join(format!("{}-{:03o}", hash, ro_mode));
        if !obj_path.exists() {
            let tmp = dir.join(format!(".tmp-{}-{}", hash, next_tmp_tag()));
            fs::write(&tmp, bytes).map_err(|e| format!("write CAS object: {}", e))?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(ro_mode));
            if fs::rename(&tmp, &obj_path).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        }
        Ok(obj_path)
    }

    /// Compose multiple unpacked CAS packages into a single zero-copy (hardlinked) virtual FHS rootfs.
    pub fn materialize_fhs_env(
        &self,
        domain_key: &str,
        packages: &[LockedPackage],
    ) -> Result<(String, PathBuf), String> {
        let mut hasher = Sha256::new();
        // v2: usrmerge-preserving layout (distro `bin -> usr/bin` symlinks are kept)
        hasher.update(b"GRAFT-ENV-V2\n");
        hasher.update(domain_key.as_bytes());
        hasher.update(b"\n");
        let mut sorted_shas: Vec<&str> = packages.iter().map(|p| p.sha256.as_str()).collect();
        sorted_shas.sort();
        for sha in &sorted_shas {
            hasher.update(sha.as_bytes());
            hasher.update(b"\n");
        }
        // Include declarative package alternatives (Void XBPS) in the env hash when present.
        let mut alt_pkgs: Vec<&LockedPackage> = packages
            .iter()
            .filter(|p| !p.alternatives.is_empty())
            .collect();
        if !alt_pkgs.is_empty() {
            alt_pkgs.sort_by(|a, b| a.name.cmp(&b.name));
            hasher.update(b"GRAFT-ALTERNATIVES\n");
            for pkg in alt_pkgs {
                hasher.update(pkg.name.as_bytes());
                hasher.update(b"\n");
                for (group, entries) in &pkg.alternatives {
                    hasher.update(group.as_bytes());
                    hasher.update(b":");
                    for entry in entries {
                        hasher.update(entry.as_bytes());
                        hasher.update(b";");
                    }
                    hasher.update(b"\n");
                }
            }
        }
        // Include remote archive mount prefixes and strip counts when present.
        let mut archive_pkgs: Vec<&LockedPackage> = packages
            .iter()
            .filter(|p| p.strip > 0 || p.prefix.is_some())
            .collect();
        if !archive_pkgs.is_empty() {
            archive_pkgs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.sha256.cmp(&b.sha256)));
            hasher.update(b"GRAFT-ARCHIVES-V1\n");
            for pkg in archive_pkgs {
                hasher.update(pkg.name.as_bytes());
                hasher.update(b"\0");
                hasher.update(pkg.sha256.as_bytes());
                hasher.update(b"\0");
                hasher.update(pkg.strip.to_string().as_bytes());
                hasher.update(b"\0");
                if let Some(ref pref) = pkg.prefix {
                    hasher.update(pref.as_bytes());
                }
                hasher.update(b"\n");
            }
        }
        let env_hash = hex::encode(hasher.finalize())[..24].to_string();
        let env_dir = self.root.join("envs").join(&env_hash);
        let rootfs = env_dir.join("rootfs");
        let marker = env_dir.join(".graft-complete");
        gcroots::note_env(&self.root, &env_hash);

        if marker.exists() {
            apply_package_alternatives(&rootfs, packages);
            ensure_fhs_compat_symlinks(&rootfs);
            return Ok((env_hash, rootfs));
        }

        // Stage into a temporary directory and commit atomically so interrupted runs never leave
        // a half-built FHS environment behind.
        let tmp_env = self
            .root
            .join("envs")
            .join(format!(".tmp-{}-{}", env_hash, next_tmp_tag()));
        if tmp_env.exists() {
            let _ = fs::remove_dir_all(&tmp_env);
        }
        let tmp_rootfs = tmp_env.join("rootfs");
        fs::create_dir_all(&tmp_rootfs).map_err(|e| format!("mkdir rootfs: {}", e))?;

        let mut archive_mounts: Vec<(PathBuf, PathBuf)> = Vec::new();
        for pkg in packages {
            let pkg_dir = self.ensure_locked_package(pkg)?;
            if let Some(ref pref) = pkg.prefix {
                let Some(pref_rel) = sanitize_rel_path(Path::new(pref)) else {
                    return Err(format!("invalid archive prefix '{}'", pref));
                };
                let dst = tmp_rootfs.join(&pref_rel);
                fs::create_dir_all(&dst)
                    .map_err(|e| format!("mkdir archive prefix {}: {}", dst.display(), e))?;
                link_tree(&pkg_dir, &dst, &tmp_rootfs)?;
                archive_mounts.push((pref_rel, dst));
            } else {
                link_tree(&pkg_dir, &tmp_rootfs, &tmp_rootfs)?;
            }
        }

        // Only create FHS dirs the packages didn't provide (as dirs *or* usrmerge symlinks)
        for dir in [
            "bin",
            "usr/bin",
            "lib",
            "usr/lib",
            "etc",
            "tmp",
            "proc",
            "dev",
            "work",
            "graft-shims",
        ] {
            let p = tmp_rootfs.join(dir);
            if p.symlink_metadata().is_err() {
                fs::create_dir_all(&p).map_err(|e| format!("mkdir fhs {}: {}", dir, e))?;
            }
        }

        for (pref_rel, mounted_dir) in &archive_mounts {
            link_archive_bins(&tmp_rootfs, pref_rel, mounted_dir)?;
        }

        apply_package_alternatives(&tmp_rootfs, packages);
        ensure_fhs_compat_symlinks(&tmp_rootfs);

        let etc_passwd = tmp_rootfs.join("etc/passwd");
        if etc_passwd.symlink_metadata().is_err() {
            let _ = fs::write(&etc_passwd, "root:x:0:0:root:/root:/bin/sh\n");
        }
        let etc_group = tmp_rootfs.join("etc/group");
        if etc_group.symlink_metadata().is_err() {
            let _ = fs::write(&etc_group, "root:x:0:\n");
        }

        fs::write(tmp_env.join(".graft-complete"), &env_hash)
            .map_err(|e| format!("write env marker: {}", e))?;

        if env_dir.exists() {
            let _ = fs::remove_dir_all(&env_dir);
        }
        if let Err(e) = fs::rename(&tmp_env, &env_dir) {
            // Another process may have materialized the identical immutable env concurrently.
            if marker.exists() {
                let _ = fs::remove_dir_all(&tmp_env);
            } else {
                let _ = fs::remove_dir_all(&tmp_env);
                return Err(format!("commit env {}: {}", env_dir.display(), e));
            }
        }
        Ok((env_hash, rootfs))
    }

    pub fn stats(&self) -> StoreStats {
        let package_count = count_entries(&self.root.join("packages"));
        let env_count = count_entries(&self.root.join("envs"));
        let build_count = count_entries(&self.root.join("builds"));
        let mut object_count = 0usize;
        let mut objects_bytes = 0u64;

        if let Ok(shards) = fs::read_dir(self.root.join("objects")) {
            for shard in shards.flatten() {
                if let Ok(objs) = fs::read_dir(shard.path()) {
                    for obj in objs.flatten() {
                        if let Ok(meta) = obj.metadata() {
                            if meta.is_file() {
                                object_count += 1;
                                objects_bytes += meta.len();
                            }
                        }
                    }
                }
            }
        }

        let mut index_cache_files = 0usize;
        let mut index_cache_bytes = 0u64;
        if let Ok(entries) = fs::read_dir(self.root.join("indices")) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        index_cache_files += 1;
                        index_cache_bytes += meta.len();
                    }
                }
            }
        }

        StoreStats {
            package_count,
            object_count,
            env_count,
            build_count,
            objects_bytes,
            index_cache_files,
            index_cache_bytes,
        }
    }

    /// Removes cached upstream registry index files under `<store>/indices` without touching
    /// installed CAS blobs, packages, environments, or builds.
    pub fn clean_index_cache(&self) -> Result<(usize, u64), String> {
        let dir = self.root.join("indices");
        let mut removed = 0usize;
        let mut reclaimed = 0u64;
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(meta) = path.symlink_metadata() {
                    if meta.is_file() || meta.file_type().is_symlink() {
                        reclaimed += meta.len();
                        fs::remove_file(&path)
                            .map_err(|e| format!("remove {}: {}", path.display(), e))?;
                        removed += 1;
                    } else if meta.is_dir() {
                        fs::remove_dir_all(&path)
                            .map_err(|e| format!("remove dir {}: {}", path.display(), e))?;
                        removed += 1;
                    }
                }
            }
        }
        Ok((removed, reclaimed))
    }

    /// Garbage-collects unreferenced `envs/`, `builds/`, `packages/`, and orphaned CAS blobs in `objects/`.
    /// `live_pkg_shas`, `live_env_hashes`, and `live_build_hashes` specify the root set to preserve.
    pub fn gc(
        &self,
        live_pkg_shas: &std::collections::BTreeSet<String>,
        live_env_hashes: &std::collections::BTreeSet<String>,
        live_build_hashes: &std::collections::BTreeSet<String>,
        dry_run: bool,
    ) -> Result<GcReport, String> {
        use std::os::unix::fs::MetadataExt;
        let _lock = if !dry_run {
            Some(StoreLock::acquire(self.root.join(".gc.lock"))?)
        } else {
            None
        };
        let mut report = GcReport::default();

        // 1. Remove unreferenced materialized FHS envs
        if let Ok(rd) = fs::read_dir(self.root.join("envs")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || live_env_hashes.contains(&name) {
                    continue;
                }
                report.removed_envs += 1;
                if !dry_run {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }

        // 2. Remove unreferenced custom builds
        if let Ok(rd) = fs::read_dir(self.root.join("builds")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || live_build_hashes.contains(&name) {
                    continue;
                }
                report.removed_builds += 1;
                if !dry_run {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }

        // 3. Remove unreferenced unpacked packages
        if let Ok(rd) = fs::read_dir(self.root.join("packages")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let is_live = live_pkg_shas.contains(&name)
                    || name
                        .split_once("-strip")
                        .is_some_and(|(base, _)| live_pkg_shas.contains(base));
                if name.starts_with('.') || is_live {
                    continue;
                }
                report.removed_packages += 1;
                if !dry_run {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }

        // 4. Remove orphaned CAS objects whose hardlink count dropped to 1 (only in objects/)
        //    and clean up stale `.tmp-*` leftovers from interrupted runs.
        if let Ok(shards) = fs::read_dir(self.root.join("objects")) {
            for shard in shards.flatten() {
                if let Ok(objs) = fs::read_dir(shard.path()) {
                    for obj in objs.flatten() {
                        let name = obj.file_name().to_string_lossy().to_string();
                        if name.starts_with(".tmp-") {
                            if !dry_run {
                                let _ = fs::remove_file(obj.path());
                            }
                            continue;
                        }
                        if let Ok(meta) = obj.metadata() {
                            if meta.is_file() && meta.nlink() <= 1 {
                                report.removed_objects += 1;
                                report.reclaimed_bytes += meta.len();
                                if !dry_run {
                                    let _ = fs::remove_file(obj.path());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !dry_run {
            let stale_cutoff = std::time::Duration::from_secs(120);
            // `objects/` root holds `.tmp-stream-*` blobs being hashed before their shard is known.
            for sub in ["packages", "envs", "builds", "objects"] {
                if let Ok(rd) = fs::read_dir(self.root.join(sub)) {
                    for entry in rd.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if name.starts_with(".tmp-") {
                            let is_stale = entry
                                .metadata()
                                .and_then(|m| m.modified())
                                .ok()
                                .and_then(|mt| mt.elapsed().ok())
                                .map(|age| age > stale_cutoff)
                                .unwrap_or(false);
                            if is_stale {
                                remove_any(&entry.path());
                            }
                        }
                    }
                }
            }
        }

        Ok(report)
    }
}

/// Parses one XBPS `alternatives` entry (`<link>:<target>`) into `(rel_link_path, symlink_target)`.
///
/// Follows `xbps-alternatives` rules:
/// - If `<link>` starts with `/`, the symlink is created at `<rootfs>/<link>`.
/// - Otherwise `<link>` is placed in the same directory as `<target>` (e.g. `sh:/usr/bin/dash`
///   creates `usr/bin/sh -> /usr/bin/dash`, `awk.1:/usr/share/man/man1/gawk.1` creates
///   `usr/share/man/man1/awk.1 -> /usr/share/man/man1/gawk.1`).
/// - Entries containing `..` components are rejected so symlinks cannot escape `rootfs`.
pub fn resolve_alternative_entry(raw: &str) -> Option<(PathBuf, String)> {
    let (link_raw, target_raw) = raw.split_once(':')?;
    let link_s = link_raw.trim();
    let target_s = target_raw.trim();
    if link_s.is_empty() || target_s.is_empty() {
        return None;
    }
    // Reject parent traversal in either side.
    let target_rel = sanitize_rel_path(Path::new(target_s))?;
    let link_path = if link_s.starts_with('/') {
        sanitize_rel_path(Path::new(link_s))?
    } else {
        let link_rel = sanitize_rel_path(Path::new(link_s))?;
        match target_rel.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(link_rel),
            _ => link_rel,
        }
    };
    let link_target = if target_s.starts_with('/') {
        format!("/{}", target_rel.to_string_lossy())
    } else {
        target_rel.to_string_lossy().to_string()
    };
    Some((link_path, link_target))
}

/// Applies declarative package `alternatives` symlinks (Void Linux XBPS `alternatives` dict)
/// inside `rootfs`. When several packages provide the same group, the alphabetically first
/// package name owns it.
///
/// This intentionally differs from `xbps-alternatives`, where the first package *installed*
/// owns a group: graft has no install order, so name order keeps the rootfs reproducible. As a
/// result the owner can differ from a real Void system (e.g. with both `bash` and `dash`, `sh`
/// points to `bash` here). Existing files are never overwritten.
pub fn apply_package_alternatives(rootfs: &Path, packages: &[LockedPackage]) {
    let mut alt_pkgs: Vec<&LockedPackage> = packages
        .iter()
        .filter(|p| !p.alternatives.is_empty())
        .collect();
    if alt_pkgs.is_empty() {
        return;
    }
    alt_pkgs.sort_by(|a, b| a.name.cmp(&b.name));

    let mut claimed_groups = std::collections::BTreeSet::new();
    for pkg in alt_pkgs {
        for (group, entries) in &pkg.alternatives {
            if !claimed_groups.insert(group.as_str()) {
                continue;
            }
            for raw in entries {
                let Some((rel_link, link_target)) = resolve_alternative_entry(raw) else {
                    continue;
                };
                let dst = if has_symlink_ancestor(rootfs, &rel_link) {
                    match resolve_entry_in_root(rootfs, &rel_link) {
                        Some(p) => p,
                        None => continue,
                    }
                } else {
                    rootfs.join(&rel_link)
                };
                if dst.symlink_metadata().is_ok() {
                    continue;
                }
                if let Some(parent) = dst.parent() {
                    if parent.symlink_metadata().is_err() && fs::create_dir_all(parent).is_err() {
                        continue;
                    }
                }
                let _ = symlink(&link_target, &dst);
            }
        }
    }
}

fn ensure_fhs_compat_symlinks(rootfs: &Path) {
    // Mount points used by the bwrap / unshare runtime and builder (`--ro-bind rootfs /` cannot create them)
    // `nix/store` is the overlay target for `isolate nix.<pkg>` tools (see `runtime::NIX_STORE_MANIFEST`).
    for d in [
        "work",
        "out",
        "tmp",
        "var/tmp",
        "proc",
        "dev",
        "inputs",
        "graft-shims",
        "graft-envs",
        "graft-scripts",
        "graft-out",
        "graft-host",
        "nix/store",
    ] {
        let p = rootfs.join(d);
        if p.symlink_metadata().is_err() {
            let _ = fs::create_dir_all(&p);
        }
    }
    // Pre-create empty bind-mount targets under `/dev` so unshare sandboxes can bind host
    // character devices directly onto a read-only rootfs without mounting a `nodev` tmpfs.
    if rootfs.join("dev").is_dir() {
        // `kvm` is bound only in dev shells, when the host has it (QEMU guests at native speed).
        for node in ["null", "zero", "urandom", "random", "full", "tty", "kvm"] {
            let p = rootfs.join("dev").join(node);
            if p.symlink_metadata().is_err() {
                let _ = fs::write(&p, b"");
            }
        }
        // `/dev/pts` (bind target for the host's devpts, so `tty`/`ttyname` work) and `ptmx`.
        let pts = rootfs.join("dev/pts");
        if pts.symlink_metadata().is_err() {
            let _ = fs::create_dir_all(&pts);
        }
        for (name, target) in [
            ("ptmx", "pts/ptmx"),
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            let p = rootfs.join("dev").join(name);
            if p.symlink_metadata().is_err() {
                let _ = symlink(target, &p);
            }
        }
    }
    let resolv = rootfs.join("etc/resolv.conf");
    if resolv.symlink_metadata().is_err() && rootfs.join("etc").is_dir() {
        let _ = fs::write(&resolv, b"");
    }

    // Only populate busybox applets if busybox is actually installed as a real file (not a host symlink).
    if rootfs
        .join("bin/busybox")
        .symlink_metadata()
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        for applet in [
            "sh", "ash", "env", "ls", "cat", "echo", "mkdir", "rm", "cp", "mv", "grep", "sed",
            "awk", "tr", "uname", "pwd", "head", "tail", "wc", "sort", "uniq", "chmod", "touch",
            "dirname", "basename",
        ] {
            let link_path = rootfs.join("bin").join(applet);
            if link_path.symlink_metadata().is_err() {
                let _ = symlink("busybox", &link_path);
            }
        }
    }

    // Ensure `/bin/sh` exists (prefer Debian bash/dash before busybox)
    let bin_sh = rootfs.join("bin/sh");
    if bin_sh.symlink_metadata().is_err() {
        for (check_rel, target) in [
            ("usr/bin/bash", "/usr/bin/bash"),
            ("bin/bash", "/bin/bash"),
            ("usr/bin/dash", "/usr/bin/dash"),
            ("bin/dash", "/bin/dash"),
            ("usr/bin/busybox", "/usr/bin/busybox"),
            ("bin/busybox", "/bin/busybox"),
            ("usr/bin/sh", "/usr/bin/sh"),
        ] {
            if rootfs.join(check_rel).symlink_metadata().is_ok() {
                let _ = symlink(target, &bin_sh);
                break;
            }
        }
    }

    // Ensure glibc dynamic linker compatibility symlinks for x86_64 and aarch64
    let ld_x86 = rootfs.join("lib64/ld-linux-x86-64.so.2");
    if ld_x86.symlink_metadata().is_err() {
        for cand in [
            "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "usr/lib64/ld-linux-x86-64.so.2",
        ] {
            if rootfs.join(cand).symlink_metadata().is_ok() {
                if let Some(parent) = ld_x86.parent() {
                    if parent.symlink_metadata().is_err() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                let _ = symlink(format!("/{}", cand), &ld_x86);
                break;
            }
        }
    }
    let ld_arm64 = rootfs.join("lib/ld-linux-aarch64.so.1");
    if ld_arm64.symlink_metadata().is_err() {
        for cand in [
            "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            "usr/lib/ld-linux-aarch64.so.1",
        ] {
            if rootfs.join(cand).symlink_metadata().is_ok() {
                if let Some(parent) = ld_arm64.parent() {
                    if parent.symlink_metadata().is_err() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                let _ = symlink(format!("/{}", cand), &ld_arm64);
                break;
            }
        }
    }

    // Debian Trixie usrmerge compatibility: `libc.so` linker script references `/lib/<arch>-linux-gnu/libc.so.6`
    for multiarch in ["x86_64-linux-gnu", "aarch64-linux-gnu"] {
        let usr_ma = rootfs.join("usr/lib").join(multiarch);
        let lib_ma = rootfs.join("lib").join(multiarch);
        if usr_ma.symlink_metadata().is_ok() && lib_ma.symlink_metadata().is_err() {
            let _ = symlink(format!("/usr/lib/{}", multiarch), &lib_ma);
        }
    }

    let py3 = rootfs.join("usr/bin/python3");
    if py3.symlink_metadata().is_err() {
        if let Ok(rd) = fs::read_dir(rootfs.join("usr/bin")) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("python3.") && !name.ends_with("-config") {
                    let _ = symlink(&name, &py3);
                    break;
                }
            }
        }
    }

    // Standard Debian alternative symlinks (normally created by `update-alternatives` postinst)
    // so compilers (`cc`/`c++`), `awk`, `vim`/`vi`, `pager`, and `which` work out of the box.
    // Debian's `debianutils` ships only `/usr/bin/which.debianutils`; tools such as Ruby's
    // `extconf.rb` shell out to a bare `which`.
    for (link_name, candidates) in [
        ("cc", &["gcc", "clang"][..]),
        ("c++", &["g++", "clang++"][..]),
        ("awk", &["gawk", "mawk", "nawk"][..]),
        ("vim", &["vim.basic", "vim.nox", "vim.gtk3", "vim.tiny"][..]),
        ("vi", &["vim", "vim.basic", "vim.tiny", "nvi"][..]),
        ("pager", &["less", "more"][..]),
        ("which", &["which.debianutils"][..]),
    ] {
        let dst = rootfs.join("usr/bin").join(link_name);
        if dst.symlink_metadata().is_err() && rootfs.join("usr/bin").is_dir() {
            for cand in candidates {
                if rootfs.join("usr/bin").join(cand).symlink_metadata().is_ok() {
                    let _ = symlink(cand, &dst);
                    break;
                }
            }
        }
    }

    // Deterministic pure-Rust CA certificate bundle synthesis (replaces Debian `update-ca-certificates`
    // postinst) so TLS/HTTPS works out of the box for curl, git, cargo, python, node, etc.
    synthesize_ca_bundle(rootfs);
}

fn synthesize_ca_bundle(rootfs: &Path) {
    let ca_src = rootfs.join("usr/share/ca-certificates");
    if !ca_src.is_dir() {
        return;
    }
    let bundle_path = rootfs.join("etc/ssl/certs/ca-certificates.crt");
    if bundle_path
        .symlink_metadata()
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
    {
        return;
    }
    let mut crt_files: Vec<PathBuf> = Vec::new();
    collect_crt_files(&ca_src, &mut crt_files);
    crt_files.sort();

    let mut bundle = Vec::new();
    for crt in crt_files {
        if let Ok(bytes) = fs::read(&crt) {
            bundle.extend_from_slice(&bytes);
            if !bytes.ends_with(b"\n") {
                bundle.push(b'\n');
            }
        }
    }
    if bundle.is_empty() {
        // Arch-family (`ca-certificates-mozilla`): anchors ship in p11-kit trust format and the
        // PEM bundle is normally generated by the `update-ca-trust` install hook.
        let mut trust_files: Vec<PathBuf> = fs::read_dir(ca_src.join("trust-source"))
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().map(|e| e == "p11-kit").unwrap_or(false))
                    .collect()
            })
            .unwrap_or_default();
        trust_files.sort();
        for f in trust_files {
            if let Ok(text) = fs::read_to_string(&f) {
                bundle.extend_from_slice(p11kit_trusted_pems(&text).as_bytes());
            }
        }
    }
    if bundle.is_empty() {
        return;
    }
    if let Some(parent) = bundle_path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if write_file_unlinked(&bundle_path, &bundle).is_ok() {
        let _ = fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o444));
        let cert_pem = rootfs.join("etc/ssl/cert.pem");
        if cert_pem.symlink_metadata().is_err() {
            let _ = symlink("certs/ca-certificates.crt", &cert_pem);
        }
    }
}

/// PEM certificates of the trusted certificate objects in a p11-kit trust file.
fn p11kit_trusted_pems(text: &str) -> String {
    let mut out = String::new();
    for obj in text.split("[p11-kit-object-v1]").skip(1) {
        // Certificate objects carry an embedded PEM certificate (their `class:` line is optional);
        // extension objects carry public keys instead.
        let trusted = obj.lines().any(|l| l.trim() == "trusted: true");
        if !trusted {
            continue;
        }
        if let (Some(start), Some(end)) = (
            obj.find("-----BEGIN CERTIFICATE-----"),
            obj.find("-----END CERTIFICATE-----"),
        ) {
            if end > start {
                out.push_str(&obj[start..end + "-----END CERTIFICATE-----".len()]);
                out.push('\n');
            }
        }
    }
    out
}

fn collect_crt_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = p.symlink_metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect_crt_files(&p, out);
        } else if meta.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("crt") || e.eq_ignore_ascii_case("pem"))
                .unwrap_or(false)
        {
            out.push(p);
        }
    }
}

fn count_entries(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                .count()
        })
        .unwrap_or(0)
}

/// Resolves `path` (inside `root`) through symlinked *directories* without ever leaving `root`:
/// absolute link targets are re-rooted, so `lib64 -> /usr/lib64` never touches the host.
pub fn resolve_dir_in_root(root: &Path, path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    for _ in 0..16 {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return cur;
        };
        if !meta.file_type().is_symlink() {
            return cur;
        }
        let Ok(target) = fs::read_link(&cur) else {
            return cur;
        };
        let next = if target.is_absolute() {
            root.join(target.strip_prefix("/").unwrap_or(&target))
        } else {
            cur.parent().unwrap_or(root).join(&target)
        };
        // Normalize `..` lexically and refuse to escape the root
        let mut norm = PathBuf::new();
        for c in next.components() {
            match c {
                Component::ParentDir => {
                    norm.pop();
                }
                Component::CurDir => {}
                other => norm.push(other.as_os_str()),
            }
        }
        if !norm.starts_with(root) {
            return root.join("__graft_escaped_symlink__");
        }
        cur = norm;
    }
    cur
}

/// Hardlinks the tree `src` into `dst` (both inside composed rootfs `root`), usrmerge-aware:
/// - a directory in `src` landing on a symlink in `dst` is merged into the symlink's target
///   (resolved inside `root`)
/// - a symlink in `src` landing on a real directory in `dst` (e.g. `bin -> usr/bin` after some
///   package created `bin/`) moves the directory's content into the target, then becomes the link
pub fn link_tree(src: &Path, dst: &Path, root: &Path) -> Result<(), String> {
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {}", e))?;
        let fname = entry.file_name();
        if is_graft_metadata_name(&fname) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&fname);
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("lstat {}: {}", src_path.display(), e))?;
        let ft = meta.file_type();
        let dst_meta = dst_path.symlink_metadata().ok();

        if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)
                .map_err(|e| format!("read_link {}: {}", src_path.display(), e))?;
            if let Some(dm) = &dst_meta {
                if dm.file_type().is_dir() {
                    // usrmerge: fold the existing real dir into the link target, then link
                    let tmp_link = dst.join(format!(".graft-tmp-link-{}", fname.to_string_lossy()));
                    let _ = fs::remove_file(&tmp_link);
                    symlink(&link_target, &tmp_link)
                        .map_err(|e| format!("symlink {}: {}", tmp_link.display(), e))?;
                    let target_dir = resolve_dir_in_root(root, &tmp_link);
                    let _ = fs::remove_file(&tmp_link);
                    if target_dir.starts_with(root) && target_dir != dst_path {
                        fs::create_dir_all(&target_dir)
                            .map_err(|e| format!("mkdir {}: {}", target_dir.display(), e))?;
                        move_tree_into(&dst_path, &target_dir)?;
                        let _ = fs::remove_dir_all(&dst_path);
                    } else {
                        continue;
                    }
                } else {
                    let _ = fs::remove_file(&dst_path);
                }
            }
            let _ = symlink(&link_target, &dst_path);
        } else if ft.is_dir() {
            let real_dst = match &dst_meta {
                Some(dm) if dm.file_type().is_symlink() => resolve_dir_in_root(root, &dst_path),
                Some(dm) if dm.is_file() => {
                    let _ = fs::remove_file(&dst_path);
                    dst_path.clone()
                }
                _ => dst_path.clone(),
            };
            if !real_dst.starts_with(root)
                || real_dst
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n == "__graft_escaped_symlink__")
                    .unwrap_or(false)
            {
                continue;
            }
            fs::create_dir_all(&real_dst)
                .map_err(|e| format!("mkdir {}: {}", real_dst.display(), e))?;
            link_tree(&src_path, &real_dst, root)?;
        } else if ft.is_file() {
            if let Some(dm) = &dst_meta {
                if dm.is_dir() {
                    let _ = fs::remove_dir_all(&dst_path);
                } else {
                    let _ = fs::remove_file(&dst_path);
                }
            }
            if fs::hard_link(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|e| format!("copy {}: {}", src_path.display(), e))?;
            }
        }
    }
    Ok(())
}

/// Moves (renames) every entry of `from` into `to`, merging directories.
fn move_tree_into(from: &Path, to: &Path) -> Result<(), String> {
    let Ok(rd) = fs::read_dir(from) else {
        return Ok(());
    };
    for e in rd.flatten() {
        let s = e.path();
        let d = to.join(e.file_name());
        let sm = s.symlink_metadata().map_err(|e| e.to_string())?;
        match d.symlink_metadata() {
            Ok(dm) if dm.is_dir() && sm.is_dir() => move_tree_into(&s, &d)?,
            Ok(_) => {
                // The usrmerge target already has this entry: keep the existing one.
            }
            Err(_) => {
                fs::rename(&s, &d).map_err(|e| format!("move {}: {}", s.display(), e))?;
            }
        }
    }
    Ok(())
}

/// Writes `contents` to `path` as a brand-new inode.
///
/// Staged rootfs trees are hardlinked from immutable CAS objects, so `fs::write` on an
/// existing path (or through a symlink such as Debian's `/etc/os-release -> ../usr/lib/os-release`)
/// would silently rewrite the shared CAS blob. This removes the directory entry first and never
/// follows a final symlink.
pub fn write_file_unlinked(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    std::io::Write::write_all(&mut f, contents.as_ref())
}

/// Resolves all parent components of `rel` inside `root` (following safe in-root symlinks such as
/// Debian usrmerge `bin -> usr/bin`). Returns `None` if any symlink escapes `root`.
fn resolve_entry_in_root(root: &Path, rel: &Path) -> Option<PathBuf> {
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return None;
    }
    let mut cur = root.to_path_buf();
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp.as_os_str());
        if cur
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            cur = resolve_dir_in_root(root, &cur);
            if !cur.starts_with(root) || cur.ends_with("__graft_escaped_symlink__") {
                return None;
            }
        }
    }
    cur.push(comps.last()?.as_os_str());
    if cur.starts_with(root) {
        Some(cur)
    } else {
        None
    }
}

fn remove_any(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => {
            let _ = fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = fs::remove_file(path);
        }
        Err(_) => {}
    }
}

/// True if any *parent* component of `rel` (below `root`) is a symlink on disk.
fn has_symlink_ancestor(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.len() <= 1 {
        return false;
    }
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

fn tree_contains_inode(dir: &Path, inodes: &std::collections::BTreeSet<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if meta.is_dir() {
            if tree_contains_inode(&entry.path(), inodes) {
                return true;
            }
        } else if meta.is_file() && inodes.contains(&(meta.dev(), meta.ino())) {
            return true;
        }
    }
    false
}

/// Decompresses an XZ stream on a scoped thread into a bounded in-memory pipe and hands the
/// decompressed bytes to `consume` as they arrive, so memory stays at `XZ_PIPE_DEPTH` chunks
/// whatever the stream size.
///
/// A decode failure truncates the pipe, so it is reported in place of `consume`'s (symptom)
/// error; when `consume` fails first, the decoder is hung up on and stops with BrokenPipe.
pub(crate) fn with_xz_stream<R, T>(
    mut reader: R,
    consume: impl FnOnce(&mut dyn Read) -> Result<T, String>,
) -> Result<T, String>
where
    R: BufRead + Send,
{
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(XZ_PIPE_DEPTH);
    std::thread::scope(|s| {
        let decoder = s.spawn(move || {
            let mut out = std::io::BufWriter::with_capacity(XZ_PIPE_CHUNK, ChannelWriter(tx));
            lzma_rs::xz_decompress(&mut reader, &mut out)
                .map_err(|e| match e {
                    lzma_rs::error::Error::IoError(io) => io,
                    other => {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string())
                    }
                })
                .and_then(|()| out.flush())
        });
        let mut pipe = ChannelReader {
            rx,
            cur: Vec::new(),
            pos: 0,
        };
        let consumed = consume(&mut pipe);
        if consumed.is_ok() {
            // Drain trailing bytes so the decoder reaches the end of the xz stream and verifies
            // its block checksums (as a full in-memory decode would have).
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        }
        drop(pipe);
        let decoded = decoder
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("xz decoder thread panicked")));
        match decoded {
            Ok(()) => consumed,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => consumed,
            Err(e) => Err(format!("xz decode error: {}", e)),
        }
    })
}

/// Streams `path` through SHA-512 and returns the lowercase hex digest.
fn sha512_file_hex(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha512};
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
    let mut hasher = Sha512::new();
    std::io::copy(&mut f, &mut hasher).map_err(|e| format!("read {}: {}", path.display(), e))?;
    Ok(hex::encode(hasher.finalize()))
}

/// Skips one RPM header structure (signature or main header), optionally 8-byte aligned.
fn skip_rpm_header<R: Read>(reader: &mut R, align_to_8: bool) -> Result<(), String> {
    let mut intro = [0u8; 16];
    reader
        .read_exact(&mut intro)
        .map_err(|e| format!("invalid .rpm header intro: {}", e))?;
    if intro[0..4] != [0x8e, 0xad, 0xe8, 0x01] || intro[4..8] != [0, 0, 0, 0] {
        return Err("invalid .rpm archive: bad header magic".to_string());
    }
    let nindex = u32::from_be_bytes([intro[8], intro[9], intro[10], intro[11]]) as u64;
    let hsize = u32::from_be_bytes([intro[12], intro[13], intro[14], intro[15]]) as u64;
    let body_len = nindex
        .checked_mul(16)
        .and_then(|v| v.checked_add(hsize))
        .ok_or_else(|| "invalid .rpm header length overflow".to_string())?;
    let pad = if align_to_8 {
        (8 - (body_len % 8)) % 8
    } else {
        0
    };
    skip_exact(reader, body_len + pad)
}

fn parse_cpio_hex(bytes: &[u8]) -> Result<u32, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "non-utf8 cpio header field".to_string())?;
    u32::from_str_radix(s, 16).map_err(|_| format!("invalid cpio hex field '{}'", s))
}

fn skip_exact<R: Read>(reader: &mut R, mut n: u64) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    while n > 0 {
        let to_read = (n as usize).min(buf.len());
        let got = reader
            .read(&mut buf[..to_read])
            .map_err(|e| format!("read error while skipping bytes: {}", e))?;
        if got == 0 {
            return Err("unexpected EOF while skipping archive bytes".to_string());
        }
        n -= got as u64;
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated cpio header",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Decompresses an `ar` member (`*.tar.xz`, `*.tar.zst`, `*.tar.gz`, or plain `*.tar`).
fn decompress_member(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if name.ends_with(".xz") || data.starts_with(b"\xfd7zXZ\x00") {
        let mut cur = Cursor::new(data);
        lzma_rs::xz_decompress(&mut cur, &mut out)
            .map_err(|e| format!("xz decode error in {}: {}", name, e))?;
    } else if name.ends_with(".zst") || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut dec = StreamingDecoder::new(Cursor::new(data))
            .map_err(|e| format!("zstd init error in {}: {}", name, e))?;
        dec.read_to_end(&mut out)
            .map_err(|e| format!("zstd decode error in {}: {}", name, e))?;
    } else if name.ends_with(".gz") || data.starts_with(&[0x1f, 0x8b]) {
        let mut dec = GzDecoder::new(Cursor::new(data));
        dec.read_to_end(&mut out)
            .map_err(|e| format!("gzip decode error in {}: {}", name, e))?;
    } else {
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// Extracts the flat Debian `control.tar` (regular files only) into `meta_dir`.
fn extract_control_tar(tar_bytes: &[u8], meta_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(meta_dir).map_err(|e| format!("mkdir {}: {}", meta_dir.display(), e))?;
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| format!("control tar read error: {}", e))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("control tar entry error: {}", e))?;
        if entry.header().entry_type() != EntryType::Regular {
            continue;
        }
        let Ok(path) = entry.path() else { continue };
        let Some(fname) = path.file_name().map(|f| f.to_os_string()) else {
            continue;
        };
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|e| format!("control tar read: {}", e))?;
        let dst = meta_dir.join(fname);
        fs::write(&dst, bytes).map_err(|e| format!("write {}: {}", dst.display(), e))?;
    }
    Ok(())
}

/// Exposes executables from a prefix-mounted remote archive (`<rootfs>/<pref_rel>/{bin,usr/bin,sbin,usr/sbin}`)
/// inside `<rootfs>/usr/bin` using relative symlinks so they resolve identically both inside
/// chroot/bwrap namespaces and on the host (`DirectLoader` / `graft env`), while keeping
/// `/proc/self/exe` and ELF `$ORIGIN/../lib` pointing into the archive's own prefix tree.
fn link_archive_bins(rootfs: &Path, pref_rel: &Path, mounted_dir: &Path) -> Result<(), String> {
    let usr_bin_raw = rootfs.join("usr/bin");
    let usr_bin = resolve_dir_in_root(rootfs, &usr_bin_raw);
    if !usr_bin.starts_with(rootfs) {
        return Ok(());
    }
    fs::create_dir_all(&usr_bin).map_err(|e| format!("mkdir {}: {}", usr_bin.display(), e))?;
    let rel_usr_bin = usr_bin.strip_prefix(rootfs).unwrap_or(Path::new("usr/bin"));
    let depth = rel_usr_bin.components().count();
    let mut up = PathBuf::new();
    for _ in 0..depth {
        up.push("..");
    }

    for sub in ["bin", "usr/bin", "sbin", "usr/sbin"] {
        let bin_dir = mounted_dir.join(sub);
        let Ok(rd) = fs::read_dir(&bin_dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_dir() {
                continue;
            }
            let fname = entry.file_name();
            let dst = usr_bin.join(&fname);
            if let Ok(dm) = dst.symlink_metadata() {
                if dm.file_type().is_dir() {
                    continue;
                }
                let _ = fs::remove_file(&dst);
            }
            let target = up.join(pref_rel).join(sub).join(&fname);
            symlink(&target, &dst).map_err(|e| {
                format!(
                    "symlink archive bin {} -> {}: {}",
                    dst.display(),
                    target.display(),
                    e
                )
            })?;
        }
    }
    Ok(())
}

fn sanitize_rel_path(path: &Path) -> Option<PathBuf> {
    sanitize_and_strip_rel_path(path, 0)
}

fn sanitize_and_strip_rel_path(path: &Path, strip: u32) -> Option<PathBuf> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => parts.push(p),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => return None,
        }
    }
    let skip = strip as usize;
    if parts.len() <= skip {
        return None;
    }
    let mut out = PathBuf::new();
    for p in &parts[skip..] {
        out.push(p);
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes the SHA-256 hex digest of a file using fixed-size streaming reads (64 KiB buffer).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p11kit_trust_files_yield_only_trusted_certificates() {
        let text = "# header\n[p11-kit-object-v1]\nclass: x-certificate-extension\n-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n\
[p11-kit-object-v1]\nlabel: \"Good\"\ntrusted: true\n-----BEGIN CERTIFICATE-----\nGOOD\n-----END CERTIFICATE-----\n\
[p11-kit-object-v1]\nlabel: \"Bad\"\ntrusted: false\nclass: certificate\n-----BEGIN CERTIFICATE-----\nBAD\n-----END CERTIFICATE-----\n";
        let pems = p11kit_trusted_pems(text);
        assert!(pems.contains("GOOD") && !pems.contains("BAD") && !pems.contains("PUBLIC KEY"));
    }

    #[test]
    fn cas_objects_are_read_only_and_removable() {
        let base = std::env::temp_dir().join(format!("graft-cas-ro-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.clone()).unwrap();
        let obj = store.store_object(b"hello-cas", 0o755).unwrap();
        let mode = fs::metadata(&obj).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o555);
        // Attempting to open the read-only CAS object for writing must fail at the kernel level
        assert!(fs::OpenOptions::new().write(true).open(&obj).is_err());
        // Removing the store directory must still succeed cleanly
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn extract_tar_handles_usrmerge_and_blocks_escape() {
        let base = std::env::temp_dir().join(format!("graft-tar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.join("store")).unwrap();
        let dest = base.join("pkg");
        fs::create_dir_all(&dest).unwrap();

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            // Safe usrmerge symlink `bin -> usr/bin`, followed by `bin/tool`
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            builder.append_link(&mut h, "bin", "usr/bin").unwrap();

            let data = b"#!/bin/sh\necho ok\n";
            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(EntryType::Regular);
            h2.set_size(data.len() as u64);
            h2.set_mode(0o755);
            builder.append_data(&mut h2, "bin/tool", &data[..]).unwrap();

            // Malicious escape symlink `evil -> ../../../etc`, followed by `evil/pwn`
            let mut h3 = tar::Header::new_gnu();
            h3.set_entry_type(EntryType::Symlink);
            h3.set_size(0);
            h3.set_mode(0o777);
            builder
                .append_link(&mut h3, "evil", "../../../etc")
                .unwrap();

            let mut h4 = tar::Header::new_gnu();
            h4.set_entry_type(EntryType::Regular);
            h4.set_size(3);
            h4.set_mode(0o644);
            builder
                .append_data(&mut h4, "evil/pwn", &b"bad"[..])
                .unwrap();

            builder.finish().unwrap();
        }

        store.extract_tar_bytes(&tar_buf, &dest).unwrap();
        assert!(dest.join("usr/bin/tool").is_file());
        assert!(!dest.join("evil/pwn").exists());

        // Unsupported archive format returns an error instead of falling back to .apk
        let bad_archive = base.join("foo.rpm");
        fs::write(&bad_archive, b"not-an-archive").unwrap();
        assert!(store
            .extract_package_file("https://example.invalid/foo.rpm", &bad_archive, &dest)
            .is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn streamed_xz_tar_extracts_and_reports_truncation() {
        let base = std::env::temp_dir().join(format!("graft-xz-stream-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.join("store")).unwrap();

        // Larger than the pipe depth * chunk so the decoder thread must block on backpressure.
        let payload: Vec<u8> = (0..3_000_000usize)
            .map(|i| (i.wrapping_mul(7) % 251) as u8)
            .collect();
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "usr/share/big.bin", payload.as_slice())
                .unwrap();
            b.finish().unwrap();
        }
        // Extra trailing zero blocks after the end-of-archive marker must not fail extraction.
        tar_bytes.extend(std::iter::repeat_n(0u8, 64 * 1024));
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&tar_bytes), &mut xz).unwrap();

        let archive = base.join("pkg.pkg.tar.xz");
        fs::write(&archive, &xz).unwrap();
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        store
            .extract_package_file("https://example.invalid/pkg.pkg.tar.xz", &archive, &dest)
            .unwrap();
        assert_eq!(fs::read(dest.join("usr/share/big.bin")).unwrap(), payload);

        // A truncated download must surface the decoder's root cause, not hang or succeed.
        fs::write(&archive, &xz[..xz.len() / 2]).unwrap();
        let dest2 = base.join("out2");
        fs::create_dir_all(&dest2).unwrap();
        let err = store
            .extract_package_file("https://example.invalid/pkg.pkg.tar.xz", &archive, &dest2)
            .unwrap_err();
        assert!(err.contains("xz decode error"), "unexpected error: {}", err);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn format_bytes_and_streaming_cas_object_work() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");

        let base = std::env::temp_dir().join(format!("graft-stream-obj-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.clone()).unwrap();
        let data: Vec<u8> = (0..180_000usize)
            .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
            .collect();
        let p_stream = store
            .store_object_from_reader(&mut Cursor::new(&data), 0o755)
            .unwrap();
        let p_mem = store.store_object(&data, 0o755).unwrap();
        assert_eq!(p_stream, p_mem);
        assert_eq!(sha256_file(&p_stream).unwrap(), sha256_hex(&data));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_store_object_writes_never_collide() {
        let base = std::env::temp_dir().join(format!("graft-cas-par-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.clone()).unwrap();

        std::thread::scope(|s| {
            for t in 0..8usize {
                let st = &store;
                s.spawn(move || {
                    for i in 0..20usize {
                        // Mix shared content across threads and per-thread unique content
                        let shared = format!("shared-blob-{}", i % 4);
                        let unique = format!("unique-{}-{}", t, i);
                        let p1 = st.store_object(shared.as_bytes(), 0o644).unwrap();
                        let p2 = st.store_object(unique.as_bytes(), 0o755).unwrap();
                        assert_eq!(fs::read(&p1).unwrap(), shared.as_bytes());
                        assert_eq!(fs::read(&p2).unwrap(), unique.as_bytes());
                    }
                });
            }
        });

        let rep = store.verify(false).unwrap();
        assert_eq!(rep.corrupted_objects.len(), 0);
        assert!(rep.objects_checked >= 4 + 8 * 20);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fhs_compat_synthesizes_ca_bundle_and_debian_alternatives() {
        let base = std::env::temp_dir().join(format!("graft-fhs-compat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("usr/bin")).unwrap();
        fs::create_dir_all(base.join("usr/share/ca-certificates/mozilla")).unwrap();
        fs::write(base.join("usr/bin/gcc"), b"elf").unwrap();
        fs::write(base.join("usr/bin/mawk"), b"elf").unwrap();
        fs::write(base.join("usr/bin/vim.basic"), b"elf").unwrap();
        fs::write(base.join("usr/bin/which.debianutils"), b"elf").unwrap();
        fs::write(
            base.join("usr/share/ca-certificates/mozilla/a.crt"),
            b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(
            base.join("usr/share/ca-certificates/mozilla/b.crt"),
            b"-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----",
        )
        .unwrap();

        ensure_fhs_compat_symlinks(&base);

        assert_eq!(
            fs::read_link(base.join("usr/bin/cc")).unwrap(),
            Path::new("gcc")
        );
        assert_eq!(
            fs::read_link(base.join("usr/bin/awk")).unwrap(),
            Path::new("mawk")
        );
        assert_eq!(
            fs::read_link(base.join("usr/bin/vim")).unwrap(),
            Path::new("vim.basic")
        );
        assert_eq!(
            fs::read_link(base.join("usr/bin/vi")).unwrap(),
            Path::new("vim")
        );
        assert_eq!(
            fs::read_link(base.join("usr/bin/which")).unwrap(),
            Path::new("which.debianutils")
        );

        let bundle = fs::read_to_string(base.join("etc/ssl/certs/ca-certificates.crt")).unwrap();
        assert!(bundle.contains("AAA") && bundle.contains("BBB"));
        assert!(bundle.ends_with('\n'));
        assert_eq!(
            fs::read_link(base.join("etc/ssl/cert.pem")).unwrap(),
            Path::new("certs/ca-certificates.crt")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fhs_compat_which_link_is_runnable_by_path_lookup_and_keeps_existing() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("graft-fhs-which-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let bin = base.join("usr/bin");
        fs::create_dir_all(&bin).unwrap();
        let provider = bin.join("which.debianutils");
        fs::write(&provider, b"#!/bin/sh\necho \"which-debianutils:$1\"\n").unwrap();
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o755)).unwrap();

        // Already-materialized environments get the link when re-entered (idempotent).
        ensure_fhs_compat_symlinks(&base);
        ensure_fhs_compat_symlinks(&base);

        // A subprocess resolving a bare `which` through $PATH, like `ruby -e '`which make`'`.
        let out = std::process::Command::new("which")
            .arg("make")
            .env_clear()
            .env("PATH", &bin)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "which-debianutils:make\n"
        );

        // An existing `which` (e.g. GNU which shipped as the real command) is never replaced.
        let other = std::env::temp_dir().join(format!("graft-fhs-which2-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&other);
        fs::create_dir_all(other.join("usr/bin")).unwrap();
        fs::write(other.join("usr/bin/which"), b"gnu").unwrap();
        fs::write(other.join("usr/bin/which.debianutils"), b"deb").unwrap();
        ensure_fhs_compat_symlinks(&other);
        assert_eq!(fs::read(other.join("usr/bin/which")).unwrap(), b"gnu");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn apply_package_alternatives_resolves_xbps_links_and_first_provider_wins() {
        let base = std::env::temp_dir().join(format!("graft-void-alts-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("usr/bin")).unwrap();
        fs::write(base.join("usr/bin/dash"), b"dash").unwrap();
        fs::write(base.join("usr/bin/bash"), b"bash").unwrap();
        fs::write(base.join("usr/bin/gawk"), b"gawk").unwrap();
        fs::write(base.join("usr/bin/existing"), b"real").unwrap();

        let mk_pkg = |name: &str, alts: BTreeMap<String, Vec<String>>| LockedPackage {
            name: name.into(),
            version: "1.0_1".into(),
            arch: "x86_64".into(),
            url: String::new(),
            sha256: "a".repeat(64),
            upstream_checksum: String::new(),
            size: 0,
            depends: Vec::new(),
            source: None,
            source_version: None,
            alternatives: alts,
            strip: 0,
            prefix: None,
            sig_url: None,
        };

        // Pass `dash` before `bash` in the slice to prove deterministic name-sorted order (`bash`
        // wins group `sh` regardless of slice order), while `gawk` wins group `awk`.
        let dash = mk_pkg(
            "dash",
            BTreeMap::from([(
                "sh".into(),
                vec![
                    "sh:/usr/bin/dash".into(),
                    "sh.1:/usr/share/man/man1/dash.1".into(),
                ],
            )]),
        );
        let bash = mk_pkg(
            "bash",
            BTreeMap::from([(
                "sh".into(),
                vec![
                    "sh:/usr/bin/bash".into(),
                    "../escape:/usr/bin/bash".into(),
                    "/usr/bin/existing:/usr/bin/bash".into(),
                ],
            )]),
        );
        let gawk = mk_pkg(
            "gawk",
            BTreeMap::from([(
                "awk".into(),
                vec![
                    "awk:/usr/bin/gawk".into(),
                    "/usr/bin/nawk:/usr/bin/gawk".into(),
                ],
            )]),
        );

        apply_package_alternatives(&base, &[dash, gawk, bash]);

        // `bash` sorted before `dash`, so `bash` owns the `sh` group.
        assert_eq!(
            fs::read_link(base.join("usr/bin/sh")).unwrap(),
            Path::new("/usr/bin/bash")
        );
        // `dash`'s `sh.1` must NOT be created since `dash` lost the `sh` group.
        assert!(base
            .join("usr/share/man/man1/sh.1")
            .symlink_metadata()
            .is_err());
        // `gawk` owns `awk` (both relative and absolute link forms).
        assert_eq!(
            fs::read_link(base.join("usr/bin/awk")).unwrap(),
            Path::new("/usr/bin/gawk")
        );
        assert_eq!(
            fs::read_link(base.join("usr/bin/nawk")).unwrap(),
            Path::new("/usr/bin/gawk")
        );
        // Existing files are never overwritten, and `..` escapes are rejected.
        assert_eq!(fs::read(base.join("usr/bin/existing")).unwrap(), b"real");
        assert!(resolve_alternative_entry("../escape:/usr/bin/bash").is_none());
        assert!(resolve_alternative_entry("sh:/usr/bin/../etc/passwd").is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_detects_and_repairs_tampered_build_outputs() {
        let base = std::env::temp_dir().join(format!("graft-verify-build-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.clone()).unwrap();

        let bdir = store.root.join("builds/abc123build");
        let out_dir = bdir.join("out/bin");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("app"), b"clean-binary").unwrap();
        let good_hash = crate::builder::hash_path_tree(&bdir.join("out")).unwrap();
        fs::write(bdir.join(".graft-ca-hash"), &good_hash).unwrap();

        let rep_ok = store.verify(false).unwrap();
        assert_eq!(rep_ok.builds_checked, 1);
        assert!(rep_ok.corrupted_builds.is_empty());

        // Tamper with cached build output -> verify catches it and `--repair` evicts it!
        fs::write(out_dir.join("app"), b"tampered-binary").unwrap();
        let rep_bad = store.verify(false).unwrap();
        assert_eq!(rep_bad.corrupted_builds.len(), 1);
        assert!(bdir.exists());

        let rep_fix = store.verify(true).unwrap();
        assert_eq!(rep_fix.removed_builds, 1);
        assert!(!bdir.exists());

        let _ = fs::remove_dir_all(&base);
    }

    fn build_cpio_entry(
        name: &str,
        mode: u32,
        ino: u32,
        nlink: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let namesize = name_bytes.len() + 1;
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            ino,
            mode,
            uid,
            gid,
            nlink,
            0u32,
            data.len() as u32,
            1u32,
            1u32,
            0u32,
            0u32,
            namesize as u32,
            0u32
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn build_synthetic_rpm(cpio_payload: &[u8], compress_gzip: bool) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);

        // Signature header: 0 index entries, 3 data bytes -> padded by 5 bytes to 8-byte boundary.
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        rpm.extend_from_slice(&0u32.to_be_bytes());
        rpm.extend_from_slice(&3u32.to_be_bytes());
        rpm.extend_from_slice(&[1, 2, 3]);
        rpm.extend_from_slice(&[0; 5]); // 8-byte alignment padding

        // Main header: 0 index entries, 5 data bytes (NO padding after main header).
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        rpm.extend_from_slice(&0u32.to_be_bytes());
        rpm.extend_from_slice(&5u32.to_be_bytes());
        rpm.extend_from_slice(b"hello");

        if compress_gzip {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(cpio_payload).unwrap();
            rpm.extend_from_slice(&enc.finish().unwrap());
        } else {
            rpm.extend_from_slice(cpio_payload);
        }
        rpm
    }

    #[test]
    fn extract_rpm_unpacks_cpio_files_symlinks_hardlinks_and_metadata() {
        let base = std::env::temp_dir().join(format!("graft-rpm-test-{}", next_tmp_tag()));
        let store = Store::open(base.join("store")).unwrap();
        let dest = base.join("unpacked");
        fs::create_dir_all(&dest).unwrap();

        let mut cpio = Vec::new();
        cpio.extend(build_cpio_entry("./usr/bin", 0o040755, 1, 2, 0, 0, &[]));
        // Hardlink group: first entry has filesize == 0, second entry carries the payload.
        cpio.extend(build_cpio_entry(
            "./usr/bin/tool-alias",
            0o100755,
            42,
            2,
            0,
            0,
            &[],
        ));
        cpio.extend(build_cpio_entry(
            "./usr/bin/tool",
            0o104755,
            42,
            2,
            1000,
            1000,
            b"#!/bin/sh\necho rpm-ok\n",
        ));
        cpio.extend(build_cpio_entry(
            "./usr/bin/tool-link",
            0o120777,
            43,
            1,
            0,
            0,
            b"tool",
        ));
        cpio.extend(build_cpio_entry("TRAILER!!!", 0, 0, 1, 0, 0, &[]));

        let rpm_bytes = build_synthetic_rpm(&cpio, true);
        store.extract_rpm_to_dir(&rpm_bytes, &dest).unwrap();

        assert_eq!(
            fs::read(dest.join("usr/bin/tool")).unwrap(),
            b"#!/bin/sh\necho rpm-ok\n"
        );
        assert_eq!(
            fs::read(dest.join("usr/bin/tool-alias")).unwrap(),
            b"#!/bin/sh\necho rpm-ok\n"
        );
        assert_eq!(
            fs::read_link(dest.join("usr/bin/tool-link")).unwrap(),
            Path::new("tool")
        );
        let modes: BTreeMap<String, u32> =
            serde_json::from_str(&fs::read_to_string(dest.join(".graft-modes.json")).unwrap())
                .unwrap();
        assert_eq!(modes.get("usr/bin/tool"), Some(&0o4755));
        let owners: BTreeMap<String, (u64, u64)> =
            serde_json::from_str(&fs::read_to_string(dest.join(".graft-owners.json")).unwrap())
                .unwrap();
        assert_eq!(owners.get("usr/bin/tool"), Some(&(1000, 1000)));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_tar_skips_xbps_root_metadata_only() {
        let base = std::env::temp_dir().join(format!("graft-xbps-test-{}", next_tmp_tag()));
        let store = Store::open(base.join("store")).unwrap();
        let dest = base.join("unpacked");
        fs::create_dir_all(&dest).unwrap();

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, content) in [
                ("props.plist", &b"<plist/>"[..]),
                ("files.plist", &b"<plist/>"[..]),
                ("INSTALL", &b"#!/bin/sh"[..]),
                ("REMOVE", &b"#!/bin/sh"[..]),
                ("usr/bin/hello", &b"void-bin"[..]),
                ("usr/share/doc/pkg/INSTALL", &b"doc-install"[..]),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(content.len() as u64);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                builder.append_data(&mut hdr, path, content).unwrap();
            }
            builder.finish().unwrap();
        }

        store.extract_tar_bytes(&tar_buf, &dest).unwrap();
        assert!(!dest.join("props.plist").exists());
        assert!(!dest.join("files.plist").exists());
        assert!(!dest.join("INSTALL").exists());
        assert!(!dest.join("REMOVE").exists());
        assert_eq!(fs::read(dest.join("usr/bin/hello")).unwrap(), b"void-bin");
        assert_eq!(
            fs::read(dest.join("usr/share/doc/pkg/INSTALL")).unwrap(),
            b"doc-install"
        );

        let _ = fs::remove_dir_all(&base);
    }

    /// Wraps `payload` in a valid RFC 8878 Zstandard frame using raw (uncompressed) blocks so
    /// tests can exercise `ruzstd::StreamingDecoder` in pure Rust without shelling out to `zstd`.
    fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 16);
        out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // Zstandard magic
        out.push(0x00); // Frame_Header_Descriptor (no dict, no checksum, no FCS, window present)
        out.push(0x00); // Window_Descriptor
        const MAX_BLOCK: usize = 64 * 1024;
        if payload.is_empty() {
            let hdr: u32 = 1; // Last_Block = 1, Raw_Block = 0, Size = 0
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            return out;
        }
        let chunks: Vec<&[u8]> = payload.chunks(MAX_BLOCK).collect();
        for (i, ch) in chunks.iter().enumerate() {
            let last: u32 = if i + 1 == chunks.len() { 1 } else { 0 };
            let hdr: u32 = ((ch.len() as u32) << 3) | last;
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.extend_from_slice(ch);
        }
        out
    }

    #[test]
    fn lock_only_store_records_packages_without_unpacking() {
        let base = std::env::temp_dir().join(format!("graft-lock-only-test-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.join("store")).unwrap().lock_only();

        // An index SHA-256 is enough: the URL is never fetched.
        let sha = "ab".repeat(32);
        let meta = PackageMeta {
            name: "clang-23".into(),
            version: "1:23.1.6-1".into(),
            arch: "arm64".into(),
            description: String::new(),
            license: String::new(),
            size: 1234,
            installed_size: 0,
            upstream_checksum: sha.to_uppercase(),
            download_url: "http://127.0.0.1:9/pool/clang-23.deb".into(),
            depends: vec!["libc6".into()],
            recommends: Vec::new(),
            provides: Vec::new(),
            provider_priority: 0,
            conflicts: Vec::new(),
            essential: false,
            source: None,
            source_version: None,
            alternatives: BTreeMap::new(),
        };
        let one = store.fetch_and_store_package(&meta, None).unwrap();
        assert_eq!(one.sha256, sha);
        assert_eq!(one.size, 1234);
        let batch = store.fetch_and_store_packages(&[meta], 2).unwrap();
        assert_eq!(batch[0].sha256, sha);

        // A remote archive is downloaded and its hash checked, but not unpacked.
        let tar_path = base.join("tool.tar");
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(3);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            b.append_data(&mut hdr, "tool/bin/t", &b"t\n\n"[..])
                .unwrap();
            b.finish().unwrap();
        }
        fs::write(&tar_path, &tar_bytes).unwrap();
        let tar_sha = sha256_hex(&tar_bytes);
        let url = format!("file://{}", tar_path.display());
        let wrong = "0".repeat(64);
        let spec = |sha: &str| {
            store.fetch_and_store_archive(&ArchiveFetchSpec {
                name: "tool",
                version: "1",
                arch: "aarch64",
                url: &url,
                expected_sha256: sha,
                strip: 1,
                sig_url: None,
                key_path: None,
            })
        };
        let lp = spec(&tar_sha).unwrap();
        assert_eq!(lp.sha256, tar_sha);
        assert_eq!(lp.size, tar_bytes.len() as u64);
        assert!(!store.package_ready_for(&tar_sha, 1));
        assert!(spec(&wrong).is_err());

        assert_eq!(
            fs::read_dir(store.root.join("packages")).unwrap().count(),
            0
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fetch_and_store_archive_streams_zst_xz_gz_with_strip_hash_checks_and_prefix() {
        let base = std::env::temp_dir().join(format!("graft-archive-test-{}", next_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let store = Store::open(base.join("store")).unwrap();
        let src_dir = base.join("dist");
        fs::create_dir_all(&src_dir).unwrap();

        // Build a tar containing a top-level dir (`LLVM-23.1.3-Linux-X64/...`) with bin/, lib/,
        // and a hardlink inside bin/.
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let add_file =
                |b: &mut tar::Builder<&mut Vec<u8>>, path: &str, data: &[u8], mode: u32| {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_size(data.len() as u64);
                    hdr.set_mode(mode);
                    hdr.set_cksum();
                    b.append_data(&mut hdr, path, data).unwrap();
                };
            add_file(
                &mut b,
                "LLVM-23.1.3-Linux-X64/bin/clang",
                b"#!/bin/sh\necho fake-clang-23\n",
                0o755,
            );
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(EntryType::Link);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o755);
            b.append_link(
                &mut link_hdr,
                "LLVM-23.1.3-Linux-X64/bin/clang++",
                "LLVM-23.1.3-Linux-X64/bin/clang",
            )
            .unwrap();
            add_file(
                &mut b,
                "LLVM-23.1.3-Linux-X64/lib/libLLVM.so.23.1",
                b"FAKE-LLVM-SO-23.1",
                0o644,
            );
            b.finish().unwrap();
        }

        // 1. Write .tar.zst, .tar.xz, and .tar.gz variants to local files.
        let zst_bytes = wrap_zstd_raw_frame(&tar_bytes);
        let zst_path = src_dir.join("LLVM-23.1.3-Linux-X64.tar.zst");
        fs::write(&zst_path, &zst_bytes).unwrap();
        let zst_sha = sha256_hex(&zst_bytes);
        let zst_url = format!("file://{}", zst_path.display());

        let mut xz_bytes = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&tar_bytes), &mut xz_bytes).unwrap();
        let xz_path = src_dir.join("LLVM-23.1.3-Linux-X64.tar.xz");
        fs::write(&xz_path, &xz_bytes).unwrap();
        let xz_sha = sha256_hex(&xz_bytes);
        let xz_url = format!("file://{}", xz_path.display());

        let mut gz_bytes = Vec::new();
        {
            let mut enc =
                flate2::write::GzEncoder::new(&mut gz_bytes, flate2::Compression::default());
            enc.write_all(&tar_bytes).unwrap();
            enc.finish().unwrap();
        }
        let gz_path = src_dir.join("LLVM-23.1.3-Linux-X64.tar.gz");
        fs::write(&gz_path, &gz_bytes).unwrap();
        let gz_sha = sha256_hex(&gz_bytes);
        let gz_url = format!("file://{}", gz_path.display());

        // 2. Empty sha256 refuses to unpack and prints the actual hash to paste.
        let err_empty = store
            .fetch_and_store_archive(&ArchiveFetchSpec {
                name: "llvm",
                version: "llvmorg-23.1.3",
                arch: "x86_64",
                url: &zst_url,
                expected_sha256: "",
                strip: 1,
                sig_url: None,
                key_path: None,
            })
            .unwrap_err();
        assert!(err_empty.contains(&zst_sha), "{}", err_empty);
        assert!(!store.package_ready_for(&zst_sha, 1));

        // 3. Mismatched sha256 refuses to unpack and prints expected + actual hash.
        let wrong_sha = "0".repeat(64);
        let err_wrong = store
            .fetch_and_store_archive(&ArchiveFetchSpec {
                name: "llvm",
                version: "llvmorg-23.1.3",
                arch: "x86_64",
                url: &zst_url,
                expected_sha256: &wrong_sha,
                strip: 1,
                sig_url: None,
                key_path: None,
            })
            .unwrap_err();
        assert!(
            err_wrong.contains(&wrong_sha) && err_wrong.contains(&zst_sha),
            "{}",
            err_wrong
        );
        assert!(!store.package_ready_for(&zst_sha, 1));

        // 4. Correct sha256 succeeds for .tar.zst, .tar.xz, and .tar.gz with CAS deduplication.
        let lp_zst = store
            .fetch_and_store_archive(&ArchiveFetchSpec {
                name: "llvm",
                version: "llvmorg-23.1.3",
                arch: "x86_64",
                url: &zst_url,
                expected_sha256: &zst_sha,
                strip: 1,
                sig_url: None,
                key_path: None,
            })
            .unwrap();
        let lp_xz = store
            .fetch_and_store_archive(&ArchiveFetchSpec {
                name: "llvm-xz",
                version: "llvmorg-23.1.3",
                arch: "x86_64",
                url: &xz_url,
                expected_sha256: &xz_sha,
                strip: 1,
                sig_url: None,
                key_path: None,
            })
            .unwrap();
        let lp_gz = store
            .fetch_and_store_archive(&ArchiveFetchSpec {
                name: "llvm-gz",
                version: "llvmorg-23.1.3",
                arch: "x86_64",
                url: &gz_url,
                expected_sha256: &gz_sha,
                strip: 1,
                sig_url: None,
                key_path: None,
            })
            .unwrap();

        for lp in [&lp_zst, &lp_xz, &lp_gz] {
            let pkg_dir = store.package_dir_for(&lp.sha256, 1);
            assert!(pkg_dir.join("bin/clang").is_file());
            assert!(pkg_dir.join("bin/clang++").is_file());
            assert_eq!(
                fs::read(pkg_dir.join("lib/libLLVM.so.23.1")).unwrap(),
                b"FAKE-LLVM-SO-23.1"
            );
            // Kernel-immutable read-only mode (no write bits).
            let mode = fs::metadata(pkg_dir.join("bin/clang"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o222, 0, "CAS blob must be read-only");
        }

        // All 3 archives hold identical file contents -> deduplicated to just 2 CAS objects!
        assert_eq!(store.stats().object_count, 2);

        // 5. Materialize into an FHS rootfs -> prefix mount + relative `usr/bin` symlinks.
        let (_, rootfs) = store
            .materialize_fhs_env("archive:standalone:x86_64", std::slice::from_ref(&lp_zst))
            .unwrap();
        let pref = lp_zst.prefix.as_deref().unwrap();
        let pref_rel = pref.trim_start_matches('/');
        assert!(rootfs.join(pref_rel).join("lib/libLLVM.so.23.1").is_file());
        let clang_link = fs::read_link(rootfs.join("usr/bin/clang")).unwrap();
        assert_eq!(
            clang_link,
            PathBuf::from(format!("../../{}/bin/clang", pref_rel))
        );
        assert!(rootfs.join("usr/bin/clang++").symlink_metadata().is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
