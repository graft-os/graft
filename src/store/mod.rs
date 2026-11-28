pub mod lockfile;

use crate::registry::PackageMeta;
use flate2::bufread::GzDecoder;
use lockfile::LockedPackage;
use ruzstd::StreamingDecoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, Cursor, Read};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, EntryType};

/// Content-Addressed Store (CAS) layout:
/// `<root>/`
///   `objects/<2hex>/<sha256>-<mode>`  -- file-level deduplicated content blobs
///   `packages/<pkg-sha256>/`          -- unpacked immutable package trees (hardlinked to objects/)
///   `envs/<env-sha256>/rootfs/`       -- composed virtual FHS views (hardlinked from packages/)
///   `builds/<build-sha256>/out/`      -- cached custom build outputs + `.graft-ca-hash`
///   `indices/`                        -- cached upstream registry indices
#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct StoreStats {
    pub package_count: usize,
    pub object_count: usize,
    pub env_count: usize,
    pub build_count: usize,
    pub objects_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct GcReport {
    pub removed_envs: usize,
    pub removed_builds: usize,
    pub removed_packages: usize,
    pub removed_objects: usize,
    pub reclaimed_bytes: u64,
}

impl Store {
    pub fn open(root: PathBuf) -> Result<Self, String> {
        for sub in ["objects", "packages", "envs", "builds", "indices"] {
            fs::create_dir_all(root.join(sub))
                .map_err(|e| format!("failed initializing store dir: {}", e))?;
        }
        Ok(Self { root })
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
        self.root.join("packages").join(sha256)
    }

    /// List executable binaries provided directly by a single unpacked CAS package.
    /// Useful for `graft run` to discover the main binary of a package whose binary name
    /// differs from the distro package name (e.g. `ripgrep` -> `rg`).
    pub fn list_package_bins(&self, sha256: &str) -> Vec<String> {
        let pkg_dir = self.package_dir(sha256);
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

    /// Download any supported distro package archive (`.apk`, `.deb`, `.pkg.tar.zst`, `.pkg.tar.xz`, `.pkg.tar.gz`),
    /// verify SHA256, and unpack into `<store>/packages/<sha256>/` with file-level CAS deduplication.
    pub fn fetch_and_store_package(
        &self,
        meta: &PackageMeta,
        expected_sha256: Option<&str>,
    ) -> Result<LockedPackage, String> {
        let cached_sha = expected_sha256
            .map(|s| s.to_string())
            .or_else(|| self.lookup_cached_sha(&meta.download_url, &meta.upstream_checksum));

        if let Some(sha) = cached_sha {
            let pkg_dir = self.package_dir(&sha);
            if pkg_dir.join(".graft-complete").exists() {
                return Ok(LockedPackage {
                    name: meta.name.clone(),
                    version: meta.version.clone(),
                    arch: meta.arch.clone(),
                    url: meta.download_url.clone(),
                    sha256: sha,
                    upstream_checksum: meta.upstream_checksum.clone(),
                    size: meta.size,
                    depends: meta.depends.clone(),
                });
            }
        }

        eprintln!(
            "  [fetch] {}-{} ({})",
            meta.name, meta.version, meta.download_url
        );
        let resp = ureq::get(&meta.download_url)
            .call()
            .map_err(|e| format!("HTTP error fetching {}: {}", meta.download_url, e))?;
        let mut pkg_bytes = Vec::new();
        resp.into_reader()
            .read_to_end(&mut pkg_bytes)
            .map_err(|e| format!("error downloading {}: {}", meta.download_url, e))?;

        let sha256 = sha256_hex(&pkg_bytes);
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

        let pkg_dir = self.package_dir(&sha256);
        if !pkg_dir.join(".graft-complete").exists() {
            let tmp_dir = self.root.join("packages").join(format!(".tmp-{}", sha256));
            if tmp_dir.exists() {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            fs::create_dir_all(&tmp_dir)
                .map_err(|e| format!("failed creating temp extract dir: {}", e))?;

            self.extract_package_auto(&meta.download_url, &pkg_bytes, &tmp_dir)?;
            fs::write(tmp_dir.join(".graft-complete"), &sha256)
                .map_err(|e| format!("failed writing completion marker: {}", e))?;

            if pkg_dir.exists() {
                let _ = fs::remove_dir_all(&pkg_dir);
            }
            fs::rename(&tmp_dir, &pkg_dir)
                .map_err(|e| format!("failed committing CAS package dir: {}", e))?;
        }

        self.record_cached_sha(&meta.download_url, &meta.upstream_checksum, &sha256);

        Ok(LockedPackage {
            name: meta.name.clone(),
            version: meta.version.clone(),
            arch: meta.arch.clone(),
            url: meta.download_url.clone(),
            sha256,
            upstream_checksum: meta.upstream_checksum.clone(),
            size: pkg_bytes.len() as u64,
            depends: meta.depends.clone(),
        })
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
            let _ = fs::write(path, json);
        }
    }

    /// Ensure a `LockedPackage` is materialized in the CAS store (used for `--locked` offline replay).
    pub fn ensure_locked_package(&self, locked: &LockedPackage) -> Result<PathBuf, String> {
        let pkg_dir = self.package_dir(&locked.sha256);
        if pkg_dir.join(".graft-complete").exists() {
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
            provides: Vec::new(),
            provider_priority: 0,
        };
        self.fetch_and_store_package(&meta, Some(&locked.sha256))?;
        Ok(pkg_dir)
    }

    fn extract_package_auto(
        &self,
        url: &str,
        bytes: &[u8],
        dest_dir: &Path,
    ) -> Result<(), String> {
        if url.ends_with(".apk") {
            self.extract_apk_to_dir(bytes, dest_dir)
        } else if url.ends_with(".deb") || bytes.starts_with(b"!<arch>\n") {
            self.extract_deb_to_dir(bytes, dest_dir)
        } else if url.ends_with(".zst") || bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let mut tar_bytes = Vec::new();
            let mut dec = StreamingDecoder::new(Cursor::new(bytes))
                .map_err(|e| format!("zstd init error: {}", e))?;
            dec.read_to_end(&mut tar_bytes)
                .map_err(|e| format!("zstd decode error: {}", e))?;
            self.extract_tar_bytes(&tar_bytes, dest_dir)
        } else if url.ends_with(".xz") || bytes.starts_with(b"\xfd7zXZ\x00") {
            let mut tar_bytes = Vec::new();
            let mut cur = Cursor::new(bytes);
            lzma_rs::xz_decompress(&mut cur, &mut tar_bytes)
                .map_err(|e| format!("xz decode error: {}", e))?;
            self.extract_tar_bytes(&tar_bytes, dest_dir)
        } else {
            self.extract_apk_to_dir(bytes, dest_dir)
        }
    }

    /// Unpack a Debian `.deb` (`ar` archive containing `data.tar.{xz,zst,gz,}`), pure Rust.
    pub fn extract_deb_to_dir(&self, deb_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        if !deb_bytes.starts_with(b"!<arch>\n") {
            return Err("invalid .deb archive: missing ar magic header".to_string());
        }
        let mut pos = 8usize;
        while pos + 60 <= deb_bytes.len() {
            let header = &deb_bytes[pos..pos + 60];
            pos += 60;
            let name_raw = std::str::from_utf8(&header[0..16])
                .unwrap_or("")
                .trim()
                .trim_end_matches('/');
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

            if name_raw.starts_with("data.tar") {
                if name_raw.ends_with(".xz") || data.starts_with(b"\xfd7zXZ\x00") {
                    let mut tar_bytes = Vec::new();
                    let mut cur = Cursor::new(data);
                    lzma_rs::xz_decompress(&mut cur, &mut tar_bytes)
                        .map_err(|e| format!("xz decode error in .deb data.tar.xz: {}", e))?;
                    return self.extract_tar_bytes(&tar_bytes, dest_dir);
                } else if name_raw.ends_with(".zst") || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
                {
                    let mut tar_bytes = Vec::new();
                    let mut dec = StreamingDecoder::new(Cursor::new(data))
                        .map_err(|e| format!("zstd init error in .deb data.tar.zst: {}", e))?;
                    dec.read_to_end(&mut tar_bytes)
                        .map_err(|e| format!("zstd decode error in .deb data.tar.zst: {}", e))?;
                    return self.extract_tar_bytes(&tar_bytes, dest_dir);
                } else if name_raw.ends_with(".gz") || data.starts_with(&[0x1f, 0x8b]) {
                    let mut tar_bytes = Vec::new();
                    let mut dec = GzDecoder::new(Cursor::new(data));
                    dec.read_to_end(&mut tar_bytes)
                        .map_err(|e| format!("gzip decode error in .deb data.tar.gz: {}", e))?;
                    return self.extract_tar_bytes(&tar_bytes, dest_dir);
                } else {
                    return self.extract_tar_bytes(data, dest_dir);
                }
            }
        }
        Err("data.tar.* not found inside .deb archive".to_string())
    }

    /// Unpack an Alpine `.apk` (multiple concatenated gzip tar streams).
    fn extract_apk_to_dir(&self, apk_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        let mut cursor = Cursor::new(apk_bytes);
        while (cursor.position() as usize) < apk_bytes.len() {
            let buf = cursor
                .fill_buf()
                .map_err(|e| format!("cursor error: {}", e))?;
            if buf.len() < 2 || buf[0] != 0x1f || buf[1] != 0x8b {
                break;
            }
            let mut decoder = GzDecoder::new(&mut cursor);
            let mut tar_bytes = Vec::new();
            decoder
                .read_to_end(&mut tar_bytes)
                .map_err(|e| format!("gzip decode error in .apk: {}", e))?;

            self.extract_tar_bytes(&tar_bytes, dest_dir)?;
        }
        Ok(())
    }

    fn extract_tar_bytes(&self, tar_bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
        let mut archive = Archive::new(Cursor::new(tar_bytes));
        let entries = archive
            .entries()
            .map_err(|e| format!("tar read error: {}", e))?;

        let mut special_modes: BTreeMap<String, u32> = BTreeMap::new();

        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
            let raw_path = entry
                .path()
                .map_err(|e| format!("tar path error: {}", e))?
                .into_owned();

            let Some(rel_path) = sanitize_rel_path(&raw_path) else {
                continue;
            };

            // Skip package manager metadata files (.SIGN.*, .PKGINFO, .MTREE, .BUILDINFO, .INSTALL, .pre-*, .post-*, .trigger)
            if let Some(first) = rel_path.components().next() {
                let s = first.as_os_str().to_string_lossy();
                if s.starts_with(".SIGN.")
                    || s == ".PKGINFO"
                    || s == ".MTREE"
                    || s == ".BUILDINFO"
                    || s == ".INSTALL"
                    || s.starts_with(".pre-")
                    || s.starts_with(".post-")
                    || s == ".trigger"
                {
                    continue;
                }
            }

            let target_path = dest_dir.join(&rel_path);
            let entry_type = entry.header().entry_type();
            let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            if (raw_mode & 0o7000) != 0 {
                special_modes.insert(rel_path.to_string_lossy().to_string(), raw_mode);
            }
            let mode = raw_mode & 0o777;

            match entry_type {
                EntryType::Directory => {
                    fs::create_dir_all(&target_path)
                        .map_err(|e| format!("mkdir {}: {}", target_path.display(), e))?;
                }
                EntryType::Regular => {
                    if let Some(parent) = target_path.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir parent: {}", e))?;
                    }
                    let mut file_bytes = Vec::new();
                    entry
                        .read_to_end(&mut file_bytes)
                        .map_err(|e| format!("read entry {}: {}", rel_path.display(), e))?;

                    let obj_path = self.store_object(&file_bytes, mode)?;
                    if target_path.exists() || target_path.symlink_metadata().is_ok() {
                        let _ = fs::remove_file(&target_path);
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
                        if target_path.exists() || target_path.symlink_metadata().is_ok() {
                            let _ = fs::remove_file(&target_path);
                        }
                        let _ = symlink(link_target.as_ref(), &target_path);
                    }
                }
                EntryType::Link => {
                    if let Ok(Some(link_target)) = entry.link_name() {
                        if let Some(link_rel) = sanitize_rel_path(link_target.as_ref()) {
                            let src = dest_dir.join(link_rel);
                            if let Some(parent) = target_path.parent() {
                                fs::create_dir_all(parent)
                                    .map_err(|e| format!("mkdir hardlink parent: {}", e))?;
                            }
                            if target_path.exists() || target_path.symlink_metadata().is_ok() {
                                let _ = fs::remove_file(&target_path);
                            }
                            if src.exists() {
                                let _ = fs::hard_link(&src, &target_path);
                            }
                        }
                    }
                }
                _ => {}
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

    fn store_object(&self, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
        let hash = sha256_hex(bytes);
        let shard = &hash[..2];
        let dir = self.root.join("objects").join(shard);
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir objects shard: {}", e))?;
        let obj_path = dir.join(format!("{}-{:03o}", hash, mode));
        if !obj_path.exists() {
            let tmp = dir.join(format!(".tmp-{}-{}", hash, std::process::id()));
            fs::write(&tmp, bytes).map_err(|e| format!("write CAS object: {}", e))?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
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
        hasher.update(domain_key.as_bytes());
        hasher.update(b"\n");
        let mut sorted_shas: Vec<&str> = packages.iter().map(|p| p.sha256.as_str()).collect();
        sorted_shas.sort();
        for sha in &sorted_shas {
            hasher.update(sha.as_bytes());
            hasher.update(b"\n");
        }
        let env_hash = hex::encode(hasher.finalize())[..24].to_string();
        let env_dir = self.root.join("envs").join(&env_hash);
        let rootfs = env_dir.join("rootfs");
        let marker = env_dir.join(".graft-complete");

        if marker.exists() {
            ensure_fhs_compat_symlinks(&rootfs);
            return Ok((env_hash, rootfs));
        }

        if rootfs.exists() {
            let _ = fs::remove_dir_all(&rootfs);
        }
        fs::create_dir_all(&rootfs).map_err(|e| format!("mkdir rootfs: {}", e))?;

        for dir in [
            "bin",
            "usr/bin",
            "lib",
            "usr/lib",
            "lib64",
            "etc",
            "tmp",
            "proc",
            "dev",
            "work",
            "graft-shims",
        ] {
            fs::create_dir_all(rootfs.join(dir))
                .map_err(|e| format!("mkdir fhs {}: {}", dir, e))?;
        }

        for pkg in packages {
            let pkg_dir = self.ensure_locked_package(pkg)?;
            link_tree(&pkg_dir, &rootfs)?;
        }

        ensure_fhs_compat_symlinks(&rootfs);

        let etc_passwd = rootfs.join("etc/passwd");
        if !etc_passwd.exists() {
            let _ = fs::write(&etc_passwd, "root:x:0:0:root:/root:/bin/sh\n");
        }
        let etc_group = rootfs.join("etc/group");
        if !etc_group.exists() {
            let _ = fs::write(&etc_group, "root:x:0:\n");
        }

        fs::write(&marker, &env_hash).map_err(|e| format!("write env marker: {}", e))?;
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

        StoreStats {
            package_count,
            object_count,
            env_count,
            build_count,
            objects_bytes,
        }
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
                if name.starts_with('.') || live_pkg_shas.contains(&name) {
                    continue;
                }
                report.removed_packages += 1;
                if !dry_run {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }

        // 4. Remove orphaned CAS objects whose hardlink count dropped to 1 (only in objects/)
        if let Ok(shards) = fs::read_dir(self.root.join("objects")) {
            for shard in shards.flatten() {
                if let Ok(objs) = fs::read_dir(shard.path()) {
                    for obj in objs.flatten() {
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

        Ok(report)
    }
}

fn ensure_fhs_compat_symlinks(rootfs: &Path) {
    if rootfs.join("bin/busybox").exists() {
        for applet in [
            "sh", "ash", "env", "ls", "cat", "echo", "mkdir", "rm", "cp", "mv", "grep",
            "sed", "awk", "tr", "uname", "pwd", "head", "tail", "wc", "sort", "uniq",
            "chmod", "touch", "dirname", "basename",
        ] {
            let link_path = rootfs.join("bin").join(applet);
            if link_path.symlink_metadata().is_err() {
                let _ = symlink("busybox", &link_path);
            }
        }
    }

    let bin_sh = rootfs.join("bin/sh");
    if bin_sh.symlink_metadata().is_err() {
        for (check_rel, target) in [
            ("usr/bin/dash", "/usr/bin/dash"),
            ("bin/dash", "/bin/dash"),
            ("usr/bin/bash", "/usr/bin/bash"),
            ("bin/bash", "/bin/bash"),
            ("usr/bin/busybox", "/usr/bin/busybox"),
            ("bin/busybox", "/bin/busybox"),
        ] {
            if rootfs.join(check_rel).symlink_metadata().is_ok() {
                let _ = symlink(target, &bin_sh);
                break;
            }
        }
    }

    let ld_dst = rootfs.join("lib64/ld-linux-x86-64.so.2");
    if ld_dst.symlink_metadata().is_err() {
        for cand in [
            "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "usr/lib64/ld-linux-x86-64.so.2",
        ] {
            if rootfs.join(cand).symlink_metadata().is_ok() {
                let _ = symlink(format!("/{}", cand), &ld_dst);
                break;
            }
        }
    }

    // Debian Trixie usrmerge compatibility: `libc.so` linker script references `/lib/<arch>-linux-gnu/libc.so.6`
    for multiarch in ["x86_64-linux-gnu", "aarch64-linux-gnu"] {
        let usr_ma = rootfs.join("usr/lib").join(multiarch);
        let lib_ma = rootfs.join("lib").join(multiarch);
        if usr_ma.exists() && lib_ma.symlink_metadata().is_err() {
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

fn link_tree(src: &Path, dst: &Path) -> Result<(), String> {
    let entries =
        fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {}", e))?;
        let fname = entry.file_name();
        if fname == ".graft-complete" || fname == ".graft-modes.json" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&fname);
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("lstat {}: {}", src_path.display(), e))?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)
                .map_err(|e| format!("read_link {}: {}", src_path.display(), e))?;
            // Don't clobber an existing real directory (e.g. Debian usrmerge symlink vs pre-created dir)
            if dst_path.symlink_metadata().map(|m| m.file_type().is_dir()).unwrap_or(false) {
                continue;
            }
            if dst_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            let _ = symlink(&link_target, &dst_path);
        } else if ft.is_dir() {
            if dst_path
                .symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::create_dir_all(&dst_path);
            } else {
                fs::create_dir_all(&dst_path)
                    .map_err(|e| format!("mkdir {}: {}", dst_path.display(), e))?;
            }
            link_tree(&src_path, &dst_path)?;
        } else if ft.is_file() {
            if dst_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            if fs::hard_link(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|e| format!("copy {}: {}", src_path.display(), e))?;
            }
        }
    }
    Ok(())
}

fn sanitize_rel_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => return None,
        }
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
