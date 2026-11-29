use crate::lang::types::AbiDomain;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use flate2::read::GzDecoder;
use ruzstd::StreamingDecoder;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use tar::Archive;

const ARCH_MIRROR: &str = "https://geo.mirror.pkgbuild.com";

fn default_arch_mirror() -> String {
    std::env::var("GRAFT_ARCH_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ARCH_MIRROR.to_string())
}

fn parse_ala_date(release: &str) -> Option<(&str, &str, &str)> {
    let parts: Vec<&str> = release.split('-').collect();
    if parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()))
    {
        Some((parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

/// Fetches (or loads cached) Arch Linux `core.db` and `extra.db` repositories.
pub fn load_arch_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let ala_date = parse_ala_date(&domain.release);
    let is_archive = ala_date.is_some();
    let base_mirror = if let Some((y, m, d)) = ala_date {
        // Snapshot date format YYYY-MM-DD -> Arch Linux Archive (ALA)
        format!("https://archive.archlinux.org/repos/{}/{}/{}", y, m, d)
    } else {
        default_arch_mirror()
    };

    let repos: &[&str] = if domain.arch == "x86_64" {
        &["core", "extra", "multilib"]
    } else {
        &["core", "extra"]
    };

    // Fetch and decompress Arch repo databases in parallel, then parse deterministically.
    let fetched: Vec<(String, Vec<u8>)> = std::thread::scope(|s| {
        let handles: Vec<_> = repos
            .iter()
            .map(|&repo| {
                let db_url = format!("{}/{}/os/{}/{}.db", base_mirror, repo, domain.arch, repo);
                let repo_base = format!("{}/{}/os/{}", base_mirror, repo, domain.arch);
                let cache_file = cache_dir
                    .join("indices")
                    .join(format!("arch-{}-{}-{}.db", domain.release, repo, domain.arch));
                s.spawn(move || -> Result<Option<(String, Vec<u8>)>, String> {
                    let db_bytes = if cache_is_fresh(&cache_file, is_archive, refresh) {
                        fs::read(&cache_file)
                            .map_err(|e| format!("failed reading cached Arch db: {}", e))?
                    } else {
                        eprintln!("  [fetch] {}", db_url);
                        match http_get_bytes(&db_url) {
                            Ok(buf) => {
                                if let Some(parent) = cache_file.parent() {
                                    fs::create_dir_all(parent)
                                        .map_err(|e| format!("mkdir cache dir: {}", e))?;
                                }
                                let tid = format!("{:?}", std::thread::current().id())
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric())
                                    .collect::<String>();
                                let tmp = cache_file
                                    .with_extension(format!("tmp-{}-{}", std::process::id(), tid));
                                if fs::write(&tmp, &buf).is_ok() {
                                    let _ = fs::rename(&tmp, &cache_file);
                                }
                                buf
                            }
                            Err(e) if repo == "multilib" => {
                                eprintln!("  [skip] optional Arch repo {} ({})", repo, e);
                                return Ok(None);
                            }
                            Err(e) => return Err(e),
                        }
                    };
                    let tar_bytes = decompress_auto(&db_bytes)?;
                    Ok(Some((repo_base, tar_bytes)))
                })
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if let Some(item) = h
                .join()
                .map_err(|_| "Arch index worker thread panicked".to_string())??
            {
                out.push(item);
            }
        }
        Ok::<Vec<(String, Vec<u8>)>, String>(out)
    })?;

    for (repo_base, tar_bytes) in fetched {
        parse_arch_db_tar(&tar_bytes, &repo_base, &mut index)?;
    }

    Ok(index)
}

fn decompress_auto(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(bytes);
        dec.read_to_end(&mut out)
            .map_err(|e| format!("gzip decode error in Arch .db: {}", e))?;
    } else if bytes.len() >= 4
        && bytes[0] == 0x28
        && bytes[1] == 0xb5
        && bytes[2] == 0x2f
        && bytes[3] == 0xfd
    {
        let mut dec = StreamingDecoder::new(Cursor::new(bytes))
            .map_err(|e| format!("zstd init error in Arch .db: {}", e))?;
        dec.read_to_end(&mut out)
            .map_err(|e| format!("zstd decode error in Arch .db: {}", e))?;
    } else if bytes.len() >= 6 && &bytes[..6] == b"\xfd7zXZ\x00" {
        let mut cursor = Cursor::new(bytes);
        lzma_rs::xz_decompress(&mut cursor, &mut out)
            .map_err(|e| format!("xz decode error in Arch .db: {}", e))?;
    } else {
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

fn parse_arch_db_tar(
    tar_bytes: &[u8],
    repo_base_url: &str,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| format!("tar read error in Arch .db: {}", e))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar path error: {}", e))?
            .to_string_lossy()
            .to_string();
        if path.ends_with("/desc") || path == "desc" {
            let mut desc = String::new();
            entry
                .read_to_string(&mut desc)
                .map_err(|e| format!("read desc error: {}", e))?;
            if let Some(pkg) = parse_arch_desc(&desc, repo_base_url) {
                index.insert(pkg);
            }
        }
    }
    Ok(())
}

/// Parses a single Arch pacman `desc` entry into `PackageMeta`.
pub fn parse_arch_desc(desc: &str, repo_base_url: &str) -> Option<PackageMeta> {
    let mut filename = String::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut arch = String::new();
    let mut description = String::new();
    let mut license = String::new();
    let mut size = 0u64;
    let mut installed_size = 0u64;
    let mut sha256 = String::new();
    let mut depends = Vec::new();
    let mut provides = Vec::new();
    let mut conflicts = Vec::new();

    let mut current_section = "";
    for raw_line in desc.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            current_section = "";
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') {
            current_section = line;
            continue;
        }
        match current_section {
            "%FILENAME%" => filename = line.to_string(),
            "%NAME%" => name = line.to_string(),
            "%VERSION%" => version = line.to_string(),
            "%ARCH%" => arch = line.to_string(),
            "%DESC%" => description = line.to_string(),
            "%LICENSE%" => {
                if !license.is_empty() {
                    license.push_str(", ");
                }
                license.push_str(line);
            }
            "%CSIZE%" => size = line.parse().unwrap_or(0),
            "%ISIZE%" => installed_size = line.parse().unwrap_or(0),
            "%SHA256SUM%" => sha256 = line.to_string(),
            "%DEPENDS%" => depends.push(line.to_string()),
            "%PROVIDES%" => provides.push(line.to_string()),
            "%CONFLICTS%" => conflicts.push(line.to_string()),
            _ => {}
        }
    }

    if name.is_empty() || version.is_empty() || filename.is_empty() {
        return None;
    }

    let download_url = format!("{}/{}", repo_base_url.trim_end_matches('/'), filename);
    Some(PackageMeta {
        name,
        version,
        arch,
        description,
        license,
        size,
        installed_size,
        upstream_checksum: sha256,
        download_url,
        depends,
        recommends: Vec::new(),
        provides,
        provider_priority: 0,
        conflicts,
        essential: false,
    })
}
