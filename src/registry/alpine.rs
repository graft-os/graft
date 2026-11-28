use crate::lang::types::AbiDomain;
use crate::registry::{PackageMeta, RegistryIndex};
use flate2::bufread::GzDecoder;
use std::fs;
use std::io::{BufRead, Cursor, Read};
use std::path::Path;
use tar::Archive;

const ALPINE_MIRROR: &str = "https://dl-cdn.alpinelinux.org/alpine";

/// Loads both `main` and `community` Alpine repositories for the given release/arch.
pub fn load_alpine_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let release_tag = if domain.release.starts_with('v') || domain.release == "edge" {
        domain.release.clone()
    } else {
        format!("v{}", domain.release)
    };

    for repo in ["main", "community"] {
        let index_url = format!(
            "{}/{}/{}/{}/APKINDEX.tar.gz",
            ALPINE_MIRROR, release_tag, repo, domain.arch
        );
        let cache_file = cache_dir
            .join("indices")
            .join(format!("alpine-{}-{}-{}.tar.gz", release_tag, repo, domain.arch));

        let bytes = if !refresh && cache_file.exists() {
            fs::read(&cache_file)
                .map_err(|e| format!("failed reading cached index {}: {}", cache_file.display(), e))?
        } else {
            eprintln!("  [fetch] {}", index_url);
            let resp = ureq::get(&index_url)
                .call()
                .map_err(|e| format!("HTTP error fetching {}: {}", index_url, e))?;
            let mut buf = Vec::new();
            resp.into_reader()
                .read_to_end(&mut buf)
                .map_err(|e| format!("error reading response body from {}: {}", index_url, e))?;
            if let Some(parent) = cache_file.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating cache dir: {}", e))?;
            }
            let _ = fs::write(&cache_file, &buf);
            buf
        };

        let apkindex_text = extract_apkindex_text(&bytes)?;
        let base_url = format!(
            "{}/{}/{}/{}",
            ALPINE_MIRROR, release_tag, repo, domain.arch
        );
        parse_apkindex(&apkindex_text, &base_url, &mut index);
    }

    Ok(index)
}

/// Alpine's `APKINDEX.tar.gz` consists of multiple concatenated gzip streams:
/// stream 1: `.SIGN.RSA.*` tar archive
/// stream 2: `APKINDEX` + `DESCRIPTION` tar archive
/// We iterate each gzip member individually using `flate2::bufread::GzDecoder`.
pub fn extract_apkindex_text(gzip_bytes: &[u8]) -> Result<String, String> {
    let mut cursor = Cursor::new(gzip_bytes);
    while (cursor.position() as usize) < gzip_bytes.len() {
        let buf = cursor
            .fill_buf()
            .map_err(|e| format!("cursor read error: {}", e))?;
        if buf.len() < 2 || buf[0] != 0x1f || buf[1] != 0x8b {
            break;
        }
        let mut decoder = GzDecoder::new(&mut cursor);
        let mut tar_bytes = Vec::new();
        decoder
            .read_to_end(&mut tar_bytes)
            .map_err(|e| format!("gzip decode error in APKINDEX.tar.gz: {}", e))?;

        let mut archive = Archive::new(Cursor::new(tar_bytes));
        let entries = archive
            .entries()
            .map_err(|e| format!("tar read error in APKINDEX.tar.gz: {}", e))?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| format!("tar entry error: {}", e))?;
            let path = entry
                .path()
                .map_err(|e| format!("tar path error: {}", e))?
                .to_string_lossy()
                .to_string();
            if path == "APKINDEX" || path == "./APKINDEX" {
                let mut text = String::new();
                entry
                    .read_to_string(&mut text)
                    .map_err(|e| format!("error reading APKINDEX content: {}", e))?;
                return Ok(text);
            }
        }
    }
    Err("APKINDEX file not found inside APKINDEX.tar.gz".to_string())
}

pub fn parse_apkindex(text: &str, repo_base_url: &str, index: &mut RegistryIndex) {
    for stanza in text.split("\n\n") {
        let stanza = stanza.trim();
        if stanza.is_empty() {
            continue;
        }
        let mut name = String::new();
        let mut version = String::new();
        let mut arch = String::new();
        let mut description = String::new();
        let mut license = String::new();
        let mut size = 0u64;
        let mut installed_size = 0u64;
        let mut checksum = String::new();
        let mut depends = Vec::new();
        let mut provides = Vec::new();
        let mut provider_priority = 0u32;

        for line in stanza.lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k {
                    "C" => checksum = v.to_string(),
                    "P" => name = v.to_string(),
                    "V" => version = v.to_string(),
                    "A" => arch = v.to_string(),
                    "S" => size = v.parse().unwrap_or(0),
                    "I" => installed_size = v.parse().unwrap_or(0),
                    "T" => description = v.to_string(),
                    "L" => license = v.to_string(),
                    "D" => {
                        depends = v
                            .split_whitespace()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect();
                    }
                    "p" => {
                        provides = v
                            .split_whitespace()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect();
                    }
                    "k" => provider_priority = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        if !name.is_empty() && !version.is_empty() {
            let download_url = format!("{}/{}-{}.apk", repo_base_url, name, version);
            index.insert(PackageMeta {
                name,
                version,
                arch,
                description,
                license,
                size,
                installed_size,
                upstream_checksum: checksum,
                download_url,
                depends,
                provides,
                provider_priority,
                conflicts: Vec::new(),
                essential: false,
            });
        }
    }
}
