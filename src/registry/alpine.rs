use crate::lang::types::AbiDomain;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use flate2::bufread::GzDecoder;
use std::fs;
use std::io::{BufRead, Cursor, Read};
use std::path::Path;
use tar::Archive;

const ALPINE_MIRROR: &str = "https://dl-cdn.alpinelinux.org/alpine";

fn default_alpine_mirror() -> String {
    std::env::var("GRAFT_ALPINE_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ALPINE_MIRROR.to_string())
}

/// Loads both `main` and `community` Alpine repositories for the given release/arch.
pub fn load_alpine_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let mirror = default_alpine_mirror();
    let release_tag = if domain.release.starts_with('v') || domain.release == "edge" {
        domain.release.clone()
    } else {
        format!("v{}", domain.release)
    };

    // Fetch and extract `main` + `community` APKINDEX archives in parallel, then parse in order.
    let fetched: Vec<(String, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = ["main", "community"]
            .into_iter()
            .map(|repo| {
                let index_url = format!(
                    "{}/{}/{}/{}/APKINDEX.tar.gz",
                    mirror, release_tag, repo, domain.arch
                );
                let base_url = format!("{}/{}/{}/{}", mirror, release_tag, repo, domain.arch);
                let cache_file = cache_dir.join("indices").join(format!(
                    "alpine-{}-{}-{}.tar.gz",
                    release_tag, repo, domain.arch
                ));
                s.spawn(move || -> Result<(String, String), String> {
                    let bytes = if cache_is_fresh(&cache_file, false, refresh) {
                        fs::read(&cache_file).map_err(|e| {
                            format!(
                                "failed reading cached index {}: {}",
                                cache_file.display(),
                                e
                            )
                        })?
                    } else {
                        eprintln!("  [fetch] {}", index_url);
                        let buf = http_get_bytes(&index_url)?;
                        if let Some(parent) = cache_file.parent() {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("failed creating cache dir: {}", e))?;
                        }
                        let tid = format!("{:?}", std::thread::current().id())
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .collect::<String>();
                        let tmp = cache_file.with_extension(format!(
                            "tmp-{}-{}",
                            std::process::id(),
                            tid
                        ));
                        if fs::write(&tmp, &buf).is_ok() {
                            let _ = fs::rename(&tmp, &cache_file);
                        }
                        buf
                    };
                    let text = extract_apkindex_text(&bytes)?;
                    Ok((base_url, text))
                })
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            let item = h
                .join()
                .map_err(|_| "Alpine index worker thread panicked".to_string())??;
            out.push(item);
        }
        Ok::<Vec<(String, String)>, String>(out)
    })?;

    for (base_url, apkindex_text) in fetched {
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
        let mut conflicts = Vec::new();
        let mut provides = Vec::new();
        let mut provider_priority = 0u32;
        let mut origin = String::new();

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
                        for tok in v.split_whitespace().filter(|s| !s.is_empty()) {
                            if let Some(c) = tok.strip_prefix('!') {
                                if !c.is_empty() {
                                    conflicts.push(c.to_string());
                                }
                            } else {
                                depends.push(tok.to_string());
                            }
                        }
                    }
                    "p" => {
                        provides = v
                            .split_whitespace()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .collect();
                    }
                    "k" => provider_priority = v.parse().unwrap_or(0),
                    "o" => origin = v.to_string(),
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
                recommends: Vec::new(),
                provides,
                provider_priority,
                conflicts,
                essential: false,
                source: (!origin.is_empty()).then_some(origin),
                source_version: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::solver;

    #[test]
    fn parse_apkindex_routes_bang_entries_to_conflicts() {
        let raw = "\
P:dash-binsh
V:0.5.12-r0
A:x86_64
D:!busybox-binsh

P:busybox-binsh
V:1.36.1-r0
A:x86_64
D:!dash-binsh
";
        let mut idx = RegistryIndex::new(AbiDomain {
            provider: "alpine".into(),
            release: "3.21".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        });
        parse_apkindex(raw, "https://example.com", &mut idx);
        let dash = idx.get_latest("dash-binsh").unwrap();
        assert!(dash.depends.is_empty());
        assert_eq!(dash.conflicts, vec!["busybox-binsh"]);
        let err =
            solver::resolve(&idx, &["dash-binsh".into(), "busybox-binsh".into()]).unwrap_err();
        assert!(err.contains("conflict"), "{}", err);
    }
}
