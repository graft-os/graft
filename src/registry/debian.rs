use crate::lang::types::AbiDomain;
use crate::registry::{PackageMeta, RegistryIndex};
use flate2::read::GzDecoder;
use std::fs;
use std::io::Read;
use std::path::Path;

const DEBIAN_MIRROR: &str = "https://deb.debian.org/debian";

pub fn map_debian_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Fetches (or loads cached) Debian `Packages.gz` for `main`, `contrib`, `non-free`, and `non-free-firmware`
/// and parses them into the unified `RegistryIndex`.
pub fn load_debian_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let deb_arch = map_debian_arch(&domain.arch);

    for component in ["main", "contrib", "non-free", "non-free-firmware"] {
        let url = format!(
            "{}/dists/{}/{}/binary-{}/Packages.gz",
            DEBIAN_MIRROR, domain.release, component, deb_arch
        );
        let cache_file = cache_dir.join("indices").join(format!(
            "debian-{}-{}-{}-Packages.gz",
            domain.release, component, deb_arch
        ));

        let gz_bytes = if !refresh && cache_file.exists() {
            fs::read(&cache_file)
                .map_err(|e| format!("failed reading cached Debian index: {}", e))?
        } else {
            eprintln!("  [fetch] {}", url);
            match ureq::get(&url).call() {
                Ok(resp) => {
                    let mut buf = Vec::new();
                    resp.into_reader()
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("error reading Debian Packages.gz: {}", e))?;
                    if let Some(parent) = cache_file.parent() {
                        fs::create_dir_all(parent).map_err(|e| format!("mkdir cache dir: {}", e))?;
                    }
                    let _ = fs::write(&cache_file, &buf);
                    buf
                }
                Err(e) if component != "main" => {
                    // Older releases or snapshots may not carry every optional component
                    eprintln!("  [skip] optional component {} ({})", component, e);
                    continue;
                }
                Err(e) => {
                    return Err(format!("HTTP error fetching {}: {}", url, e));
                }
            }
        };

        let mut decoder = GzDecoder::new(&gz_bytes[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| format!("gzip decode error in Debian {} Packages.gz: {}", component, e))?;

        parse_debian_packages(&text, DEBIAN_MIRROR, &mut index);
    }

    Ok(index)
}

/// Parses RFC822-style Debian `Packages` stanzas into `RegistryIndex`.
pub fn parse_debian_packages(text: &str, mirror_base: &str, index: &mut RegistryIndex) {
    for stanza in text.split("\n\n") {
        let stanza = stanza.trim();
        if stanza.is_empty() {
            continue;
        }
        let mut name = String::new();
        let mut version = String::new();
        let mut arch = String::new();
        let mut description = String::new();
        let mut filename = String::new();
        let mut size = 0u64;
        let mut installed_size = 0u64;
        let mut sha256 = String::new();
        let mut depends = Vec::new();
        let mut provides = Vec::new();

        for line in stanza.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                match k {
                    "Package" => name = v.to_string(),
                    "Version" => version = v.to_string(),
                    "Architecture" => arch = v.to_string(),
                    "Description" => description = v.to_string(),
                    "Filename" => filename = v.to_string(),
                    "Size" => size = v.parse().unwrap_or(0),
                    "Installed-Size" => installed_size = v.parse::<u64>().unwrap_or(0) * 1024,
                    "SHA256" => sha256 = v.to_string(),
                    "Depends" | "Pre-Depends" => {
                        for group in v.split(',') {
                            let group = group.trim();
                            if group.is_empty() {
                                continue;
                            }
                            // Preserve OR-alternatives as `a|b` after stripping version & :any qualifiers
                            let alts: Vec<String> = group
                                .split('|')
                                .map(|alt| clean_debian_dep_name(alt))
                                .filter(|s| !s.is_empty())
                                .collect();
                            if !alts.is_empty() {
                                depends.push(alts.join("|"));
                            }
                        }
                    }
                    "Provides" => {
                        for item in v.split(',') {
                            let cleaned = clean_debian_dep_name(item);
                            if !cleaned.is_empty() {
                                provides.push(cleaned);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if !name.is_empty() && !version.is_empty() && !filename.is_empty() {
            let download_url = format!("{}/{}", mirror_base.trim_end_matches('/'), filename);
            index.insert(PackageMeta {
                name,
                version,
                arch,
                description,
                license: String::new(),
                size,
                installed_size,
                upstream_checksum: sha256,
                download_url,
                depends,
                provides,
                provider_priority: 0,
            });
        }
    }
}

fn clean_debian_dep_name(raw: &str) -> String {
    let before_ver = raw.split('(').next().unwrap_or(raw).trim();
    let before_arch = before_ver.split(':').next().unwrap_or(before_ver).trim();
    before_arch.to_string()
}
