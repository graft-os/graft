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

const CACHYOS_MIRROR: &str = "https://mirror.cachyos.org/repo";

fn default_cachyos_mirror() -> String {
    std::env::var("GRAFT_CACHYOS_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| CACHYOS_MIRROR.to_string())
}

/// One pacman repository database to load, in pacman priority order.
#[derive(Debug, Clone, PartialEq)]
pub struct PacmanRepo {
    pub name: String,
    /// Directory holding `<name>.db` and the package files.
    pub base_url: String,
    pub cache_file_tag: String,
    /// Missing optional repositories are skipped with a note.
    pub optional: bool,
    pub immutable: bool,
}

/// Expands a `pacman.conf`-style `Server` template (`$repo`, `$arch`).
pub fn expand_server_template(template: &str, repo: &str, arch: &str) -> String {
    template
        .replace("$repo", repo)
        .replace("$arch", arch)
        .trim_end_matches('/')
        .to_string()
}

/// CachyOS optimized repository set for a microarchitecture level (`release`).
/// Returns (march directory, repository names) highest priority first.
pub fn cachyos_repos(level: &str) -> Result<(&'static str, Vec<&'static str>), String> {
    match level {
        "v3" | "x86_64_v3" => Ok((
            "x86_64_v3",
            vec!["cachyos-v3", "cachyos-core-v3", "cachyos-extra-v3"],
        )),
        "v4" | "x86_64_v4" => Ok((
            "x86_64_v4",
            vec!["cachyos-v4", "cachyos-core-v4", "cachyos-extra-v4"],
        )),
        "znver4" => Ok((
            "znver4",
            vec![
                "cachyos-znver4",
                "cachyos-core-znver4",
                "cachyos-extra-znver4",
            ],
        )),
        "x86_64" | "generic" | "latest" => Ok(("x86_64", vec![])),
        other => Err(format!(
            "unknown CachyOS level '{}' (use release = \"v3\", \"v4\", \"znver4\" or \"generic\")",
            other
        )),
    }
}

/// The ordered repository list (pacman `[repo]` order) for an Arch-family domain:
/// user overlay `repos` first, then CachyOS repositories (for `registry.cachyos`), then
/// Arch's own `core`/`extra`/`multilib`.
pub fn pacman_repo_plan(domain: &AbiDomain) -> Result<Vec<PacmanRepo>, String> {
    let mut plan = Vec::new();
    for r in domain.repos.iter() {
        let url_tag = &crate::store::sha256_hex(r.url.as_bytes())[..12];
        plan.push(PacmanRepo {
            name: r.name.clone(),
            base_url: expand_server_template(&r.url, &r.name, &domain.arch),
            cache_file_tag: format!("pacman-{}-{}-{}", r.name, url_tag, domain.arch),
            optional: false,
            immutable: false,
        });
    }

    let arch_release = if domain.provider == "cachyos" {
        if domain.arch != "x86_64" {
            return Err(format!(
                "CachyOS only publishes x86_64 repositories (got arch '{}')",
                domain.arch
            ));
        }
        let (march, repos) = cachyos_repos(&domain.release)?;
        let mirror = default_cachyos_mirror();
        for repo in repos {
            plan.push(PacmanRepo {
                name: repo.to_string(),
                base_url: format!("{}/{}/{}", mirror, march, repo),
                cache_file_tag: format!("cachyos-{}-{}", march, repo),
                optional: repo.starts_with("cachyos-znver4"),
                immutable: false,
            });
        }
        plan.push(PacmanRepo {
            name: "cachyos".to_string(),
            base_url: format!("{}/x86_64/cachyos", mirror),
            cache_file_tag: "cachyos-x86_64-cachyos".to_string(),
            optional: false,
            immutable: false,
        });
        "latest".to_string()
    } else {
        domain.release.clone()
    };

    let ala_date = parse_ala_date(&arch_release);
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
    for &repo in repos {
        plan.push(PacmanRepo {
            name: repo.to_string(),
            base_url: format!("{}/{}/os/{}", base_mirror, repo, domain.arch),
            cache_file_tag: format!("arch-{}-{}-{}", arch_release, repo, domain.arch),
            optional: repo == "multilib",
            immutable: is_archive,
        });
    }
    Ok(plan)
}

/// Fetches (or loads cached) the pacman repository databases of an Arch-family domain
/// (Arch Linux, CachyOS, plus any overlay `repos`). Like pacman, when several repositories
/// ship a package of the same name the earliest repository in the plan wins, regardless of version.
pub fn load_arch_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let plan = pacman_repo_plan(domain)?;

    // Fetch and decompress repo databases in parallel, then parse deterministically in plan order.
    let fetched: Vec<Option<(PacmanRepo, Vec<u8>)>> = std::thread::scope(|s| {
        let handles: Vec<_> = plan
            .iter()
            .map(|repo| {
                let db_url = format!("{}/{}.db", repo.base_url, repo.name);
                let cache_file = cache_dir
                    .join("indices")
                    .join(format!("{}.db", repo.cache_file_tag));
                s.spawn(move || -> Result<Option<(PacmanRepo, Vec<u8>)>, String> {
                    let db_bytes = if cache_is_fresh(&cache_file, repo.immutable, refresh) {
                        fs::read(&cache_file)
                            .map_err(|e| format!("failed reading cached pacman db: {}", e))?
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
                                let tmp = cache_file.with_extension(format!(
                                    "tmp-{}-{}",
                                    std::process::id(),
                                    tid
                                ));
                                if fs::write(&tmp, &buf).is_ok() {
                                    let _ = fs::rename(&tmp, &cache_file);
                                }
                                buf
                            }
                            Err(e) if repo.optional => {
                                eprintln!("  [skip] optional pacman repo {} ({})", repo.name, e);
                                return Ok(None);
                            }
                            Err(e) => return Err(format!("pacman repo '{}': {}", repo.name, e)),
                        }
                    };
                    let tar_bytes = decompress_auto(&db_bytes)?;
                    Ok(Some((repo.clone(), tar_bytes)))
                })
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(
                h.join()
                    .map_err(|_| "pacman index worker thread panicked".to_string())??,
            );
        }
        Ok::<_, String>(out)
    })?;

    // The solver prefers higher `provider_priority` among virtual providers, so earlier
    // (higher-priority) repositories get larger values.
    let mut priority = plan.len() as u32;
    for (repo, tar_bytes) in fetched.into_iter().flatten() {
        let mut repo_index = RegistryIndex::new(domain.clone());
        parse_arch_db_tar(&tar_bytes, &repo.base_url, &mut repo_index)?;
        for (name, versions) in repo_index.packages {
            if index.packages.contains_key(&name) {
                // Shadowed by a higher-priority repository (pacman semantics).
                continue;
            }
            for mut pkg in versions {
                pkg.provider_priority = priority;
                index.insert(pkg);
            }
        }
        priority = priority.saturating_sub(1);
    }

    add_implicit_base_runtime(&mut index);
    Ok(index)
}

/// Arch packaging assumes GCC's runtime (`libgcc_s`, `libstdc++`) is always installed, so most
/// C/C++ packages never declare it (fastfetch, ...). graft environments contain only the
/// declared closure, so model the assumption explicitly: everything links glibc, and glibc now
/// pulls GCC's runtime (`libgcc` + `libstdc++` on current Arch, `gcc-libs` before the split).
fn add_implicit_base_runtime(index: &mut RegistryIndex) {
    let implicit: Vec<&str> =
        if index.packages.contains_key("libgcc") && index.packages.contains_key("libstdc++") {
            vec!["libgcc", "libstdc++"]
        } else if index.packages.contains_key("gcc-libs") {
            vec!["gcc-libs"]
        } else {
            return;
        };
    if let Some(versions) = index.packages.get_mut("glibc") {
        for v in versions {
            for dep in &implicit {
                if !v
                    .depends
                    .iter()
                    .any(|d| crate::registry::strip_version_constraint(d) == *dep)
                {
                    v.depends.push(dep.to_string());
                }
            }
        }
    }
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
    let mut base = String::new();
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
            "%BASE%" => base = line.to_string(),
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
        source: (!base.is_empty()).then_some(base),
        source_version: None,
    })
}
