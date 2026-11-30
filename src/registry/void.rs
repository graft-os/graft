//! Void Linux XBPS (`<arch>-repodata` -> `index.plist`) registry provider.

use crate::lang::types::AbiDomain;
use crate::registry::rpm::unescape_xml;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use flate2::read::GzDecoder;
use ruzstd::StreamingDecoder;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use tar::Archive;

const VOID_MIRROR: &str = "https://repo-default.voidlinux.org";

fn default_void_mirror() -> String {
    std::env::var("GRAFT_VOID_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| VOID_MIRROR.to_string())
}

/// One XBPS repository to load in priority order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoidRepo {
    pub name: String,
    /// Directory hosting `<xbps_arch>-repodata` and `<pkgver>.<arch>.xbps` files.
    pub base_url: String,
    pub xbps_arch: String,
    pub cache_file_tag: String,
    pub priority: u32,
    pub optional: bool,
}

/// Returns the XBPS architecture identifier for a `(release, arch)` pair
/// (e.g. `("glibc", "x86_64")` -> `"x86_64"`, `("musl", "x86_64")` -> `"x86_64-musl"`).
pub fn xbps_arch_for(release: &str, arch: &str) -> Result<(bool, String), String> {
    match release.to_ascii_lowercase().as_str() {
        "glibc" | "current" | "latest" => Ok((false, arch.to_string())),
        "musl" => Ok((true, format!("{}-musl", arch))),
        other => Err(format!(
            "unknown Void Linux release '{}' (use release = \"glibc\" or \"musl\")",
            other
        )),
    }
}

/// Expands `$arch` / `$xbps_arch` variables in user overlay Void repo URLs.
pub fn expand_void_repo_url(template: &str, arch: &str, xbps_arch: &str) -> String {
    template
        .replace("$xbps_arch", xbps_arch)
        .replace("$arch", arch)
        .trim_end_matches('/')
        .to_string()
}

/// Builds the ordered repository plan for a Void Linux `AbiDomain`.
pub fn void_repo_plan(domain: &AbiDomain) -> Result<Vec<VoidRepo>, String> {
    let (is_musl, xbps_arch) = xbps_arch_for(&domain.release, &domain.arch)?;
    let arch = domain.arch.as_str();
    let mut plan = Vec::new();

    for r in domain.repos.iter() {
        let url_tag = &crate::store::sha256_hex(r.url.as_bytes())[..12];
        plan.push(VoidRepo {
            name: r.name.clone(),
            base_url: expand_void_repo_url(&r.url, arch, &xbps_arch),
            xbps_arch: xbps_arch.clone(),
            cache_file_tag: format!("void-{}-{}-{}", r.name, url_tag, xbps_arch),
            priority: 20,
            optional: false,
        });
    }

    let mirror = default_void_mirror();
    let (main_url, nonfree_url) = if arch == "x86_64" || arch == "i686" {
        if is_musl {
            (
                format!("{}/current/musl", mirror),
                format!("{}/current/musl/nonfree", mirror),
            )
        } else {
            (
                format!("{}/current", mirror),
                format!("{}/current/nonfree", mirror),
            )
        }
    } else {
        // Non-x86 architectures (aarch64, armv7l, ...) place both glibc and musl repodata under
        // `/current/<arch>/`.
        (
            format!("{}/current/{}", mirror, arch),
            format!("{}/current/{}/nonfree", mirror, arch),
        )
    };

    plan.push(VoidRepo {
        name: "current".to_string(),
        base_url: main_url,
        xbps_arch: xbps_arch.clone(),
        cache_file_tag: format!("void-current-{}", xbps_arch),
        priority: 10,
        optional: false,
    });
    plan.push(VoidRepo {
        name: "nonfree".to_string(),
        base_url: nonfree_url,
        xbps_arch,
        cache_file_tag: format!(
            "void-nonfree-{}",
            if is_musl {
                format!("{}-musl", arch)
            } else {
                arch.to_string()
            }
        ),
        priority: 5,
        optional: true,
    });

    Ok(plan)
}

/// Fetches (or reads from cache) all configured XBPS repositories for a Void Linux domain.
pub fn load_void_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let plan = void_repo_plan(domain)?;
    let mut index = RegistryIndex::new(domain.clone());

    let fetched: Vec<Option<(VoidRepo, String)>> = std::thread::scope(|s| {
        let handles: Vec<_> = plan
            .iter()
            .map(|repo| {
                s.spawn(move || -> Result<Option<(VoidRepo, String)>, String> {
                    let repodata_url = format!("{}/{}-repodata", repo.base_url, repo.xbps_arch);
                    let cache_file = cache_dir
                        .join("indices")
                        .join(format!("{}-repodata", repo.cache_file_tag));

                    let bytes = if cache_is_fresh(&cache_file, false, refresh) {
                        fs::read(&cache_file).map_err(|e| {
                            format!("failed reading cached {}: {}", cache_file.display(), e)
                        })?
                    } else {
                        eprintln!("  [fetch] {}", repodata_url);
                        match http_get_bytes(&repodata_url) {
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
                                eprintln!("  [skip] optional void repo {} ({})", repo.name, e);
                                return Ok(None);
                            }
                            Err(e) => return Err(format!("void repo '{}': {}", repo.name, e)),
                        }
                    };

                    let plist_xml = extract_repodata_index_plist(&bytes)?;
                    Ok(Some((repo.clone(), plist_xml)))
                })
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(
                h.join()
                    .map_err(|_| "void index worker thread panicked".to_string())??,
            );
        }
        Ok::<_, String>(out)
    })?;

    for (repo, plist_xml) in fetched.into_iter().flatten() {
        parse_xbps_index_plist(&plist_xml, &repo.base_url, repo.priority, &mut index)?;
    }

    Ok(index)
}

/// Decompresses an XBPS `<arch>-repodata` archive (zstd, gzip, xz, or raw tar) and extracts
/// the UTF-8 contents of `index.plist`.
pub fn extract_repodata_index_plist(repodata_bytes: &[u8]) -> Result<String, String> {
    let tar_bytes = decompress_repodata(repodata_bytes)?;
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| format!("tar read error in XBPS repodata: {}", e))?;
    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| format!("tar entry error in XBPS repodata: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar path error in XBPS repodata: {}", e))?
            .to_string_lossy()
            .to_string();
        if path == "index.plist" || path == "./index.plist" {
            let mut text = String::new();
            entry
                .read_to_string(&mut text)
                .map_err(|e| format!("error reading index.plist: {}", e))?;
            return Ok(text);
        }
    }
    Err("index.plist not found inside XBPS repodata archive".to_string())
}

fn decompress_repodata(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() >= 4 && data[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        let mut dec = StreamingDecoder::new(Cursor::new(data))
            .map_err(|e| format!("zstd init error in XBPS repodata: {}", e))?;
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| format!("zstd decode error in XBPS repodata: {}", e))?;
        Ok(out)
    } else if data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b {
        let mut dec = GzDecoder::new(Cursor::new(data));
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| format!("gzip decode error in XBPS repodata: {}", e))?;
        Ok(out)
    } else if data.len() >= 6 && &data[0..6] == b"\xfd7zXZ\x00" {
        let mut out = Vec::new();
        lzma_rs::xz_decompress(&mut Cursor::new(data), &mut out)
            .map_err(|e| format!("xz decode error in XBPS repodata: {}", e))?;
        Ok(out)
    } else {
        Ok(data.to_vec())
    }
}

/// Parses an XBPS Apple XML `index.plist` into `index`.
pub fn parse_xbps_index_plist(
    xml: &str,
    repo_base_url: &str,
    provider_priority: u32,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    let base_trimmed = repo_base_url.trim_end_matches('/');

    #[derive(Default)]
    struct PkgAcc {
        key_name: String,
        pkgver: String,
        arch: String,
        description: String,
        license: String,
        size: u64,
        installed_size: u64,
        sha256: String,
        sourcepkg: String,
        depends: Vec<String>,
        provides: Vec<String>,
        conflicts: Vec<String>,
    }

    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut cur_pkg = PkgAcc::default();
    let mut current_field = String::new();
    let mut top_key = String::new();

    // Fast token walk over `<tag>...</tag>` elements in the plist.
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        i += lt_rel + 1;
        if i >= bytes.len() {
            break;
        }
        // Skip comments, processing instructions, DOCTYPE.
        if bytes[i] == b'?' || bytes[i] == b'!' {
            if bytes[i..].starts_with(b"!--") {
                if let Some(end) = xml[i..].find("-->") {
                    i += end + 3;
                    continue;
                } else {
                    break;
                }
            }
            if let Some(gt_rel) = bytes[i..].iter().position(|&b| b == b'>') {
                i += gt_rel + 1;
                continue;
            } else {
                break;
            }
        }
        let Some(gt_rel) = bytes[i..].iter().position(|&b| b == b'>') else {
            break;
        };
        let tag_raw = xml[i..i + gt_rel].trim();
        i += gt_rel + 1;

        if tag_raw.ends_with('/') {
            // Self-closing tag like `<true/>`, `<false/>`, `<array/>`, `<dict/>`.
            continue;
        }
        if let Some(end_tag) = tag_raw.strip_prefix('/') {
            let end_name = end_tag.trim();
            match end_name {
                "dict" => {
                    if dict_depth == 2 {
                        // Finish current package record.
                        if !cur_pkg.pkgver.is_empty() && !cur_pkg.arch.is_empty() {
                            let (name, version) = split_xbps_pkgver(&cur_pkg.pkgver)
                                .unwrap_or_else(|| (cur_pkg.key_name.clone(), String::new()));
                            if !name.is_empty() && !version.is_empty() {
                                let download_url = format!(
                                    "{}/{}.{}.xbps",
                                    base_trimmed, cur_pkg.pkgver, cur_pkg.arch
                                );
                                let source = (!cur_pkg.sourcepkg.is_empty())
                                    .then(|| cur_pkg.sourcepkg.clone());
                                index.insert(PackageMeta {
                                    name,
                                    version,
                                    arch: std::mem::take(&mut cur_pkg.arch),
                                    description: std::mem::take(&mut cur_pkg.description),
                                    license: std::mem::take(&mut cur_pkg.license),
                                    size: cur_pkg.size,
                                    installed_size: cur_pkg.installed_size,
                                    upstream_checksum: std::mem::take(&mut cur_pkg.sha256),
                                    download_url,
                                    depends: std::mem::take(&mut cur_pkg.depends),
                                    recommends: Vec::new(),
                                    provides: std::mem::take(&mut cur_pkg.provides),
                                    provider_priority,
                                    conflicts: std::mem::take(&mut cur_pkg.conflicts),
                                    essential: false,
                                    source,
                                    source_version: None,
                                });
                            }
                        }
                        cur_pkg = PkgAcc::default();
                        current_field.clear();
                    }
                    dict_depth = dict_depth.saturating_sub(1);
                }
                "array" => {
                    array_depth = array_depth.saturating_sub(1);
                }
                _ => {}
            }
            continue;
        }

        // Opening tag (strip any attributes like `<plist version="1.0">`).
        let tag_name = tag_raw.split_whitespace().next().unwrap_or("");
        match tag_name {
            "dict" => {
                dict_depth += 1;
                if dict_depth == 2 {
                    cur_pkg = PkgAcc {
                        key_name: std::mem::take(&mut top_key),
                        ..Default::default()
                    };
                    current_field.clear();
                }
            }
            "array" => {
                array_depth += 1;
            }
            "key" | "string" | "integer" => {
                let close_pat = format!("</{}>", tag_name);
                let Some(close_rel) = xml[i..].find(&close_pat) else {
                    break;
                };
                let raw_val = &xml[i..i + close_rel];
                i += close_rel + close_pat.len();
                let val = unescape_xml(raw_val.trim());

                match tag_name {
                    "key" => {
                        if dict_depth == 1 {
                            top_key = val;
                        } else if dict_depth == 2 {
                            current_field = val;
                        }
                    }
                    "string" => {
                        if dict_depth == 2 && array_depth == 0 {
                            match current_field.as_str() {
                                "pkgver" => cur_pkg.pkgver = val,
                                "architecture" => cur_pkg.arch = val,
                                "filename-sha256" => cur_pkg.sha256 = val,
                                "short_desc" => cur_pkg.description = val,
                                "license" => cur_pkg.license = val,
                                "sourcepkg" => cur_pkg.sourcepkg = val,
                                _ => {}
                            }
                        } else if dict_depth == 2 && array_depth == 1 {
                            match current_field.as_str() {
                                "run_depends" => {
                                    let norm = normalize_xbps_spec(&val);
                                    if !norm.is_empty() && !cur_pkg.depends.contains(&norm) {
                                        cur_pkg.depends.push(norm);
                                    }
                                }
                                // XBPS `replaces` only marks packages this one may supersede on
                                // install; like xbps itself, it never satisfies a dependency.
                                "provides" => {
                                    let norm = normalize_xbps_provide(&val);
                                    if !norm.is_empty() && !cur_pkg.provides.contains(&norm) {
                                        cur_pkg.provides.push(norm);
                                    }
                                }
                                "shlib-provides" => {
                                    if !val.is_empty() && !cur_pkg.provides.contains(&val) {
                                        cur_pkg.provides.push(val);
                                    }
                                }
                                "conflicts" => {
                                    let norm = normalize_xbps_spec(&val);
                                    if !norm.is_empty() && !cur_pkg.conflicts.contains(&norm) {
                                        cur_pkg.conflicts.push(norm);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "integer" if dict_depth == 2 && array_depth == 0 => {
                        match current_field.as_str() {
                            "filename-size" => cur_pkg.size = val.parse().unwrap_or(0),
                            "installed_size" => cur_pkg.installed_size = val.parse().unwrap_or(0),
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Splits an XBPS `pkgver` like `jq-1.7.1_1` or `gtk+3-3.24.43_1` into `(pkgname, version)`.
pub fn split_xbps_pkgver(pkgver: &str) -> Option<(String, String)> {
    let (name, ver) = pkgver.trim().rsplit_once('-')?;
    if name.is_empty() || ver.is_empty() {
        return None;
    }
    Some((name.to_string(), ver.to_string()))
}

/// Normalizes an XBPS dependency/conflict pattern into a Graft constraint spec:
/// - `glibc>=2.39_1` -> `glibc>=2.39_1`
/// - `foo-1.2.3_1` (exact XBPS pkgver pin) -> `foo=1.2.3_1`
/// - `bar` -> `bar`
pub fn normalize_xbps_spec(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains(['<', '>', '=', '~']) {
        return s.to_string();
    }
    if let Some((name, ver)) = s.rsplit_once('-') {
        if !name.is_empty()
            && ver
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            && ver.contains('_')
        {
            return format!("{}={}", name, ver);
        }
    }
    s.to_string()
}

/// Normalizes an XBPS `provides` entry (`awk-0_1` -> `awk=0_1`, `awk>=0` -> `awk`).
fn normalize_xbps_provide(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(idx) = s.find(['<', '>', '=', '~']) {
        let name = s[..idx].trim();
        let rest = &s[idx..];
        if rest == ">=0" {
            return name.to_string();
        }
        return s.to_string();
    }
    if let Some((name, ver)) = s.rsplit_once('-') {
        if !name.is_empty()
            && ver
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            return format!("{}={}", name, ver);
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::solver;

    #[test]
    fn void_repo_plan_handles_glibc_musl_and_aarch64() {
        let glibc_x64 = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = void_repo_plan(&glibc_x64).unwrap();
        assert_eq!(plan.len(), 2);
        assert!(plan[0].base_url.ends_with("/current"));
        assert_eq!(plan[0].xbps_arch, "x86_64");

        let musl_x64 = AbiDomain {
            provider: "void".into(),
            release: "musl".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = void_repo_plan(&musl_x64).unwrap();
        assert!(plan[0].base_url.ends_with("/current/musl"));
        assert_eq!(plan[0].xbps_arch, "x86_64-musl");

        let musl_arm = AbiDomain {
            provider: "void".into(),
            release: "musl".into(),
            arch: "aarch64".into(),
            repos: Default::default(),
        };
        let plan = void_repo_plan(&musl_arm).unwrap();
        assert!(plan[0].base_url.ends_with("/current/aarch64"));
        assert_eq!(plan[0].xbps_arch, "aarch64-musl");
    }

    #[test]
    fn parse_xbps_plist_and_resolve_closure() {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>jq</key>
  <dict>
    <key>architecture</key>
    <string>x86_64</string>
    <key>filename-sha256</key>
    <string>1111111111111111111111111111111111111111111111111111111111111111</string>
    <key>filename-size</key>
    <integer>210000</integer>
    <key>installed_size</key>
    <integer>500000</integer>
    <key>license</key>
    <string>MIT</string>
    <key>pkgver</key>
    <string>jq-1.7.1_1</string>
    <key>short_desc</key>
    <string>Command-line JSON processor</string>
    <key>run_depends</key>
    <array>
      <string>glibc&gt;=2.39_1</string>
      <string>oniguruma&gt;=6.9.9_1</string>
      <string>awk&gt;=0</string>
    </array>
    <key>shlib-provides</key>
    <array>
      <string>libjq.so.1</string>
    </array>
  </dict>
  <key>glibc</key>
  <dict>
    <key>architecture</key>
    <string>x86_64</string>
    <key>filename-sha256</key>
    <string>2222222222222222222222222222222222222222222222222222222222222222</string>
    <key>pkgver</key>
    <string>glibc-2.39_4</string>
  </dict>
  <key>oniguruma</key>
  <dict>
    <key>architecture</key>
    <string>x86_64</string>
    <key>filename-sha256</key>
    <string>3333333333333333333333333333333333333333333333333333333333333333</string>
    <key>pkgver</key>
    <string>oniguruma-6.9.9_1</string>
  </dict>
  <key>gawk</key>
  <dict>
    <key>architecture</key>
    <string>x86_64</string>
    <key>filename-sha256</key>
    <string>4444444444444444444444444444444444444444444444444444444444444444</string>
    <key>pkgver</key>
    <string>gawk-5.3.0_1</string>
    <key>provides</key>
    <array>
      <string>awk-0_1</string>
    </array>
    <key>alternatives</key>
    <dict>
      <key>awk</key>
      <array>
        <string>awk:/usr/bin/gawk</string>
      </array>
    </dict>
  </dict>
</dict>
</plist>"#;

        let domain = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = RegistryIndex::new(domain);
        parse_xbps_index_plist(
            plist,
            "https://repo-default.voidlinux.org/current",
            10,
            &mut idx,
        )
        .unwrap();

        let jq = idx.get_latest("jq").unwrap();
        assert_eq!(jq.version, "1.7.1_1");
        assert_eq!(
            jq.download_url,
            "https://repo-default.voidlinux.org/current/jq-1.7.1_1.x86_64.xbps"
        );
        assert_eq!(jq.size, 210_000);
        assert_eq!(jq.installed_size, 500_000);

        let graph = solver::resolve(&idx, &["jq".into()]).expect("void jq resolves");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["gawk", "glibc", "jq", "oniguruma"]);
    }

    #[test]
    fn xbps_replaces_does_not_satisfy_dependencies() {
        let plist = r#"<plist version="1.0"><dict>
  <key>newtool</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>pkgver</key><string>newtool-2.0_1</string>
    <key>replaces</key><array><string>oldtool&gt;=0</string></array>
    <key>provides</key><array><string>tool-0_1</string></array>
  </dict>
</dict></plist>"#;
        let domain = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = RegistryIndex::new(domain);
        parse_xbps_index_plist(plist, "https://example.org/current", 10, &mut idx).unwrap();
        let pkg = idx.get_latest("newtool").unwrap();
        assert_eq!(pkg.provides, vec!["tool=0_1".to_string()]);
    }
}
