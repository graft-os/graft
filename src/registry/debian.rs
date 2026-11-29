use crate::lang::types::AbiDomain;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use crate::store::sha256_hex;
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static WARNED_UNVERIFIED_INRELEASE: AtomicBool = AtomicBool::new(false);

const DEBIAN_MIRROR: &str = "https://deb.debian.org/debian";
const DEBIAN_SECURITY_MIRROR: &str = "https://security.debian.org/debian-security";
const DEBIAN_SNAPSHOT: &str = "https://snapshot.debian.org/archive/debian";

fn default_debian_mirror() -> String {
    std::env::var("GRAFT_DEBIAN_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEBIAN_MIRROR.to_string())
}

fn default_debian_security_mirror() -> String {
    std::env::var("GRAFT_DEBIAN_SECURITY_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEBIAN_SECURITY_MIRROR.to_string())
}

/// Splits a `release` like `trixie` or `trixie@20251101T000000Z` into (suite, mirror base).
/// The `@<timestamp>` form pins the whole index to an immutable snapshot.debian.org view,
/// so lockfile URLs keep working after Debian point releases remove old `.deb`s.
pub fn suite_and_mirror(release: &str) -> (String, String) {
    match release.split_once('@') {
        Some((suite, ts)) if !ts.is_empty() => {
            (suite.to_string(), format!("{}/{}", DEBIAN_SNAPSHOT, ts))
        }
        _ => (release.to_string(), default_debian_mirror()),
    }
}

pub fn map_debian_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Fetches (or loads cached) Debian `Packages.gz` for `main`, `contrib`, `non-free`, and
/// `non-free-firmware`, plus `<suite>-updates` and `<suite>-security` when applicable,
/// verifying every index file against `InRelease`.
pub fn load_debian_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let deb_arch = map_debian_arch(&domain.arch);
    let (suite, mirror) = suite_and_mirror(&domain.release);
    let safe_release = domain.release.replace(['/', '@', ':'], "_");

    let is_snapshot = domain.release.contains('@');

    load_debian_suite(
        &mirror,
        &suite,
        &safe_release,
        deb_arch,
        cache_dir,
        is_snapshot,
        refresh,
        &mut index,
    )?;

    // For live non-rolling suites (e.g. `trixie`, `bookworm`), also fold in `<suite>-updates`
    // and `<suite>-security` so security patches and point-release fixes are automatically visible.
    let is_rolling = matches!(suite.as_str(), "sid" | "unstable" | "experimental");
    if !is_snapshot && !is_rolling {
        let updates_suite = format!("{}-updates", suite);
        let updates_tag = format!("{}-updates", safe_release);
        if let Err(e) = load_debian_suite(
            &mirror,
            &updates_suite,
            &updates_tag,
            deb_arch,
            cache_dir,
            false,
            refresh,
            &mut index,
        ) {
            eprintln!("  [note] optional suite {} unavailable: {}", updates_suite, e);
        }

        let sec_suite = format!("{}-security", suite);
        let sec_tag = format!("{}-security", safe_release);
        let sec_mirror = default_debian_security_mirror();
        if let Err(e) = load_debian_suite(
            &sec_mirror,
            &sec_suite,
            &sec_tag,
            deb_arch,
            cache_dir,
            false,
            refresh,
            &mut index,
        ) {
            eprintln!("  [note] optional suite {} unavailable: {}", sec_suite, e);
        }
    }

    Ok(index)
}

#[allow(clippy::too_many_arguments)]
fn load_debian_suite(
    mirror: &str,
    suite: &str,
    cache_tag: &str,
    deb_arch: &str,
    cache_dir: &Path,
    immutable: bool,
    refresh: bool,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    let inrelease_url = format!("{}/dists/{}/InRelease", mirror, suite);
    let inrelease_cache = cache_dir
        .join("indices")
        .join(format!("debian-{}-InRelease", cache_tag));
    let inrelease = if cache_is_fresh(&inrelease_cache, immutable, refresh) {
        fs::read(&inrelease_cache).map_err(|e| format!("failed reading cached InRelease: {}", e))?
    } else {
        eprintln!("  [fetch] {}", inrelease_url);
        let bytes = http_get_bytes(&inrelease_url)?;
        verify_inrelease_signature(&bytes, &inrelease_cache)?;
        write_cache_atomic(&inrelease_cache, &bytes)?;
        bytes
    };
    let release_hashes = parse_inrelease_sha256(&String::from_utf8_lossy(&inrelease));
    if release_hashes.is_empty() {
        return Err(format!("{} has no SHA256 section", inrelease_url));
    }

    let mut tasks = Vec::new();
    for component in ["main", "contrib", "non-free", "non-free-firmware"] {
        // Prefer `.gz` (fast pure-Rust decode), fall back to `.xz` (used by Debian security/updates
        // suites) or uncompressed `Packages`.
        let candidates = [
            ("gz", format!("{}/binary-{}/Packages.gz", component, deb_arch)),
            ("xz", format!("{}/binary-{}/Packages.xz", component, deb_arch)),
            ("raw", format!("{}/binary-{}/Packages", component, deb_arch)),
        ];
        let found = candidates
            .iter()
            .find_map(|(ext, rel)| release_hashes.get(rel).map(|h| (*ext, rel.clone(), h.clone())));

        let Some((ext, rel_path, expected)) = found else {
            if component == "main" {
                return Err(format!(
                    "InRelease for {} does not list {}/binary-{}/Packages(.gz|.xz)",
                    suite, component, deb_arch
                ));
            }
            continue;
        };
        let url = format!("{}/dists/{}/{}", mirror, suite, rel_path);
        let cache_file = cache_dir.join("indices").join(format!(
            "debian-{}-{}-{}-Packages.{}",
            cache_tag, component, deb_arch, ext
        ));
        tasks.push((component, ext, url, cache_file, expected));
    }

    // Fetch, SHA256-verify, and decompress components in parallel, then parse deterministically.
    let decoded_texts: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = tasks
            .into_iter()
            .map(|(component, ext, url, cache_file, expected)| {
                s.spawn(move || -> Result<String, String> {
                    // `expected` is the SHA256 from the active (or freshly fetched) `InRelease`,
                    // so if our cached Packages file already matches that exact cryptographic hash,
                    // re-downloading it under `--refresh` / `graft upgrade` would fetch identical bytes.
                    let cached = fs::read(&cache_file)
                        .ok()
                        .filter(|b| sha256_hex(b) == expected);
                    let raw_bytes = if let Some(buf) = cached {
                        buf
                    } else {
                        eprintln!("  [fetch] {}", url);
                        let buf = http_get_bytes(&url)?;
                        let got = sha256_hex(&buf);
                        if got != expected {
                            return Err(format!(
                                "Packages index hash mismatch for {}: InRelease says {}, got {}",
                                url, expected, got
                            ));
                        }
                        let _ = write_cache_atomic(&cache_file, &buf);
                        buf
                    };

                    match ext {
                        "gz" => {
                            let mut decoder = GzDecoder::new(&raw_bytes[..]);
                            let mut s = String::new();
                            decoder.read_to_string(&mut s).map_err(|e| {
                                format!(
                                    "gzip decode error in Debian {} Packages.gz: {}",
                                    component, e
                                )
                            })?;
                            Ok(s)
                        }
                        "xz" => {
                            let mut out = Vec::new();
                            let mut cur = std::io::Cursor::new(&raw_bytes[..]);
                            lzma_rs::xz_decompress(&mut cur, &mut out).map_err(|e| {
                                format!(
                                    "xz decode error in Debian {} Packages.xz: {}",
                                    component, e
                                )
                            })?;
                            Ok(String::from_utf8_lossy(&out).into_owned())
                        }
                        _ => Ok(String::from_utf8_lossy(&raw_bytes).into_owned()),
                    }
                })
            })
            .collect();

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            let text = h
                .join()
                .map_err(|_| "Debian index worker thread panicked".to_string())??;
            out.push(text);
        }
        Ok::<Vec<String>, String>(out)
    })?;

    for text in decoded_texts {
        parse_debian_packages(&text, mirror, index);
    }

    Ok(())
}

fn write_cache_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir cache dir: {}", e))?;
    }
    let tid = format!("{:?}", std::thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = path.with_extension(format!("tmp-{}-{}", std::process::id(), tid));
    fs::write(&tmp, bytes).map_err(|e| format!("failed caching {}: {}", path.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed committing cache {}: {}", path.display(), e)
    })
}

/// Parses the `SHA256:` section of a Debian `Release`/`InRelease` file into path -> hash.
pub fn parse_inrelease_sha256(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut in_sha = false;
    for line in text.lines() {
        if line.starts_with("SHA256:") {
            in_sha = true;
            continue;
        }
        if in_sha {
            if !line.starts_with(' ') {
                in_sha = false;
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 3 {
                out.insert(parts[2].to_string(), parts[0].to_lowercase());
            }
        }
    }
    out
}

/// Verifies the OpenPGP clearsignature of `InRelease` with `gpgv` against the Debian archive
/// keyring (`$GRAFT_DEBIAN_KEYRING` or `/usr/share/keyrings/debian-archive-keyring.gpg`).
/// Without gpgv/keyring the index is only protected by TLS; this is a warning by default and
/// a hard error when `GRAFT_REQUIRE_SIGNATURES=1`.
fn verify_inrelease_signature(bytes: &[u8], cache_path: &Path) -> Result<(), String> {
    let require = std::env::var("GRAFT_REQUIRE_SIGNATURES").map(|v| v == "1").unwrap_or(false);
    let keyring = std::env::var("GRAFT_DEBIAN_KEYRING")
        .ok()
        .map(std::path::PathBuf::from)
        .or_else(|| {
            [
                "/usr/share/keyrings/debian-archive-keyring.gpg",
                "/usr/share/keyrings/debian-archive-keyring.pgp",
            ]
            .iter()
            .map(std::path::PathBuf::from)
            .find(|p| p.exists())
        });
    let gpgv = crate::runtime::find_host_binary("gpgv");
    let have_gpgv = gpgv.is_absolute() && gpgv.exists();
    let Some(keyring) = keyring.filter(|_| have_gpgv) else {
        let msg = "Debian InRelease signature NOT verified (need `gpgv` and the Debian archive \
                   keyring; set GRAFT_DEBIAN_KEYRING). Index integrity relies on TLS only.";
        if require {
            return Err(format!("{} (GRAFT_REQUIRE_SIGNATURES=1)", msg));
        }
        if !WARNED_UNVERIFIED_INRELEASE.swap(true, Ordering::Relaxed) {
            eprintln!("  [warn] {}", msg);
        }
        return Ok(());
    };
    let tmp = cache_path.with_extension("unverified");
    if let Some(parent) = tmp.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    let status = std::process::Command::new(&gpgv)
        .arg("--keyring")
        .arg(&keyring)
        .arg(&tmp)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = fs::remove_file(&tmp);
    match status {
        Ok(s) if s.success() => {
            eprintln!("  [ok] InRelease signature verified with {}", keyring.display());
            Ok(())
        }
        Ok(_) => Err("Debian InRelease OpenPGP signature verification FAILED".to_string()),
        Err(e) => Err(format!("failed running gpgv: {}", e)),
    }
}

/// Parses RFC822-style Debian `Packages` stanzas into `RegistryIndex`.
pub fn parse_debian_packages(text: &str, mirror_base: &str, index: &mut RegistryIndex) {
    let base = mirror_base.trim_end_matches('/');
    for stanza in text.split("\n\n") {
        let stanza = stanza.trim();
        if stanza.is_empty() {
            continue;
        }
        let mut name = "";
        let mut version = "";
        let mut arch = "";
        let mut description = "";
        let mut filename = "";
        let mut size = 0u64;
        let mut installed_size = 0u64;
        let mut sha256 = "";
        let mut depends = Vec::new();
        let mut recommends = Vec::new();
        let mut provides = Vec::new();
        let mut conflicts = Vec::new();
        let mut essential = false;

        for line in stanza.lines() {
            let first = line.as_bytes().first().copied();
            if matches!(first, Some(b' ' | b'\t') | None) {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                match k {
                    "Package" => name = v,
                    "Version" => version = v,
                    "Architecture" => arch = v,
                    "Description" => description = v,
                    "Filename" => filename = v,
                    "Size" => size = v.parse().unwrap_or(0),
                    "Installed-Size" => installed_size = v.parse::<u64>().unwrap_or(0) * 1024,
                    "SHA256" => sha256 = v,
                    "Depends" | "Pre-Depends" => {
                        parse_debian_relation_list(v, &mut depends);
                    }
                    "Recommends" => {
                        parse_debian_relation_list(v, &mut recommends);
                    }
                    "Essential" => essential = v.eq_ignore_ascii_case("yes"),
                    "Conflicts" | "Breaks" => {
                        for item in v.split(',') {
                            let cleaned = clean_debian_dep_name(item);
                            if !cleaned.is_empty() {
                                conflicts.push(cleaned);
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
            let mut download_url = String::with_capacity(base.len() + 1 + filename.len());
            download_url.push_str(base);
            download_url.push('/');
            download_url.push_str(filename);
            index.insert(PackageMeta {
                name: name.to_string(),
                version: version.to_string(),
                arch: arch.to_string(),
                description: description.to_string(),
                license: String::new(),
                size,
                installed_size,
                upstream_checksum: sha256.to_string(),
                download_url,
                depends,
                recommends,
                provides,
                provider_priority: 0,
                conflicts,
                essential,
            });
        }
    }
}

fn parse_debian_relation_list(v: &str, out: &mut Vec<String>) {
    for group in v.split(',') {
        let group = group.trim();
        if group.is_empty() {
            continue;
        }
        let alts: Vec<String> = group
            .split('|')
            .map(clean_debian_dep_name)
            .filter(|s| !s.is_empty())
            .collect();
        if !alts.is_empty() {
            out.push(alts.join("|"));
        }
    }
}

/// Normalizes a Debian relation like `libc6:any (>= 2.36)` to graft's `libc6>=2.36` form
/// (`>>` -> `>`, `<<` -> `<`), dropping architecture qualifiers.
fn clean_debian_dep_name(raw: &str) -> String {
    let raw = raw.trim();
    let (name_part, ver_part) = match raw.split_once('(') {
        Some((n, v)) => (n.trim(), Some(v.trim_end_matches(')').trim())),
        None => (raw, None),
    };
    let name = name_part.split(':').next().unwrap_or(name_part).trim();
    // Drop build-profile / arch restrictions (`[amd64]`, `<!nocheck>`) if present
    let name = name.split(['[', '<']).next().unwrap_or(name).trim();
    if name.is_empty() {
        return String::new();
    }
    match ver_part {
        Some(v) if !v.is_empty() => {
            let op_len = v
                .chars()
                .take_while(|c| matches!(c, '<' | '>' | '='))
                .count();
            let (op, ver) = v.split_at(op_len);
            let op = match op {
                ">>" => ">",
                "<<" => "<",
                other => other,
            };
            let ver = ver.trim();
            if op.is_empty() || ver.is_empty() {
                name.to_string()
            } else {
                format!("{}{}{}", name, op, ver)
            }
        }
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_debian_relations() {
        assert_eq!(clean_debian_dep_name("libc6 (>= 2.36)"), "libc6>=2.36");
        assert_eq!(clean_debian_dep_name(" python3:any (>> 3.11~) "), "python3>3.11~");
        assert_eq!(clean_debian_dep_name("foo (<< 1:2.0-1)"), "foo<1:2.0-1");
        assert_eq!(clean_debian_dep_name("bar:amd64"), "bar");
        assert_eq!(clean_debian_dep_name("baz (= 1.0)"), "baz=1.0");
    }

    #[test]
    fn test_inrelease_sha256_and_snapshot() {
        let text = "Origin: Debian\nMD5Sum:\n abc 1 main/x\nSHA256:\n DEADBEEF 123 main/binary-amd64/Packages.gz\n 00ff 4 contrib/binary-amd64/Packages.gz\n";
        let m = parse_inrelease_sha256(text);
        assert_eq!(m.get("main/binary-amd64/Packages.gz").unwrap(), "deadbeef");
        assert_eq!(m.len(), 2);
        let (suite, mirror) = suite_and_mirror("trixie@20251101T000000Z");
        assert_eq!(suite, "trixie");
        assert!(mirror.ends_with("/archive/debian/20251101T000000Z"));
        assert_eq!(suite_and_mirror("trixie").0, "trixie");
    }
}
