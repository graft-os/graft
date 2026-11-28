use crate::lang::types::AbiDomain;
use crate::registry::{PackageMeta, RegistryIndex};
use flate2::read::GzDecoder;
use std::fs;
use std::io::Read;
use crate::store::sha256_hex;
use std::collections::BTreeMap;
use std::path::Path;

const DEBIAN_MIRROR: &str = "https://deb.debian.org/debian";
const DEBIAN_SNAPSHOT: &str = "https://snapshot.debian.org/archive/debian";

/// Splits a `release` like `trixie` or `trixie@20251101T000000Z` into (suite, mirror base).
/// The `@<timestamp>` form pins the whole index to an immutable snapshot.debian.org view,
/// so lockfile URLs keep working after Debian point releases remove old `.deb`s.
pub fn suite_and_mirror(release: &str) -> (String, String) {
    match release.split_once('@') {
        Some((suite, ts)) if !ts.is_empty() => {
            (suite.to_string(), format!("{}/{}", DEBIAN_SNAPSHOT, ts))
        }
        _ => (release.to_string(), DEBIAN_MIRROR.to_string()),
    }
}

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
    let (suite, mirror) = suite_and_mirror(&domain.release);
    let safe_release = domain.release.replace(['/', '@', ':'], "_");

    // 1. Fetch the signed `InRelease` file: it lists the SHA256 of every index file.
    let inrelease_url = format!("{}/dists/{}/InRelease", mirror, suite);
    let inrelease_cache = cache_dir
        .join("indices")
        .join(format!("debian-{}-InRelease", safe_release));
    let inrelease = if !refresh && inrelease_cache.exists() {
        fs::read(&inrelease_cache).map_err(|e| format!("failed reading cached InRelease: {}", e))?
    } else {
        eprintln!("  [fetch] {}", inrelease_url);
        let bytes = http_get(&inrelease_url)?;
        verify_inrelease_signature(&bytes, &inrelease_cache)?;
        if let Some(parent) = inrelease_cache.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir cache dir: {}", e))?;
        }
        fs::write(&inrelease_cache, &bytes)
            .map_err(|e| format!("failed caching InRelease: {}", e))?;
        bytes
    };
    let release_hashes = parse_inrelease_sha256(&String::from_utf8_lossy(&inrelease));
    if release_hashes.is_empty() {
        return Err(format!("{} has no SHA256 section", inrelease_url));
    }

    for component in ["main", "contrib", "non-free", "non-free-firmware"] {
        let rel_path = format!("{}/binary-{}/Packages.gz", component, deb_arch);
        let Some(expected) = release_hashes.get(&rel_path) else {
            if component == "main" {
                return Err(format!("InRelease for {} does not list {}", suite, rel_path));
            }
            // Older releases or snapshots may not carry every optional component
            continue;
        };
        let url = format!("{}/dists/{}/{}", mirror, suite, rel_path);
        let cache_file = cache_dir.join("indices").join(format!(
            "debian-{}-{}-{}-Packages.gz",
            safe_release, component, deb_arch
        ));

        let cached_ok = !refresh
            && fs::read(&cache_file)
                .map(|b| sha256_hex(&b) == *expected)
                .unwrap_or(false);
        let gz_bytes = if cached_ok {
            fs::read(&cache_file)
                .map_err(|e| format!("failed reading cached Debian index: {}", e))?
        } else {
            eprintln!("  [fetch] {}", url);
            let buf = http_get(&url)?;
            let got = sha256_hex(&buf);
            if got != *expected {
                return Err(format!(
                    "Packages.gz hash mismatch for {}: InRelease says {}, got {}",
                    url, expected, got
                ));
            }
            if let Some(parent) = cache_file.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir cache dir: {}", e))?;
            }
            let _ = fs::write(&cache_file, &buf);
            buf
        };

        let mut decoder = GzDecoder::new(&gz_bytes[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| format!("gzip decode error in Debian {} Packages.gz: {}", component, e))?;

        parse_debian_packages(&text, &mirror, &mut index);
    }

    Ok(index)
}

fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let resp = ureq::get(url)
        .call()
        .map_err(|e| format!("HTTP error fetching {}: {}", url, e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(|e| format!("error reading {}: {}", url, e))?;
    Ok(buf)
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
        eprintln!("  [warn] {}", msg);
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
        let mut conflicts = Vec::new();
        let mut essential = false;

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
                conflicts,
                essential,
            });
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
    let name = name.split(|c| c == '[' || c == '<').next().unwrap_or(name).trim();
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
