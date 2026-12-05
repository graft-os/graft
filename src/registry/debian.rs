use crate::lang::types::AbiDomain;
use crate::registry::{
    cache_is_fresh, http_get_bytes, write_cache_atomic, PackageMeta, RegistryIndex,
};
use crate::store::sha256_hex;
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

/// Keyring hints already warned about (one "TLS only" warning per archive family per run).
static WARNED_UNVERIFIED_ARCHIVES: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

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

/// The live-mirror URL of a `.deb` that a snapshot-pinned lock names, if it has one.
///
/// snapshot.debian.org keeps every upload forever but is slow and drops connections; the live
/// mirror serves the same `pool/` path, for as long as the version is still current there.
/// Callers try this first and fall back to the snapshot URL when the mirror no longer has the
/// file (or serves different bytes), so a pinned lock stays reproducible without paying the
/// snapshot's speed on every fetch.
pub fn live_mirror_url(snapshot_url: &str) -> Option<String> {
    let rest = snapshot_url
        .strip_prefix(DEBIAN_SNAPSHOT)?
        .strip_prefix('/')?;
    let (ts, path) = rest.split_once('/')?;
    if ts.is_empty() || !path.starts_with("pool/") {
        return None;
    }
    Some(format!("{}/{}", default_debian_mirror(), path))
}

pub fn map_debian_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// One apt `dists/<suite>` (or flat `<suite>/`) source to load into an index.
struct AptSuite<'a> {
    /// Archive root that `Filename:` entries are relative to.
    mirror: String,
    suite: String,
    cache_tag: String,
    components: Vec<String>,
    deb_arch: &'a str,
    immutable: bool,
    signature: SignaturePolicy,
    /// Extra repositories add candidates; their absence of a component is not fatal.
    optional_components: bool,
}

/// How a repository's signed metadata (apt `InRelease`, RPM-MD `repomd.xml`) is verified.
#[derive(Clone)]
pub enum SignaturePolicy {
    /// Distribution archive: use this keyring when available; unsigned is a warning unless
    /// `GRAFT_REQUIRE_SIGNATURES=1`.
    Archive {
        keyring: Option<std::path::PathBuf>,
        keyring_hint: &'static str,
    },
    /// Third-party repository with an explicit `key`: verification must succeed.
    Required {
        key: std::path::PathBuf,
        repo: String,
    },
    /// Third-party repository without a `key`: TLS only (warned once per repo).
    Unsigned { repo: String },
}

fn env_mirror(var: &str, default: &str) -> String {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn first_existing(paths: &[&str]) -> Option<std::path::PathBuf> {
    paths
        .iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.exists())
}

/// Fetches (or loads cached) the apt index of a Debian or Ubuntu domain, plus every extra
/// `repos = [...]` apt repository attached to it, verifying index files against `InRelease`.
pub fn load_debian_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let mut index = RegistryIndex::new(domain.clone());
    let deb_arch = map_debian_arch(&domain.arch);
    let safe_release = domain.release.replace(['/', '@', ':'], "_");
    let mut suites: Vec<AptSuite> = Vec::new();

    if domain.provider == "ubuntu" {
        // Ubuntu: amd64/i386 live on archive.ubuntu.com, every other port on ports.ubuntu.com.
        let ports = !matches!(deb_arch, "amd64" | "i386");
        let (main_default, sec_default) = if ports {
            (
                "https://ports.ubuntu.com/ubuntu-ports",
                "https://ports.ubuntu.com/ubuntu-ports",
            )
        } else {
            (
                "http://archive.ubuntu.com/ubuntu",
                "http://security.ubuntu.com/ubuntu",
            )
        };
        let mirror = env_mirror("GRAFT_UBUNTU_MIRROR", main_default);
        let sec_mirror = env_mirror("GRAFT_UBUNTU_SECURITY_MIRROR", sec_default);
        let keyring = std::env::var("GRAFT_UBUNTU_KEYRING")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| first_existing(&["/usr/share/keyrings/ubuntu-archive-keyring.gpg"]));
        let comps: Vec<String> = ["main", "restricted", "universe", "multiverse"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let sig = SignaturePolicy::Archive {
            keyring,
            keyring_hint: "GRAFT_UBUNTU_KEYRING",
        };
        let suite = domain.release.clone();
        for (m, s, optional) in [
            (mirror.clone(), suite.clone(), false),
            (mirror.clone(), format!("{}-updates", suite), true),
            (sec_mirror, format!("{}-security", suite), true),
        ] {
            suites.push(AptSuite {
                cache_tag: format!("ubuntu-{}", s.replace(['/', '@', ':'], "_")),
                mirror: m,
                suite: s,
                components: comps.clone(),
                deb_arch,
                immutable: false,
                signature: sig.clone(),
                optional_components: optional,
            });
        }
    } else {
        let (suite, mirror) = suite_and_mirror(&domain.release);
        let is_snapshot = domain.release.contains('@');
        let keyring = std::env::var("GRAFT_DEBIAN_KEYRING")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| {
                first_existing(&[
                    "/usr/share/keyrings/debian-archive-keyring.gpg",
                    "/usr/share/keyrings/debian-archive-keyring.pgp",
                ])
            });
        let sig = SignaturePolicy::Archive {
            keyring,
            keyring_hint: "GRAFT_DEBIAN_KEYRING",
        };
        let comps: Vec<String> = ["main", "contrib", "non-free", "non-free-firmware"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        suites.push(AptSuite {
            mirror: mirror.clone(),
            suite: suite.clone(),
            cache_tag: format!("debian-{}", safe_release),
            components: comps.clone(),
            deb_arch,
            immutable: is_snapshot,
            signature: sig.clone(),
            optional_components: false,
        });
        // For live non-rolling suites (e.g. `trixie`, `bookworm`), also fold in `<suite>-updates`
        // and `<suite>-security` so security patches and point-release fixes are automatically visible.
        let is_rolling = matches!(suite.as_str(), "sid" | "unstable" | "experimental");
        if !is_snapshot && !is_rolling {
            suites.push(AptSuite {
                mirror: mirror.clone(),
                suite: format!("{}-updates", suite),
                cache_tag: format!("debian-{}-updates", safe_release),
                components: comps.clone(),
                deb_arch,
                immutable: false,
                signature: sig.clone(),
                optional_components: true,
            });
            suites.push(AptSuite {
                mirror: default_debian_security_mirror(),
                suite: format!("{}-security", suite),
                cache_tag: format!("debian-{}-security", safe_release),
                components: comps,
                deb_arch,
                immutable: false,
                signature: sig,
                optional_components: true,
            });
        }
    }

    let base_count = suites.len();
    for repo in domain.repos.iter() {
        let signature = match &repo.key {
            Some(k) => SignaturePolicy::Required {
                key: std::path::PathBuf::from(k),
                repo: repo.name.clone(),
            },
            None => SignaturePolicy::Unsigned {
                repo: repo.name.clone(),
            },
        };
        let url_tag: String = sha256_hex(repo.url.as_bytes())[..12].to_string();
        suites.push(AptSuite {
            mirror: repo.url.clone(),
            suite: repo.suite.clone(),
            cache_tag: format!(
                "apt-{}-{}-{}",
                repo.name,
                url_tag,
                repo.suite.replace(['/', '@', ':', '.'], "_")
            ),
            components: if repo.components.is_empty() {
                vec!["main".to_string()]
            } else {
                repo.components.clone()
            },
            deb_arch,
            immutable: false,
            signature,
            optional_components: true,
        });
    }

    for (i, s) in suites.iter().enumerate() {
        let result = load_debian_suite(s, cache_dir, refresh, &mut index);
        match result {
            Ok(()) => {}
            // `-updates`/`-security` may legitimately be missing (fresh or EOL releases).
            Err(e) if i > 0 && i < base_count => {
                eprintln!("  [note] optional suite {} unavailable: {}", s.suite, e);
            }
            Err(e) if i >= base_count => {
                return Err(format!(
                    "extra apt repo '{}' ({} {}): {}",
                    domain.repos[i - base_count].name,
                    s.mirror,
                    s.suite,
                    e
                ));
            }
            Err(e) => return Err(e),
        }
    }

    Ok(index)
}

/// Fetches `InRelease` (falling back to `Release` + `Release.gpg`), verifies its signature
/// according to `policy`, and returns the verified text.
fn fetch_release_file(
    dist_base: &str,
    cache_dir: &Path,
    cache_tag: &str,
    immutable: bool,
    refresh: bool,
    policy: &SignaturePolicy,
) -> Result<Vec<u8>, String> {
    let inrelease_cache = cache_dir
        .join("indices")
        .join(format!("{}-InRelease", cache_tag));
    if cache_is_fresh(&inrelease_cache, immutable, refresh) {
        return fs::read(&inrelease_cache)
            .map_err(|e| format!("failed reading cached InRelease: {}", e));
    }
    let inrelease_url = format!("{}/InRelease", dist_base);
    eprintln!("  [fetch] {}", inrelease_url);
    match http_get_bytes(&inrelease_url) {
        Ok(bytes) => {
            verify_release_signature("apt", &bytes, None, &inrelease_cache, policy)?;
            write_cache_atomic(&inrelease_cache, &bytes)?;
            Ok(bytes)
        }
        Err(e) if e.starts_with("HTTP 404") || e.starts_with("HTTP 403") => {
            // Older/third-party repositories only publish `Release` + detached `Release.gpg`.
            let release_url = format!("{}/Release", dist_base);
            eprintln!("  [fetch] {}", release_url);
            let bytes = http_get_bytes(&release_url).map_err(|e2| {
                format!("neither InRelease ({}) nor Release ({}) available", e, e2)
            })?;
            let sig = http_get_bytes(&format!("{}/Release.gpg", dist_base)).ok();
            if sig.is_none() && matches!(policy, SignaturePolicy::Required { .. }) {
                return Err(format!(
                    "{} is unsigned (no InRelease or Release.gpg) but a `key` was given",
                    dist_base
                ));
            }
            if let Some(sig) = &sig {
                verify_release_signature("apt", sig, Some(&bytes), &inrelease_cache, policy)?;
            } else {
                verify_release_signature("apt", &bytes, None, &inrelease_cache, policy)?;
            }
            write_cache_atomic(&inrelease_cache, &bytes)?;
            Ok(bytes)
        }
        Err(e) => Err(e),
    }
}

fn load_debian_suite(
    s: &AptSuite,
    cache_dir: &Path,
    refresh: bool,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    let flat = s.suite.ends_with('/') || s.suite == ".";
    let dist_base = if flat {
        format!(
            "{}/{}",
            s.mirror,
            s.suite.trim_start_matches("./").trim_end_matches('/')
        )
        .trim_end_matches('/')
        .to_string()
    } else {
        format!("{}/dists/{}", s.mirror, s.suite)
    };
    let inrelease = fetch_release_file(
        &dist_base,
        cache_dir,
        &s.cache_tag,
        s.immutable,
        refresh,
        &s.signature,
    )?;
    let release_hashes = parse_inrelease_sha256(&String::from_utf8_lossy(&inrelease));
    if release_hashes.is_empty() {
        return Err(format!("{}/InRelease has no SHA256 section", dist_base));
    }
    let suite = s.suite.as_str();
    let deb_arch = s.deb_arch;
    let mirror = s.mirror.as_str();
    let cache_tag = s.cache_tag.as_str();
    let flat_components = vec![String::new()];
    let components: &[String] = if flat {
        &flat_components
    } else {
        &s.components
    };

    let mut tasks = Vec::new();
    for component in components {
        let component = component.as_str();
        // Prefer `.gz` (fast pure-Rust decode), fall back to `.xz` (used by Debian security/updates
        // suites) or uncompressed `Packages`.
        let prefix = if flat {
            String::new()
        } else {
            format!("{}/binary-{}/", component, deb_arch)
        };
        let candidates = [
            ("gz", format!("{}Packages.gz", prefix)),
            ("xz", format!("{}Packages.xz", prefix)),
            ("raw", format!("{}Packages", prefix)),
        ];
        let found = candidates.iter().find_map(|(ext, rel)| {
            release_hashes
                .get(rel)
                .map(|h| (*ext, rel.clone(), h.clone()))
        });

        let Some((ext, rel_path, expected)) = found else {
            if component == "main" && !s.optional_components {
                return Err(format!(
                    "InRelease for {} does not list {}/binary-{}/Packages(.gz|.xz)",
                    suite, component, deb_arch
                ));
            }
            continue;
        };
        let url = format!("{}/{}", dist_base, rel_path);
        let cache_file = cache_dir.join("indices").join(format!(
            "{}-{}-{}-Packages.{}",
            cache_tag,
            if component.is_empty() {
                "flat"
            } else {
                component
            },
            deb_arch,
            ext
        ));
        tasks.push((component, ext, url, cache_file, expected));
    }
    if tasks.is_empty() {
        return Err(format!(
            "{} lists no Packages index for architecture {} in component(s) {}",
            dist_base,
            deb_arch,
            components.join(", ")
        ));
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

/// Verifies a repository metadata file with `gpgv`: either a clearsigned document
/// (`data = None`, apt `InRelease`) or a detached signature over `data` (apt `Release.gpg`,
/// RPM-MD `repomd.xml.asc`). `family` names the repository kind in messages (`apt`, `rpm`).
///
/// Distribution archives fall back to TLS-only (warned once) when `gpgv` or the archive keyring
/// is missing, unless `GRAFT_REQUIRE_SIGNATURES=1`. A third-party repository with an explicit
/// `key` must verify; one without a key is TLS-only and warned about.
pub(crate) fn verify_release_signature(
    family: &str,
    sig_or_clearsigned: &[u8],
    data: Option<&[u8]>,
    cache_path: &Path,
    policy: &SignaturePolicy,
) -> Result<(), String> {
    let require = require_signatures();
    let gpgv = crate::runtime::find_host_binary("gpgv");
    let have_gpgv = gpgv.is_absolute() && gpgv.exists();
    let (keyring, label) = match policy {
        SignaturePolicy::Archive {
            keyring,
            keyring_hint,
        } => {
            let Some(k) = keyring.clone().filter(|_| have_gpgv) else {
                let msg = format!(
                    "{} repository signature NOT verified (need `gpgv` and the archive keyring; \
                     set {}). Index integrity relies on TLS only.",
                    family, keyring_hint
                );
                if require {
                    return Err(format!("{} (GRAFT_REQUIRE_SIGNATURES=1)", msg));
                }
                warn_unverified_once(keyring_hint, &msg);
                return Ok(());
            };
            (dearmor_keyring(&k, cache_path)?, "archive".to_string())
        }
        SignaturePolicy::Unsigned { repo } => {
            let msg = format!(
                "extra {} repo '{}' has no `key`: its index is trusted on TLS only \
                 (add `key = ./repo-key.asc` to verify it)",
                family, repo
            );
            if require {
                return Err(format!("{} (GRAFT_REQUIRE_SIGNATURES=1)", msg));
            }
            eprintln!("  [warn] {}", msg);
            return Ok(());
        }
        SignaturePolicy::Required { key, repo } => {
            if !have_gpgv {
                return Err(format!(
                    "extra {} repo '{}' sets `key` but `gpgv` is not installed on the host",
                    family, repo
                ));
            }
            (
                dearmor_keyring(key, cache_path)?,
                format!("repo '{}'", repo),
            )
        }
    };
    let tmp = cache_path.with_extension("unverified");
    if let Some(parent) = tmp.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut cmd = std::process::Command::new(&gpgv);
    cmd.arg("--keyring").arg(&keyring);
    let tmp_data = cache_path.with_extension("unverified-data");
    fs::write(&tmp, sig_or_clearsigned).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    cmd.arg(&tmp);
    if let Some(d) = data {
        fs::write(&tmp_data, d).map_err(|e| format!("write {}: {}", tmp_data.display(), e))?;
        cmd.arg(&tmp_data);
    }
    let status = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = fs::remove_file(&tmp);
    let _ = fs::remove_file(&tmp_data);
    match status {
        Ok(s) if s.success() => {
            eprintln!(
                "  [ok] {} release signature verified with {}",
                label,
                keyring.display()
            );
            Ok(())
        }
        Ok(_) => Err(format!(
            "{} {} release OpenPGP signature verification FAILED",
            label, family
        )),
        Err(e) => Err(format!("failed running gpgv: {}", e)),
    }
}

/// True when `GRAFT_REQUIRE_SIGNATURES=1` makes unverifiable repository metadata fatal.
pub(crate) fn require_signatures() -> bool {
    std::env::var("GRAFT_REQUIRE_SIGNATURES")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Prints `msg` as a warning the first time `hint` is seen in this process.
pub(crate) fn warn_unverified_once(hint: &'static str, msg: &str) {
    let mut seen = WARNED_UNVERIFIED_ARCHIVES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !seen.contains(&hint) {
        seen.push(hint);
        eprintln!("  [warn] {}", msg);
    }
}

/// `gpgv --keyring` needs binary OpenPGP packets; an ASCII-armored `.asc` key (what vendors
/// usually publish) or a directory of keys (such as openSUSE's `/usr/lib/rpm/gnupg/keys/`) is
/// converted into a cached binary keyring next to the index cache.
pub(crate) fn dearmor_keyring(key: &Path, cache_path: &Path) -> Result<std::path::PathBuf, String> {
    let bin = if key.is_dir() {
        let mut files: Vec<std::path::PathBuf> = fs::read_dir(key)
            .map_err(|e| format!("failed reading keyring dir {}: {}", key.display(), e))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        let mut combined = Vec::new();
        for f in files {
            let Ok(bytes) = fs::read(&f) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
                if let Some(decoded) = dearmor(&text) {
                    combined.extend_from_slice(&decoded);
                }
            } else if f
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("gpg") || e.eq_ignore_ascii_case("pgp"))
                .unwrap_or(false)
            {
                combined.extend_from_slice(&bytes);
            }
        }
        if combined.is_empty() {
            return Err(format!("no OpenPGP keys found in {}", key.display()));
        }
        combined
    } else {
        let bytes =
            fs::read(key).map_err(|e| format!("failed reading key {}: {}", key.display(), e))?;
        let text = String::from_utf8_lossy(&bytes);
        if !text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            return Ok(key.to_path_buf());
        }
        dearmor(&text).ok_or_else(|| format!("malformed ASCII-armored key {}", key.display()))?
    };
    let dir = cache_path
        .parent()
        .map(|p| p.join("keys"))
        .unwrap_or_else(|| std::path::PathBuf::from("keys"));
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    let out = dir.join(format!("{}.gpg", &sha256_hex(&bin)[..16]));
    if !out.exists() {
        write_cache_atomic(&out, &bin)?;
    }
    Ok(out)
}

/// Decodes the base64 body of every ASCII-armored block in `text` (RFC 4880 §6.2),
/// ignoring armor headers and the `=XXXX` CRC line.
pub fn dearmor(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut in_body = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with("-----BEGIN PGP") {
            in_block = true;
            in_body = false;
            b64.clear();
            continue;
        }
        if line.starts_with("-----END PGP") {
            if !in_block {
                return None;
            }
            out.extend(base64_decode(&b64)?);
            in_block = false;
            continue;
        }
        if !in_block {
            continue;
        }
        if !in_body {
            // Armor headers (`Version: ...`) end at the first blank line. Some keys have none.
            if line.is_empty() {
                in_body = true;
                continue;
            }
            if line.contains(": ") {
                continue;
            }
            in_body = true;
        }
        if line.starts_with('=') && line.len() == 5 {
            continue;
        }
        b64.push_str(line.trim());
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Standard (RFC 4648) base64 decoding; whitespace is ignored, padding ends the input.
pub fn base64_decode_str(s: &str) -> Option<Vec<u8>> {
    base64_decode(s)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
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
        let mut source = "";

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
                    "Source" => source = v,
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
                source: (!source.is_empty()).then(|| {
                    source
                        .split_once(' ')
                        .map(|(n, _)| n)
                        .unwrap_or(source)
                        .to_string()
                }),
                // `Source: openssl (3.5.1-1)` when the source version differs (binNMUs).
                source_version: source
                    .split_once('(')
                    .map(|(_, v)| v.trim_end_matches(')').trim().to_string()),
                alternatives: BTreeMap::new(),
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
        assert_eq!(
            clean_debian_dep_name(" python3:any (>> 3.11~) "),
            "python3>3.11~"
        );
        assert_eq!(clean_debian_dep_name("foo (<< 1:2.0-1)"), "foo<1:2.0-1");
        assert_eq!(clean_debian_dep_name("bar:amd64"), "bar");
        assert_eq!(clean_debian_dep_name("baz (= 1.0)"), "baz=1.0");
    }

    #[test]
    fn live_mirror_url_maps_snapshot_pool_paths_only() {
        let mirror = default_debian_mirror();
        assert_eq!(
            live_mirror_url(
                "https://snapshot.debian.org/archive/debian/20261204T000000Z/pool/main/c/curl/curl_8.24.0-1_amd64.deb"
            ),
            Some(format!("{}/pool/main/c/curl/curl_8.24.0-1_amd64.deb", mirror))
        );
        // Not a snapshot URL, or not a pool file: nothing to try first.
        assert_eq!(
            live_mirror_url(
                "https://deb.debian.org/debian/pool/main/c/curl/curl_8.24.0-1_amd64.deb"
            ),
            None
        );
        assert_eq!(
            live_mirror_url(
                "https://snapshot.debian.org/archive/debian/20261204T000000Z/dists/forky/InRelease"
            ),
            None
        );
        assert_eq!(
            live_mirror_url(
                "https://snapshot.debian.org/archive/debian-security/20261204T000000Z/pool/x.deb"
            ),
            None
        );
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

    #[test]
    fn dearmor_decodes_armored_keys() {
        // "hello world" base64 with an armor header, blank line and CRC line.
        let armored = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\naGVsbG8g\nd29ybGQ=\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n";
        assert_eq!(dearmor(armored).unwrap(), b"hello world");
        let no_header =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\naGk=\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(dearmor(no_header).unwrap(), b"hi");
        assert!(dearmor("not armored").is_none());
    }
}
