//! RPM-MD (`repomd.xml` + `primary.xml.{zst,gz,xz}`) registry provider for **Fedora** and **openSUSE**.

use crate::lang::types::AbiDomain;
use crate::registry::debian::{
    base64_decode_str, dearmor_keyring, require_signatures, verify_release_signature,
    warn_unverified_once, SignaturePolicy,
};
use crate::registry::{
    cache_is_fresh, http_get_bytes, write_cache_atomic, PackageMeta, RegistryIndex,
};
use flate2::bufread::GzDecoder;
use ruzstd::StreamingDecoder;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const FEDORA_MIRROR: &str = "https://dl.fedoraproject.org/pub/fedora/linux";
/// End-of-life Fedora releases move here (frozen, so cached indices never expire).
const FEDORA_ARCHIVE_MIRROR: &str = "https://archives.fedoraproject.org/pub/archive/fedora/linux";
const OPENSUSE_MIRROR: &str = "https://download.opensuse.org";
/// End-of-life openSUSE Leap releases move here (frozen, so cached indices never expire).
const OPENSUSE_ARCHIVE_MIRROR: &str = "https://ftp5.gwdg.de/pub/opensuse/discontinued";

/// Per-repository RPM package signature verification policy registered when loading RPM indices.
#[derive(Debug, Clone)]
struct RpmPkgSigPolicy {
    distro: &'static str,
    keyring: Option<PathBuf>,
    keyring_hint: &'static str,
    /// When `true` (Fedora, where `repomd.xml` is unsigned), missing keyring/gpgv fails under
    /// `GRAFT_REQUIRE_SIGNATURES=1`.
    required_when_strict: bool,
}

static RPM_PKG_POLICIES: Mutex<BTreeMap<String, RpmPkgSigPolicy>> = Mutex::new(BTreeMap::new());

fn register_rpm_pkg_policy(base_url: &str, policy: RpmPkgSigPolicy) {
    let key = base_url.trim_end_matches('/').to_string();
    RPM_PKG_POLICIES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(key, policy);
}

/// The per-package signature policy implied by a repository's index signature setup.
fn pkg_sig_policy(signature: &RpmSignature) -> Option<RpmPkgSigPolicy> {
    match signature {
        RpmSignature::UpstreamUnsigned {
            distro,
            pkg_keyring,
            pkg_keyring_hint,
        } => Some(RpmPkgSigPolicy {
            distro,
            keyring: pkg_keyring.clone(),
            keyring_hint: pkg_keyring_hint,
            required_when_strict: true,
        }),
        RpmSignature::Detached(SignaturePolicy::Archive {
            keyring,
            keyring_hint,
        }) => Some(RpmPkgSigPolicy {
            distro: "openSUSE",
            keyring: keyring.clone(),
            keyring_hint,
            required_when_strict: false,
        }),
        _ => None,
    }
}

/// Registers package signature policies for every repository (and archive fallback) of an RPM
/// `domain` without touching the network, keeping any policy already registered by an index load.
///
/// Called when a registry import is evaluated, so replaying a lockfile (which never loads the
/// index) applies the same package signature policy as a fresh resolve.
pub fn register_domain_policies(domain: &AbiDomain) {
    let Ok(plan) = rpm_repo_plan(domain) else {
        return;
    };
    let mut map = RPM_PKG_POLICIES.lock().unwrap_or_else(|p| p.into_inner());
    let mut stack: Vec<&RpmRepo> = plan.iter().collect();
    while let Some(repo) = stack.pop() {
        if let Some(p) = pkg_sig_policy(&repo.signature) {
            map.entry(repo.base_url.trim_end_matches('/').to_string())
                .or_insert(p);
        }
        if let Some(fb) = repo.fallback.as_deref() {
            stack.push(fb);
        }
    }
}

fn lookup_rpm_pkg_policy(download_url: &str) -> Option<RpmPkgSigPolicy> {
    let map = RPM_PKG_POLICIES.lock().unwrap_or_else(|p| p.into_inner());
    map.iter()
        .filter(|(base, _)| {
            download_url.starts_with(base.as_str())
                && download_url.as_bytes().get(base.len()) == Some(&b'/')
        })
        .max_by_key(|(base, _)| base.len())
        .map(|(_, p)| p.clone())
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn resolve_fedora_keyring(release: &str, mirror: &str) -> Option<PathBuf> {
    if let Some(p) = env_path("GRAFT_FEDORA_KEYRING") {
        return Some(p);
    }
    // Auto-detect host Fedora GPG keys only when talking to official mirrors so local mock
    // servers on Fedora hosts aren't forced to verify unsigned synthetic test RPMs.
    if mirror == FEDORA_MIRROR || mirror == FEDORA_ARCHIVE_MIRROR {
        let host_key = PathBuf::from(format!(
            "/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-{}-primary",
            release
        ));
        if host_key.is_file() {
            return Some(host_key);
        }
    }
    None
}

fn resolve_opensuse_keyring(mirror: &str) -> Option<PathBuf> {
    if let Some(p) = env_path("GRAFT_OPENSUSE_KEYRING") {
        return Some(p);
    }
    if mirror == OPENSUSE_MIRROR || mirror == OPENSUSE_ARCHIVE_MIRROR {
        let host_dir = PathBuf::from("/usr/lib/rpm/gnupg/keys");
        if host_dir.is_dir()
            && fs::read_dir(&host_dir)
                .map(|mut rd| rd.next().is_some())
                .unwrap_or(false)
        {
            return Some(host_dir);
        }
    }
    None
}

fn env_mirror(var: &str, default: &str) -> String {
    std::env::var(var)
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

/// How a repository's `repomd.xml` is authenticated.
#[derive(Clone)]
pub enum RpmSignature {
    /// Detached OpenPGP `repodata/repomd.xml.asc`, checked with `gpgv` under this policy.
    Detached(SignaturePolicy),
    /// The distribution does not sign its repository metadata (Fedora signs `.rpm` packages only).
    /// When `pkg_keyring` is available, every downloaded `.rpm` is verified with `gpgv` +
    /// `PAYLOADDIGEST`; otherwise index and packages rely on TLS only.
    UpstreamUnsigned {
        distro: &'static str,
        pkg_keyring: Option<PathBuf>,
        pkg_keyring_hint: &'static str,
    },
}

/// One RPM-MD repository to fetch and merge into the `RegistryIndex`.
#[derive(Clone)]
pub struct RpmRepo {
    pub name: String,
    /// Base URL containing `repodata/repomd.xml` and the package `<location href="..."/>` paths.
    pub base_url: String,
    pub cache_file_tag: String,
    /// Higher-priority repos are preferred when multiple virtual providers satisfy a capability.
    pub priority: u32,
    pub optional: bool,
    pub immutable: bool,
    pub signature: RpmSignature,
    /// Where the same repository lives once it disappears from `base_url` (HTTP 404), such as
    /// an end-of-life Fedora release moved to the archive mirror.
    pub fallback: Option<Box<RpmRepo>>,
}

/// Expands DNF/Zypper-style `$arch` / `$basearch` / `$releasever` variables in user repo URLs.
pub fn expand_rpm_repo_url(template: &str, release: &str, arch: &str) -> String {
    template
        .replace("$basearch", arch)
        .replace("$arch", arch)
        .replace("$releasever", release)
        .trim_end_matches('/')
        .to_string()
}

/// Builds the ordered repository plan for a Fedora or openSUSE `AbiDomain`.
pub fn rpm_repo_plan(domain: &AbiDomain) -> Result<Vec<RpmRepo>, String> {
    let mut plan = Vec::new();
    let arch = domain.arch.as_str();
    let release = domain.release.as_str();

    // User overlay `repos` get highest provider priority.
    for r in domain.repos.iter() {
        let url_tag = &crate::store::sha256_hex(r.url.as_bytes())[..12];
        let policy = match &r.key {
            Some(k) => SignaturePolicy::Required {
                key: PathBuf::from(k),
                repo: r.name.clone(),
            },
            None => SignaturePolicy::Unsigned {
                repo: r.name.clone(),
            },
        };
        plan.push(RpmRepo {
            name: r.name.clone(),
            base_url: expand_rpm_repo_url(&r.url, release, arch),
            cache_file_tag: format!("rpm-{}-{}-{}-{}", domain.provider, r.name, url_tag, arch),
            priority: 20,
            optional: false,
            immutable: false,
            signature: RpmSignature::Detached(policy),
            fallback: None,
        });
    }

    let repo = |name: String,
                base_url: String,
                cache_file_tag: String,
                priority: u32,
                optional: bool,
                immutable: bool,
                signature: &RpmSignature| RpmRepo {
        name,
        base_url,
        cache_file_tag,
        priority,
        optional,
        immutable,
        signature: signature.clone(),
        fallback: None,
    };

    match domain.provider.as_str() {
        "fedora" => {
            let mirror = env_mirror("GRAFT_FEDORA_MIRROR", FEDORA_MIRROR);
            let archive = env_mirror("GRAFT_FEDORA_ARCHIVE_MIRROR", FEDORA_ARCHIVE_MIRROR);
            let sig = RpmSignature::UpstreamUnsigned {
                distro: "Fedora",
                pkg_keyring: resolve_fedora_keyring(release, &mirror),
                pkg_keyring_hint: "GRAFT_FEDORA_KEYRING",
            };
            let archive_sig = RpmSignature::UpstreamUnsigned {
                distro: "Fedora",
                pkg_keyring: resolve_fedora_keyring(release, &archive),
                pkg_keyring_hint: "GRAFT_FEDORA_KEYRING",
            };
            if release.eq_ignore_ascii_case("rawhide") {
                plan.push(repo(
                    "rawhide".to_string(),
                    format!("{}/development/rawhide/Everything/{}/os", mirror, arch),
                    format!("fedora-rawhide-{}", arch),
                    10,
                    false,
                    false,
                    &sig,
                ));
            } else {
                // Stable Fedora release: base Everything + updates, each falling back to the
                // archive mirror once the release reaches end of life.
                for (kind, path, priority, optional, immutable) in [
                    (
                        "updates",
                        format!("updates/{}/Everything/{}", release, arch),
                        12,
                        true,
                        false,
                    ),
                    (
                        "release",
                        format!("releases/{}/Everything/{}/os", release, arch),
                        10,
                        false,
                        true,
                    ),
                ] {
                    let name = if kind == "updates" {
                        format!("fedora-{}-updates", release)
                    } else {
                        format!("fedora-{}", release)
                    };
                    let mut main = repo(
                        name.clone(),
                        format!("{}/{}", mirror, path),
                        format!("fedora-{}-{}-{}", release, kind, arch),
                        priority,
                        optional,
                        immutable,
                        &sig,
                    );
                    main.fallback = Some(Box::new(repo(
                        format!("{} (archive)", name),
                        format!("{}/{}", archive, path),
                        format!("fedora-{}-{}-archive-{}", release, kind, arch),
                        priority,
                        optional,
                        true,
                        &archive_sig,
                    )));
                    plan.push(main);
                }
            }
        }
        "opensuse" => {
            let mirror = env_mirror("GRAFT_OPENSUSE_MIRROR", OPENSUSE_MIRROR);
            let archive = env_mirror("GRAFT_OPENSUSE_ARCHIVE_MIRROR", OPENSUSE_ARCHIVE_MIRROR);
            let sig = RpmSignature::Detached(SignaturePolicy::Archive {
                keyring: resolve_opensuse_keyring(&mirror),
                keyring_hint: "GRAFT_OPENSUSE_KEYRING",
            });
            let archive_sig = RpmSignature::Detached(SignaturePolicy::Archive {
                keyring: resolve_opensuse_keyring(&archive),
                keyring_hint: "GRAFT_OPENSUSE_KEYRING",
            });
            let rel_lower = release.to_ascii_lowercase();
            let leap_ver = rel_lower
                .strip_prefix("leap-")
                .or_else(|| rel_lower.strip_prefix("leap:"))
                .or_else(|| {
                    rel_lower
                        .starts_with(|c: char| c.is_ascii_digit())
                        .then_some(rel_lower.as_str())
                });

            if let Some(date) = rel_lower
                .strip_prefix("tumbleweed@")
                .map(|d| d.trim())
                .filter(|d| !d.is_empty())
            {
                if !date
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                {
                    return Err(format!(
                        "invalid openSUSE Tumbleweed snapshot '{}' (expected tumbleweed@YYYYMMDD)",
                        release
                    ));
                }
                let base_url = if arch == "x86_64" || arch == "i586" {
                    format!("{}/history/{}/tumbleweed/repo/oss", mirror, date)
                } else {
                    format!(
                        "{}/ports/{}/history/{}/tumbleweed/repo/oss",
                        mirror, arch, date
                    )
                };
                plan.push(repo(
                    format!("opensuse-tumbleweed-{}-oss", date),
                    base_url,
                    format!("opensuse-tumbleweed-{}-oss-{}", date, arch),
                    10,
                    false,
                    true,
                    &sig,
                ));
            } else if rel_lower == "tumbleweed" || rel_lower == "latest" {
                let base_url = if arch == "x86_64" || arch == "i586" {
                    format!("{}/tumbleweed/repo/oss", mirror)
                } else {
                    format!("{}/ports/{}/tumbleweed/repo/oss", mirror, arch)
                };
                plan.push(repo(
                    "opensuse-tumbleweed-oss".to_string(),
                    base_url,
                    format!("opensuse-tumbleweed-oss-{}", arch),
                    10,
                    false,
                    false,
                    &sig,
                ));
            } else if rel_lower == "slowroll" {
                let (oss_url, upd_url) = if arch == "x86_64" {
                    (
                        format!("{}/slowroll/repo/oss", mirror),
                        format!("{}/update/slowroll/repo/oss", mirror),
                    )
                } else {
                    (
                        format!("{}/ports/{}/slowroll/repo/oss", mirror, arch),
                        format!("{}/ports/{}/update/slowroll/repo/oss", mirror, arch),
                    )
                };
                plan.push(repo(
                    "opensuse-slowroll-update".to_string(),
                    upd_url,
                    format!("opensuse-slowroll-update-{}", arch),
                    12,
                    true,
                    false,
                    &sig,
                ));
                plan.push(repo(
                    "opensuse-slowroll-oss".to_string(),
                    oss_url,
                    format!("opensuse-slowroll-oss-{}", arch),
                    10,
                    false,
                    false,
                    &sig,
                ));
            } else if let Some(ver) = leap_ver {
                let safe_ver = ver.replace(['/', ':'], "_");
                let mut leap_repos: Vec<(String, String, String, u32, bool, bool)> = vec![(
                    format!("opensuse-leap-{}-update-oss", ver),
                    format!("update/leap/{}/oss", ver),
                    format!("opensuse-leap-{}-update-oss-{}", safe_ver, arch),
                    12,
                    true,
                    false,
                )];
                if ver.starts_with("15.") {
                    leap_repos.push((
                        format!("opensuse-leap-{}-update-sle", ver),
                        format!("update/leap/{}/sle", ver),
                        format!("opensuse-leap-{}-update-sle-{}", safe_ver, arch),
                        12,
                        true,
                        false,
                    ));
                    leap_repos.push((
                        format!("opensuse-leap-{}-update-backports", ver),
                        format!("update/leap/{}/backports", ver),
                        format!("opensuse-leap-{}-update-backports-{}", safe_ver, arch),
                        11,
                        true,
                        false,
                    ));
                }
                leap_repos.push((
                    format!("opensuse-leap-{}-oss", ver),
                    format!("distribution/leap/{}/repo/oss", ver),
                    format!("opensuse-leap-{}-oss-{}", safe_ver, arch),
                    10,
                    false,
                    true,
                ));
                for (name, rel_path, tag, priority, optional, immutable) in leap_repos {
                    let mut main = repo(
                        name.clone(),
                        format!("{}/{}", mirror, rel_path),
                        tag.clone(),
                        priority,
                        optional,
                        immutable,
                        &sig,
                    );
                    main.fallback = Some(Box::new(repo(
                        format!("{} (archive)", name),
                        format!("{}/{}", archive, rel_path),
                        format!("{}-archive", tag),
                        priority,
                        optional,
                        true,
                        &archive_sig,
                    )));
                    plan.push(main);
                }
            } else {
                return Err(format!(
                    "unknown openSUSE release '{}' (use \"tumbleweed\", \"tumbleweed@YYYYMMDD\", \"slowroll\", or a Leap version like \"15.6\" / \"16.0\")",
                    release
                ));
            }
        }
        other => {
            return Err(format!("unsupported RPM registry provider '{}'", other));
        }
    }

    Ok(plan)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepomdPrimary {
    pub href: String,
    pub checksum_type: String,
    pub checksum: String,
}

/// Loads (or reads from cache) all configured RPM-MD repositories for a Fedora or openSUSE domain.
pub fn load_rpm_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    let plan = rpm_repo_plan(domain)?;
    let mut index = RegistryIndex::new(domain.clone());

    let fetched: Vec<Option<(RpmRepo, PathBuf)>> = std::thread::scope(|s| {
        let handles: Vec<_> = plan
            .iter()
            .map(|repo| s.spawn(move || fetch_rpm_repo(repo, cache_dir, refresh)))
            .collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(
                h.join()
                    .map_err(|_| "rpm index worker thread panicked".to_string())??,
            );
        }
        Ok::<_, String>(out)
    })?;

    for (repo, primary_path) in fetched.into_iter().flatten() {
        let pkg_policy = pkg_sig_policy(&repo.signature);
        if let Some(p) = pkg_policy {
            register_rpm_pkg_policy(&repo.base_url, p);
        }
        parse_primary_xml_file(
            &primary_path,
            &repo.base_url,
            &domain.arch,
            repo.priority,
            &mut index,
        )?;
    }

    Ok(index)
}

fn repomd_cache_path(cache_dir: &Path, repo: &RpmRepo) -> PathBuf {
    cache_dir
        .join("indices")
        .join(format!("{}-repomd.xml", repo.cache_file_tag))
}

/// Fetches (or reuses from cache) one repository's verified `repomd.xml` and `primary.xml.*`.
/// Returns the repository actually used (the fallback when the main location is gone) and the
/// cached primary file, or `None` when an optional repository is unavailable.
fn fetch_rpm_repo(
    repo: &RpmRepo,
    cache_dir: &Path,
    refresh: bool,
) -> Result<Option<(RpmRepo, PathBuf)>, String> {
    // A previously used fallback (an archived release) is frozen: keep using it.
    if let Some(fb) = &repo.fallback {
        if !refresh && repomd_cache_path(cache_dir, fb).is_file() {
            return fetch_rpm_repo(fb, cache_dir, refresh);
        }
    }

    let indices_dir = cache_dir.join("indices");
    let repomd_cache = repomd_cache_path(cache_dir, repo);
    let repomd_url = format!("{}/repodata/repomd.xml", repo.base_url);

    let repomd_bytes = if cache_is_fresh(&repomd_cache, repo.immutable, refresh) {
        fs::read(&repomd_cache)
            .map_err(|e| format!("failed reading cached {}: {}", repomd_cache.display(), e))?
    } else {
        eprintln!("  [fetch] {}", repomd_url);
        match http_get_bytes(&repomd_url) {
            Ok(buf) => {
                verify_repomd_signature(repo, &buf, &repomd_cache)?;
                write_cache_atomic(&repomd_cache, &buf)?;
                buf
            }
            Err(e) if e.starts_with("HTTP 404") && repo.fallback.is_some() => {
                let fb = repo.fallback.as_deref().expect("checked above");
                eprintln!(
                    "  [info] {} is gone from {} (end of life?); trying {}",
                    repo.name, repo.base_url, fb.base_url
                );
                return fetch_rpm_repo(fb, cache_dir, refresh);
            }
            Err(e) if repo.optional => {
                eprintln!("  [skip] optional rpm repo {} ({})", repo.name, e);
                return Ok(None);
            }
            Err(e) => return Err(format!("rpm repo '{}': {}", repo.name, e)),
        }
    };

    let repomd_text =
        String::from_utf8(repomd_bytes).map_err(|_| format!("invalid UTF-8 in {}", repomd_url))?;
    let primary = parse_repomd_primary(&repomd_text).ok_or_else(|| {
        format!(
            "repomd.xml for '{}' has no <data type=\"primary\"> entry",
            repo.name
        )
    })?;

    let ext = primary_extension(&primary.href);
    let primary_cache = indices_dir.join(format!("{}-primary{}", repo.cache_file_tag, ext));
    let primary_url = format!(
        "{}/{}",
        repo.base_url.trim_end_matches('/'),
        primary.href.trim_start_matches('/')
    );

    let digest =
        RepoDigest::from_name(&primary.checksum_type).filter(|_| !primary.checksum.is_empty());
    // Reuse cached primary.xml if its digest already matches repomd.xml.
    let cache_matches = primary_cache.is_file()
        && match digest {
            Some(d) => d
                .file_hex(&primary_cache)
                .map(|h| h.eq_ignore_ascii_case(&primary.checksum))
                .unwrap_or(false),
            None => cache_is_fresh(&primary_cache, repo.immutable, refresh),
        };

    if !cache_matches {
        eprintln!("  [fetch] {}", primary_url);
        let buf = match http_get_bytes(&primary_url) {
            Ok(b) => b,
            Err(e) if repo.optional => {
                eprintln!("  [skip] optional rpm repo {} ({})", repo.name, e);
                return Ok(None);
            }
            Err(e) => return Err(format!("rpm repo '{}': {}", repo.name, e)),
        };
        match digest {
            Some(d) => {
                let got = d.hex(&buf);
                if !got.eq_ignore_ascii_case(&primary.checksum) {
                    return Err(format!(
                        "{} mismatch for {}: expected {}, got {}",
                        primary.checksum_type, primary_url, primary.checksum, got
                    ));
                }
            }
            None => eprintln!(
                "  [warn] rpm repo {}: unverifiable primary checksum type '{}'",
                repo.name, primary.checksum_type
            ),
        }
        write_cache_atomic(&primary_cache, &buf)?;
    }

    Ok(Some((repo.clone(), primary_cache)))
}

/// Authenticates a freshly downloaded `repomd.xml` (its digests then authenticate everything
/// else: `primary.xml` and, through it, every package's checksum).
fn verify_repomd_signature(repo: &RpmRepo, repomd: &[u8], cache_path: &Path) -> Result<(), String> {
    match &repo.signature {
        RpmSignature::UpstreamUnsigned {
            distro,
            pkg_keyring,
            pkg_keyring_hint,
        } => {
            let gpgv = crate::runtime::find_host_binary("gpgv");
            let have_gpgv = gpgv.is_absolute() && gpgv.exists();
            if pkg_keyring.is_some() && have_gpgv {
                // Fedora signs individual `.rpm` packages rather than `repomd.xml`; every
                // downloaded package will be OpenPGP + PAYLOADDIGEST verified against `pkg_keyring`.
                return Ok(());
            }
            let msg = format!(
                "{} does not sign repomd.xml (only packages) and no package keyring/`gpgv` is \
                 available (set {}): the {} index and packages are trusted on TLS only",
                distro, pkg_keyring_hint, repo.name
            );
            if require_signatures() {
                return Err(format!("{} (GRAFT_REQUIRE_SIGNATURES=1)", msg));
            }
            warn_unverified_once(distro, &msg);
            Ok(())
        }
        RpmSignature::Detached(policy) => {
            let asc_url = format!("{}/repodata/repomd.xml.asc", repo.base_url);
            match http_get_bytes(&asc_url) {
                Ok(sig) => verify_release_signature("rpm", &sig, Some(repomd), cache_path, policy),
                Err(e) => {
                    if matches!(policy, SignaturePolicy::Required { .. }) {
                        return Err(format!(
                            "rpm repo '{}' sets `key` but publishes no repomd.xml.asc ({})",
                            repo.name, e
                        ));
                    }
                    // Unsigned: with a configured archive keyring this fails verification;
                    // without one it is the usual TLS-only warning.
                    verify_release_signature("rpm", repomd, None, cache_path, policy)
                }
            }
        }
    }
}

const RPMSIGTAG_DSA: u32 = 267;
const RPMSIGTAG_RSA: u32 = 268;
const RPMSIGTAG_OPENPGP: u32 = 278;
const RPMSIGTAG_PGP: u32 = 1002;
const RPMSIGTAG_GPG: u32 = 1005;
const RPMTAG_DIRINDEXES: u32 = 1116;
const RPMTAG_BASENAMES: u32 = 1117;
const RPMTAG_DIRNAMES: u32 = 1118;
const RPMTAG_FILECAPS: u32 = 5010;
const RPMTAG_PAYLOADDIGEST: u32 = 5092;
const RPMTAG_PAYLOADDIGESTALGO: u32 = 5093;

const RPM_INT32_TYPE: u32 = 4;
const RPM_STRING_TYPE: u32 = 6;
const RPM_BIN_TYPE: u32 = 7;
const RPM_STRING_ARRAY_TYPE: u32 = 8;

/// Max RPM header size we will buffer in memory (64 MiB).
const MAX_RPM_HEADER_BYTES: usize = 64 * 1024 * 1024;

struct RpmHeaderIndex<'a> {
    entries: Vec<(u32, u32, usize, usize)>,
    store: &'a [u8],
}

impl<'a> RpmHeaderIndex<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < 16 || raw[0..4] != [0x8e, 0xad, 0xe8, 0x01] || raw[4..8] != [0, 0, 0, 0] {
            return Err("invalid .rpm header magic".to_string());
        }
        let nindex = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let hsize = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        let store_start = 16usize
            .checked_add(nindex.checked_mul(16).ok_or("rpm header index overflow")?)
            .ok_or("rpm header index overflow")?;
        if store_start.saturating_add(hsize) > raw.len() {
            return Err("truncated .rpm header store".to_string());
        }
        let mut entries = Vec::with_capacity(nindex);
        for idx in 0..nindex {
            let off = 16 + idx * 16;
            let tag = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            let dtype =
                u32::from_be_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
            let val_off =
                u32::from_be_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]])
                    as usize;
            let count =
                u32::from_be_bytes([raw[off + 12], raw[off + 13], raw[off + 14], raw[off + 15]])
                    as usize;
            entries.push((tag, dtype, val_off, count));
        }
        Ok(Self {
            entries,
            store: &raw[store_start..store_start + hsize],
        })
    }

    fn get_bin(&self, wanted_tag: u32) -> Option<&'a [u8]> {
        for &(tag, dtype, offset, count) in &self.entries {
            if tag == wanted_tag && dtype == RPM_BIN_TYPE {
                let end = offset.checked_add(count)?;
                return self.store.get(offset..end);
            }
        }
        None
    }

    fn get_strings(&self, wanted_tag: u32) -> Vec<String> {
        let mut out = Vec::new();
        for &(tag, dtype, mut offset, count) in &self.entries {
            if tag == wanted_tag && (dtype == RPM_STRING_TYPE || dtype == RPM_STRING_ARRAY_TYPE) {
                let n = if dtype == RPM_STRING_TYPE { 1 } else { count };
                for _ in 0..n {
                    if offset >= self.store.len() {
                        break;
                    }
                    let rest = &self.store[offset..];
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    if let Ok(s) = std::str::from_utf8(&rest[..end]) {
                        out.push(s.to_string());
                    }
                    offset = offset.saturating_add(end + 1);
                }
                break;
            }
        }
        out
    }

    fn get_first_u32(&self, wanted_tag: u32) -> Option<u32> {
        self.get_u32_vec(wanted_tag).into_iter().next()
    }

    fn get_u32_vec(&self, wanted_tag: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for &(tag, dtype, offset, count) in &self.entries {
            if tag == wanted_tag && dtype == RPM_INT32_TYPE {
                for i in 0..count {
                    let Some(off) = offset.checked_add(i * 4) else {
                        break;
                    };
                    let Some(b) = self.store.get(off..off + 4) else {
                        break;
                    };
                    out.push(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                }
                break;
            }
        }
        out
    }
}

pub(crate) fn read_rpm_header_bytes<R: Read>(
    reader: &mut R,
    align_to_8: bool,
) -> Result<Vec<u8>, String> {
    let mut intro = [0u8; 16];
    reader
        .read_exact(&mut intro)
        .map_err(|e| format!("invalid .rpm header intro: {}", e))?;
    if intro[0..4] != [0x8e, 0xad, 0xe8, 0x01] || intro[4..8] != [0, 0, 0, 0] {
        return Err("invalid .rpm archive: bad header magic".to_string());
    }
    let nindex = u32::from_be_bytes([intro[8], intro[9], intro[10], intro[11]]) as usize;
    let hsize = u32::from_be_bytes([intro[12], intro[13], intro[14], intro[15]]) as usize;
    let body_len = nindex
        .checked_mul(16)
        .and_then(|v| v.checked_add(hsize))
        .ok_or_else(|| "invalid .rpm header length overflow".to_string())?;
    if body_len > MAX_RPM_HEADER_BYTES {
        return Err(format!("invalid .rpm header size ({} bytes)", body_len));
    }
    let mut raw = Vec::with_capacity(16 + body_len);
    raw.extend_from_slice(&intro);
    raw.resize(16 + body_len, 0);
    reader
        .read_exact(&mut raw[16..])
        .map_err(|e| format!("truncated .rpm header body: {}", e))?;
    if align_to_8 {
        let pad = (8 - (body_len % 8)) % 8;
        if pad > 0 {
            let mut pad_buf = [0u8; 8];
            reader
                .read_exact(&mut pad_buf[..pad])
                .map_err(|e| format!("truncated .rpm signature padding: {}", e))?;
        }
    }
    Ok(raw)
}

/// Extracts non-empty POSIX file capabilities (`RPMTAG_FILECAPS` 5010) from a parsed RPM main
/// header, keyed by normalized rootfs-relative path (e.g. `usr/bin/ping` -> `cap_net_raw=p`).
pub(crate) fn extract_rpm_file_caps(main_hdr: &[u8]) -> BTreeMap<String, String> {
    let Ok(idx) = RpmHeaderIndex::parse(main_hdr) else {
        return BTreeMap::new();
    };
    let caps = idx.get_strings(RPMTAG_FILECAPS);
    if caps.is_empty() || caps.iter().all(|c| c.trim().is_empty()) {
        return BTreeMap::new();
    }
    let basenames = idx.get_strings(RPMTAG_BASENAMES);
    let dirnames = idx.get_strings(RPMTAG_DIRNAMES);
    let dirindexes = idx.get_u32_vec(RPMTAG_DIRINDEXES);

    let mut out = BTreeMap::new();
    for (i, cap) in caps.into_iter().enumerate() {
        let cap = cap.trim();
        if cap.is_empty() {
            continue;
        }
        let Some(base) = basenames.get(i) else {
            continue;
        };
        let Some(&dir_idx) = dirindexes.get(i) else {
            continue;
        };
        let Some(dir) = dirnames.get(dir_idx as usize) else {
            continue;
        };
        let full = format!("{}{}", dir, base);
        let rel = full.trim_start_matches('/');
        if !rel.is_empty() && !rel.split('/').any(|c| c == "..") {
            out.insert(rel.to_string(), cap.to_string());
        }
    }
    out
}

fn run_gpgv_detached(
    gpgv: &Path,
    keyring: &Path,
    sig_bytes: &[u8],
    data_path: &Path,
    tmp_dir: &Path,
    tag: &str,
) -> Result<bool, String> {
    let sig_path = tmp_dir.join(format!(".tmp-rpmsig-{}.sig", tag));
    let res = (|| {
        fs::write(&sig_path, sig_bytes)
            .map_err(|e| format!("write {}: {}", sig_path.display(), e))?;
        let status = std::process::Command::new(gpgv)
            .arg("--keyring")
            .arg(keyring)
            .arg(&sig_path)
            .arg(data_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("failed running gpgv: {}", e))?;
        Ok(status.success())
    })();
    let _ = fs::remove_file(&sig_path);
    res
}

fn hash_reader_with_openpgp_algo<R: Read>(mut reader: R, algo: u32) -> Result<String, String> {
    fn digest_stream<D: Digest + Write, R: Read>(
        reader: &mut R,
        mut hasher: D,
    ) -> Result<String, String> {
        std::io::copy(reader, &mut hasher)
            .map_err(|e| format!("failed reading .rpm payload: {}", e))?;
        Ok(hex::encode(hasher.finalize()))
    }
    match algo {
        8 => digest_stream(&mut reader, Sha256::new()),
        9 => digest_stream(&mut reader, Sha384::new()),
        10 => digest_stream(&mut reader, Sha512::new()),
        other => Err(format!(
            "unsupported RPM PAYLOADDIGESTALGO {} (supported: 8=SHA256, 9=SHA384, 10=SHA512)",
            other
        )),
    }
}

/// Verifies an `.rpm` file's embedded OpenPGP signature (`RSAHEADER`, `DSAHEADER`, `OPENPGP`, or
/// legacy `PGP`/`GPG`) against `keyring` using `gpgv`, and for header-only signatures verifies the
/// main header's `PAYLOADDIGEST` (tag 5092) against the compressed payload bytes so an attacker
/// cannot swap the payload under a validly signed header.
pub fn verify_rpm_file_with_keyring(
    rpm_path: &Path,
    keyring: &Path,
    cache_dir: &Path,
) -> Result<(), String> {
    let gpgv = crate::runtime::find_host_binary("gpgv");
    if !(gpgv.is_absolute() && gpgv.exists()) {
        return Err("cannot verify RPM package signature: `gpgv` not found on host".to_string());
    }
    let cache_marker = cache_dir.join("rpm-pkg-keyring");
    let keyring_bin = dearmor_keyring(keyring, &cache_marker)?;

    let file =
        fs::File::open(rpm_path).map_err(|e| format!("open {}: {}", rpm_path.display(), e))?;
    let mut reader = BufReader::new(file);
    let mut lead = [0u8; 96];
    reader
        .read_exact(&mut lead)
        .map_err(|e| format!("invalid .rpm archive: truncated lead ({})", e))?;
    if lead[0..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err("invalid .rpm archive: missing RPM magic header".to_string());
    }

    let sig_raw = read_rpm_header_bytes(&mut reader, true)?;
    let main_raw = read_rpm_header_bytes(&mut reader, false)?;

    let sig_idx = RpmHeaderIndex::parse(&sig_raw)?;
    let main_idx = RpmHeaderIndex::parse(&main_raw)?;

    let mut header_sigs: Vec<Vec<u8>> = Vec::new();
    if let Some(b) = sig_idx.get_bin(RPMSIGTAG_RSA) {
        header_sigs.push(b.to_vec());
    }
    if let Some(b) = sig_idx.get_bin(RPMSIGTAG_DSA) {
        header_sigs.push(b.to_vec());
    }
    for b64 in sig_idx.get_strings(RPMSIGTAG_OPENPGP) {
        if let Some(decoded) = base64_decode_str(&b64) {
            header_sigs.push(decoded);
        }
    }

    let mut legacy_sigs: Vec<Vec<u8>> = Vec::new();
    if let Some(b) = sig_idx.get_bin(RPMSIGTAG_PGP) {
        legacy_sigs.push(b.to_vec());
    }
    if let Some(b) = sig_idx.get_bin(RPMSIGTAG_GPG) {
        legacy_sigs.push(b.to_vec());
    }

    let tmp_dir = rpm_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .to_path_buf();
    let tag = format!(
        "{}-{}",
        std::process::id(),
        &crate::store::sha256_hex(&main_raw)[..12]
    );

    if !header_sigs.is_empty() {
        let hdr_path = tmp_dir.join(format!(".tmp-rpmhdr-{}.bin", tag));
        let verified = (|| -> Result<bool, String> {
            fs::write(&hdr_path, &main_raw)
                .map_err(|e| format!("write {}: {}", hdr_path.display(), e))?;
            for (i, sig) in header_sigs.iter().enumerate() {
                if run_gpgv_detached(
                    &gpgv,
                    &keyring_bin,
                    sig,
                    &hdr_path,
                    &tmp_dir,
                    &format!("{}-h{}", tag, i),
                )? {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        let _ = fs::remove_file(&hdr_path);
        if !verified? {
            return Err(format!(
                "RPM header OpenPGP signature verification FAILED (keyring: {})",
                keyring.display()
            ));
        }

        // A header-only signature authenticates the payload ONLY via PAYLOADDIGEST (tag 5092).
        let digests = main_idx.get_strings(RPMTAG_PAYLOADDIGEST);
        let expected_digest = digests
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "signed RPM main header is missing PAYLOADDIGEST (tag 5092); refusing unauthenticated payload"
                    .to_string()
            })?;
        let algo = main_idx
            .get_first_u32(RPMTAG_PAYLOADDIGESTALGO)
            .unwrap_or(8);
        let actual_digest = hash_reader_with_openpgp_algo(&mut reader, algo)?;
        if !actual_digest.eq_ignore_ascii_case(expected_digest) {
            return Err(format!(
                "RPM PAYLOADDIGEST mismatch: signed header expects {}, compressed payload has {}",
                expected_digest, actual_digest
            ));
        }
        return Ok(());
    }

    if !legacy_sigs.is_empty() {
        let combined_path = tmp_dir.join(format!(".tmp-rpmfull-{}.bin", tag));
        let verified = (|| -> Result<bool, String> {
            {
                let mut f = fs::File::create(&combined_path)
                    .map_err(|e| format!("create {}: {}", combined_path.display(), e))?;
                f.write_all(&main_raw)
                    .map_err(|e| format!("write {}: {}", combined_path.display(), e))?;
                std::io::copy(&mut reader, &mut f)
                    .map_err(|e| format!("copy payload {}: {}", combined_path.display(), e))?;
            }
            for (i, sig) in legacy_sigs.iter().enumerate() {
                if run_gpgv_detached(
                    &gpgv,
                    &keyring_bin,
                    sig,
                    &combined_path,
                    &tmp_dir,
                    &format!("{}-p{}", tag, i),
                )? {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        let _ = fs::remove_file(&combined_path);
        if !verified? {
            return Err(format!(
                "RPM legacy OpenPGP signature verification FAILED (keyring: {})",
                keyring.display()
            ));
        }
        return Ok(());
    }

    Err("RPM package has no OpenPGP signature in its signature header".to_string())
}

/// Verifies a downloaded `.rpm` package when a keyring is configured for its repository (Fedora
/// primary verification; openSUSE defense-in-depth).
pub fn verify_rpm_package_signature(
    download_url: &str,
    rpm_path: &Path,
    cache_dir: &Path,
) -> Result<(), String> {
    let policy = lookup_rpm_pkg_policy(download_url).or_else(|| {
        let fed_mirror = env_mirror("GRAFT_FEDORA_MIRROR", FEDORA_MIRROR);
        let fed_archive = env_mirror("GRAFT_FEDORA_ARCHIVE_MIRROR", FEDORA_ARCHIVE_MIRROR);
        if download_url.starts_with(&format!("{}/", fed_mirror))
            || download_url.starts_with(&format!("{}/", fed_archive))
        {
            return Some(RpmPkgSigPolicy {
                distro: "Fedora",
                keyring: env_path("GRAFT_FEDORA_KEYRING"),
                keyring_hint: "GRAFT_FEDORA_KEYRING",
                required_when_strict: true,
            });
        }
        let suse_mirror = env_mirror("GRAFT_OPENSUSE_MIRROR", OPENSUSE_MIRROR);
        let suse_archive = env_mirror("GRAFT_OPENSUSE_ARCHIVE_MIRROR", OPENSUSE_ARCHIVE_MIRROR);
        if download_url.starts_with(&format!("{}/", suse_mirror))
            || download_url.starts_with(&format!("{}/", suse_archive))
        {
            return Some(RpmPkgSigPolicy {
                distro: "openSUSE",
                keyring: env_path("GRAFT_OPENSUSE_KEYRING"),
                keyring_hint: "GRAFT_OPENSUSE_KEYRING",
                required_when_strict: false,
            });
        }
        None
    });

    let Some(policy) = policy else {
        return Ok(());
    };
    let Some(keyring) = policy.keyring else {
        if policy.required_when_strict && require_signatures() {
            return Err(format!(
                "{} RPM package signature NOT verified (set {}): refusing {} (GRAFT_REQUIRE_SIGNATURES=1)",
                policy.distro, policy.keyring_hint, download_url
            ));
        }
        return Ok(());
    };
    let gpgv = crate::runtime::find_host_binary("gpgv");
    if !(gpgv.is_absolute() && gpgv.exists()) {
        if policy.required_when_strict && require_signatures() {
            return Err(format!(
                "{} RPM package signature NOT verified (`gpgv` not found on host) for {} (GRAFT_REQUIRE_SIGNATURES=1)",
                policy.distro, download_url
            ));
        }
        warn_unverified_once(
            "rpm-gpgv",
            "RPM package signatures NOT verified (`gpgv` not found on host)",
        );
        return Ok(());
    }
    verify_rpm_file_with_keyring(rpm_path, &keyring, cache_dir)
        .map_err(|e| format!("{} for {}", e, download_url))
}

/// Digest algorithms accepted for `repomd.xml` `<checksum type="...">` entries.
#[derive(Clone, Copy)]
enum RepoDigest {
    Sha256,
    Sha512,
}

impl RepoDigest {
    fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn hex(self, bytes: &[u8]) -> String {
        match self {
            Self::Sha256 => hex::encode(Sha256::digest(bytes)),
            Self::Sha512 => hex::encode(Sha512::digest(bytes)),
        }
    }

    /// Streams `path` through this digest.
    fn file_hex(self, path: &Path) -> Result<String, String> {
        fn stream<D: Digest + std::io::Write>(
            path: &Path,
            mut hasher: D,
        ) -> Result<String, String> {
            let mut f =
                fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
            std::io::copy(&mut f, &mut hasher)
                .map_err(|e| format!("read {}: {}", path.display(), e))?;
            Ok(hex::encode(hasher.finalize()))
        }
        match self {
            Self::Sha256 => stream(path, Sha256::new()),
            Self::Sha512 => stream(path, Sha512::new()),
        }
    }
}

fn primary_extension(href: &str) -> &'static str {
    if href.ends_with(".zst") {
        ".xml.zst"
    } else if href.ends_with(".xz") {
        ".xml.xz"
    } else if href.ends_with(".gz") {
        ".xml.gz"
    } else {
        ".xml"
    }
}

/// Parses `<data type="primary">` from a `repomd.xml` document.
pub fn parse_repomd_primary(xml: &str) -> Option<RepomdPrimary> {
    parse_repomd_data(xml, "primary")
}

/// Parses `<data type="<data_type>">` (e.g. `"primary"` or `"updateinfo"`) from `repomd.xml`.
pub fn parse_repomd_data(xml: &str, data_type: &str) -> Option<RepomdPrimary> {
    let mut scanner = XmlScanner::new(Cursor::new(xml.as_bytes()));
    let mut in_section = false;
    let mut in_checksum = false;
    let mut href = String::new();
    let mut checksum_type = String::new();
    let mut checksum = String::new();

    while let Some(ev) = scanner.next_event().ok().flatten() {
        match ev {
            XmlEvent::Start { name, attrs, empty } => {
                let local = strip_xml_ns(&name);
                if local == "data" && attr_val(&attrs, "type") == Some(data_type) {
                    in_section = !empty;
                } else if in_section {
                    if local == "location" {
                        if let Some(h) = attr_val(&attrs, "href") {
                            href = h.to_string();
                        }
                    } else if local == "checksum" {
                        checksum_type = attr_val(&attrs, "type").unwrap_or("").to_string();
                        in_checksum = !empty;
                    }
                }
            }
            XmlEvent::Text(t) => {
                if in_checksum {
                    checksum.push_str(t.trim());
                }
            }
            XmlEvent::End(name) => {
                let local = strip_xml_ns(&name);
                if local == "checksum" {
                    in_checksum = false;
                } else if local == "data" && in_section {
                    break;
                }
            }
        }
    }

    if href.is_empty() {
        None
    } else {
        Some(RepomdPrimary {
            href,
            checksum_type,
            checksum,
        })
    }
}

/// One fixed package entry inside a Fedora `updateinfo.xml` security advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FedoraAdvisoryPkg {
    pub name: String,
    pub source: Option<String>,
    pub fixed_version: String,
    pub arch: String,
}

/// One security advisory parsed from a Fedora `updateinfo.xml` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FedoraAdvisory {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub summary: String,
    pub cves: Vec<String>,
    pub url: String,
    pub packages: Vec<FedoraAdvisoryPkg>,
}

/// Streams a decompressed RPM-MD `updateinfo.xml` reader, returning all `type="security"` advisories.
pub fn parse_updateinfo_reader<R: BufRead>(reader: R) -> Result<Vec<FedoraAdvisory>, String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Field {
        None,
        Id,
        Title,
        Severity,
        Summary,
        Description,
    }

    let mut scanner = XmlScanner::new(reader);
    let mut out = Vec::new();
    let mut in_security_update = false;
    let mut field = Field::None;

    let mut id = String::new();
    let mut title = String::new();
    let mut severity = String::new();
    let mut summary = String::new();
    let mut description = String::new();
    let mut cves: Vec<String> = Vec::new();
    let mut url = String::new();
    let mut packages: Vec<FedoraAdvisoryPkg> = Vec::new();

    while let Some(ev) = scanner.next_event()? {
        match ev {
            XmlEvent::Start {
                name: tag,
                attrs,
                empty,
            } => {
                let local = strip_xml_ns(&tag);
                if !in_security_update {
                    if local == "update"
                        && !empty
                        && attr_val(&attrs, "type")
                            .map(|t| t.eq_ignore_ascii_case("security"))
                            .unwrap_or(false)
                    {
                        in_security_update = true;
                        field = Field::None;
                        id.clear();
                        title.clear();
                        severity.clear();
                        summary.clear();
                        description.clear();
                        cves.clear();
                        url.clear();
                        packages.clear();
                    }
                    continue;
                }
                match local {
                    "id" if !empty => field = Field::Id,
                    "title" if !empty => field = Field::Title,
                    "severity" if !empty => field = Field::Severity,
                    "summary" if !empty => field = Field::Summary,
                    "description" if !empty => field = Field::Description,
                    "reference" => {
                        let rtype = attr_val(&attrs, "type").unwrap_or("");
                        let rid = attr_val(&attrs, "id").unwrap_or("");
                        let href = attr_val(&attrs, "href").unwrap_or("");
                        if rtype.eq_ignore_ascii_case("cve") || rid.starts_with("CVE-") {
                            if !rid.is_empty() && !cves.iter().any(|c| c == rid) {
                                cves.push(rid.to_string());
                            }
                        } else if (rtype.eq_ignore_ascii_case("self") || url.is_empty())
                            && !href.is_empty()
                        {
                            url = href.to_string();
                        }
                    }
                    "package" => {
                        let pname = attr_val(&attrs, "name").unwrap_or("").trim();
                        let ver = attr_val(&attrs, "version").unwrap_or("");
                        let rel = attr_val(&attrs, "release").unwrap_or("");
                        let epoch = attr_val(&attrs, "epoch").unwrap_or("");
                        let arch = attr_val(&attrs, "arch").unwrap_or("").trim();
                        let src_raw = attr_val(&attrs, "src").unwrap_or("");
                        let evr = format_rpm_evr(epoch, ver, rel);
                        if !pname.is_empty() && !evr.is_empty() {
                            let (src_name, _) = parse_sourcerpm(src_raw);
                            packages.push(FedoraAdvisoryPkg {
                                name: pname.to_string(),
                                source: src_name,
                                fixed_version: evr,
                                arch: arch.to_string(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            XmlEvent::Text(t) => {
                if !in_security_update {
                    continue;
                }
                match field {
                    Field::Id => id.push_str(&t),
                    Field::Title => title.push_str(&t),
                    Field::Severity => severity.push_str(&t),
                    Field::Summary => summary.push_str(&t),
                    Field::Description => description.push_str(&t),
                    Field::None => {}
                }
            }
            XmlEvent::End(tag) => {
                if !in_security_update {
                    continue;
                }
                let local = strip_xml_ns(&tag);
                match local {
                    "id" | "title" | "severity" | "summary" | "description" => {
                        field = Field::None;
                    }
                    "update" => {
                        in_security_update = false;
                        field = Field::None;
                        let adv_id = id.trim().to_string();
                        if !adv_id.is_empty() && !packages.is_empty() {
                            cves.sort();
                            let adv_url = if url.is_empty() {
                                format!("https://bodhi.fedoraproject.org/updates/{}", adv_id)
                            } else {
                                std::mem::take(&mut url)
                            };
                            let sum_text = if !summary.trim().is_empty() {
                                summary.trim().to_string()
                            } else if !description.trim().is_empty() {
                                description.trim().to_string()
                            } else {
                                title.trim().to_string()
                            };
                            out.push(FedoraAdvisory {
                                id: adv_id,
                                title: title.trim().to_string(),
                                severity: severity.trim().to_string(),
                                summary: sum_text,
                                cves: std::mem::take(&mut cves),
                                url: adv_url,
                                packages: std::mem::take(&mut packages),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(out)
}

fn parse_updateinfo_file(path: &Path) -> Result<Vec<FedoraAdvisory>, String> {
    let mut magic = [0u8; 6];
    let n = {
        let mut f = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
        f.read(&mut magic)
            .map_err(|e| format!("read magic {}: {}", path.display(), e))?
    };
    let magic = &magic[..n];
    let file = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
    if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let dec = StreamingDecoder::new(BufReader::new(file))
            .map_err(|e| format!("zstd decode {}: {}", path.display(), e))?;
        parse_updateinfo_reader(BufReader::new(dec))
    } else if magic.starts_with(&[0x1f, 0x8b]) {
        parse_updateinfo_reader(BufReader::new(GzDecoder::new(BufReader::new(file))))
    } else if magic.starts_with(b"\xfd7zXZ\x00") {
        crate::store::with_xz_stream(BufReader::new(file), |pipe| {
            parse_updateinfo_reader(BufReader::new(pipe))
        })
        .map_err(|e| format!("{}: {}", path.display(), e))
    } else {
        parse_updateinfo_reader(BufReader::new(file))
    }
}

/// Fetches (or reads from cache) Fedora's `updateinfo.xml` security advisories from the release's
/// `updates` repository (falling back to the archive mirror for EOL releases).
pub fn load_fedora_updateinfo(
    release: &str,
    arch: &str,
    cache_dir: &Path,
    refresh: bool,
) -> Result<Vec<FedoraAdvisory>, String> {
    let domain = AbiDomain::new("fedora", release, arch);
    let plan = rpm_repo_plan(&domain)?;
    let Some(updates_repo) = plan.into_iter().find(|r| r.name.ends_with("-updates")) else {
        return Ok(Vec::new());
    };
    fetch_rpm_updateinfo(&updates_repo, cache_dir, refresh)
}

fn fetch_rpm_updateinfo(
    repo: &RpmRepo,
    cache_dir: &Path,
    refresh: bool,
) -> Result<Vec<FedoraAdvisory>, String> {
    if let Some(fb) = &repo.fallback {
        if !refresh && repomd_cache_path(cache_dir, fb).is_file() {
            return fetch_rpm_updateinfo(fb, cache_dir, refresh);
        }
    }
    let indices_dir = cache_dir.join("indices");
    let repomd_cache = repomd_cache_path(cache_dir, repo);
    let repomd_url = format!("{}/repodata/repomd.xml", repo.base_url);

    let repomd_bytes = if cache_is_fresh(&repomd_cache, repo.immutable, refresh) {
        fs::read(&repomd_cache)
            .map_err(|e| format!("failed reading cached {}: {}", repomd_cache.display(), e))?
    } else {
        eprintln!("  [fetch] {}", repomd_url);
        match http_get_bytes(&repomd_url) {
            Ok(buf) => {
                write_cache_atomic(&repomd_cache, &buf)?;
                buf
            }
            Err(e) if e.starts_with("HTTP 404") && repo.fallback.is_some() => {
                let fb = repo.fallback.as_deref().expect("checked above");
                return fetch_rpm_updateinfo(fb, cache_dir, refresh);
            }
            Err(e) if repomd_cache.is_file() => {
                eprintln!("  [warn] {} (using cached repomd.xml)", e);
                fs::read(&repomd_cache).map_err(|e| e.to_string())?
            }
            Err(e) => return Err(format!("fedora updateinfo '{}': {}", repo.name, e)),
        }
    };

    let repomd_text =
        String::from_utf8(repomd_bytes).map_err(|_| format!("invalid UTF-8 in {}", repomd_url))?;
    let Some(info) = parse_repomd_data(&repomd_text, "updateinfo") else {
        return Ok(Vec::new());
    };

    let ext = primary_extension(&info.href);
    let info_cache = indices_dir.join(format!("{}-updateinfo{}", repo.cache_file_tag, ext));
    let info_url = format!(
        "{}/{}",
        repo.base_url.trim_end_matches('/'),
        info.href.trim_start_matches('/')
    );
    let digest = RepoDigest::from_name(&info.checksum_type).filter(|_| !info.checksum.is_empty());
    let cache_matches = info_cache.is_file()
        && match digest {
            Some(d) => d
                .file_hex(&info_cache)
                .map(|h| h.eq_ignore_ascii_case(&info.checksum))
                .unwrap_or(false),
            None => cache_is_fresh(&info_cache, repo.immutable, refresh),
        };
    if !cache_matches {
        eprintln!("  [fetch] {}", info_url);
        let buf = http_get_bytes(&info_url)?;
        if let Some(d) = digest {
            let got = d.hex(&buf);
            if !got.eq_ignore_ascii_case(&info.checksum) {
                return Err(format!(
                    "{} mismatch for {}: expected {}, got {}",
                    info.checksum_type, info_url, info.checksum, got
                ));
            }
        }
        write_cache_atomic(&info_cache, &buf)?;
    }

    parse_updateinfo_file(&info_cache)
}

/// Decompresses (zstd/gz/xz/plain) and streams a `primary.xml.*` file into `index`.
pub fn parse_primary_xml_file(
    path: &Path,
    repo_base_url: &str,
    target_arch: &str,
    provider_priority: u32,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    let mut magic = [0u8; 6];
    let n = {
        let mut f = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
        f.read(&mut magic)
            .map_err(|e| format!("read magic {}: {}", path.display(), e))?
    };
    let magic = &magic[..n];
    let file = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;

    if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let dec = StreamingDecoder::new(BufReader::new(file))
            .map_err(|e| format!("zstd decode {}: {}", path.display(), e))?;
        parse_primary_xml_reader(
            BufReader::new(dec),
            repo_base_url,
            target_arch,
            provider_priority,
            index,
        )
    } else if magic.starts_with(&[0x1f, 0x8b]) {
        let dec = GzDecoder::new(BufReader::new(file));
        parse_primary_xml_reader(
            BufReader::new(dec),
            repo_base_url,
            target_arch,
            provider_priority,
            index,
        )
    } else if magic.starts_with(b"\xfd7zXZ\x00") {
        crate::store::with_xz_stream(BufReader::new(file), |pipe| {
            parse_primary_xml_reader(
                BufReader::new(pipe),
                repo_base_url,
                target_arch,
                provider_priority,
                index,
            )
        })
        .map_err(|e| format!("{}: {}", path.display(), e))
    } else {
        parse_primary_xml_reader(
            BufReader::new(file),
            repo_base_url,
            target_arch,
            provider_priority,
            index,
        )
    }
}

/// Streams a decompressed `primary.xml` into `index`, filtering to `target_arch` and `noarch`.
pub fn parse_primary_xml_reader<R: BufRead>(
    reader: R,
    repo_base_url: &str,
    target_arch: &str,
    provider_priority: u32,
    index: &mut RegistryIndex,
) -> Result<(), String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Provides,
        Requires,
        Conflicts,
        Obsoletes,
        Recommends,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TextField {
        None,
        Name,
        Arch,
        Checksum,
        Summary,
        License,
        SourceRpm,
        File,
    }

    let base_trimmed = repo_base_url.trim_end_matches('/');
    let mut scanner = XmlScanner::new(reader);

    let mut in_pkg = false;
    let mut section = Section::None;
    let mut text_field = TextField::None;

    let mut name = String::new();
    let mut arch = String::new();
    let mut version = String::new();
    let mut checksum = String::new();
    let mut checksum_verifiable = false;
    let mut description = String::new();
    let mut license = String::new();
    let mut size = 0u64;
    let mut installed_size = 0u64;
    let mut location = String::new();
    let mut sourcerpm = String::new();
    let mut file_buf = String::new();
    let mut provides: Vec<String> = Vec::new();
    let mut depends: Vec<String> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut obsoletes: Vec<String> = Vec::new();
    let mut recommends: Vec<String> = Vec::new();

    while let Some(ev) = scanner.next_event()? {
        match ev {
            XmlEvent::Start {
                name: tag,
                attrs,
                empty,
            } => {
                let local = strip_xml_ns(&tag);
                if !in_pkg {
                    if local == "package" {
                        in_pkg = !empty;
                        section = Section::None;
                        text_field = TextField::None;
                        name.clear();
                        arch.clear();
                        version.clear();
                        checksum.clear();
                        checksum_verifiable = false;
                        description.clear();
                        license.clear();
                        size = 0;
                        installed_size = 0;
                        location.clear();
                        sourcerpm.clear();
                        file_buf.clear();
                        provides.clear();
                        depends.clear();
                        conflicts.clear();
                        obsoletes.clear();
                        recommends.clear();
                    }
                    continue;
                }

                match local {
                    "name" if section == Section::None && !empty => text_field = TextField::Name,
                    "arch" if section == Section::None && !empty => text_field = TextField::Arch,
                    "summary" if section == Section::None && !empty => {
                        text_field = TextField::Summary
                    }
                    "checksum" if section == Section::None && !empty => {
                        let ty = attr_val(&attrs, "type").unwrap_or("");
                        checksum_verifiable =
                            ty.eq_ignore_ascii_case("sha256") || ty.eq_ignore_ascii_case("sha512");
                        text_field = TextField::Checksum;
                    }
                    "version" if section == Section::None => {
                        let epoch = attr_val(&attrs, "epoch").unwrap_or("");
                        let ver = attr_val(&attrs, "ver").unwrap_or("");
                        let rel = attr_val(&attrs, "rel").unwrap_or("");
                        version = format_rpm_evr(epoch, ver, rel);
                    }
                    "size" if section == Section::None => {
                        if let Some(s) = attr_val(&attrs, "package") {
                            size = s.parse().unwrap_or(0);
                        }
                        if let Some(s) = attr_val(&attrs, "installed") {
                            installed_size = s.parse().unwrap_or(0);
                        }
                    }
                    "location" if section == Section::None => {
                        if let Some(h) = attr_val(&attrs, "href") {
                            location = h.to_string();
                        }
                    }
                    "license" if !empty => text_field = TextField::License,
                    "sourcerpm" if !empty => text_field = TextField::SourceRpm,
                    "file" if !empty => {
                        file_buf.clear();
                        text_field = TextField::File;
                    }
                    "provides" if !empty => section = Section::Provides,
                    "requires" if !empty => section = Section::Requires,
                    "conflicts" if !empty => section = Section::Conflicts,
                    "obsoletes" if !empty => section = Section::Obsoletes,
                    "recommends" if !empty => section = Section::Recommends,
                    "entry" if section != Section::None => {
                        if let Some(ename) = attr_val(&attrs, "name") {
                            let flags = attr_val(&attrs, "flags");
                            let epoch = attr_val(&attrs, "epoch").unwrap_or("");
                            let ver = attr_val(&attrs, "ver").unwrap_or("");
                            let rel = attr_val(&attrs, "rel").unwrap_or("");
                            match section {
                                Section::Provides => {
                                    let spec = format_rpm_entry(ename, flags, epoch, ver, rel);
                                    if !spec.is_empty() {
                                        provides.push(spec);
                                    }
                                }
                                Section::Requires => {
                                    push_rpm_require(&mut depends, ename, flags, epoch, ver, rel);
                                }
                                Section::Conflicts => {
                                    if ename.starts_with('(') && ename.ends_with(')') {
                                        for c in translate_rpm_rich_conflict(ename) {
                                            if !c.is_empty() && !conflicts.contains(&c) {
                                                conflicts.push(c);
                                            }
                                        }
                                    } else {
                                        let spec = format_rpm_entry(ename, flags, epoch, ver, rel);
                                        if !spec.is_empty() && !conflicts.contains(&spec) {
                                            conflicts.push(spec);
                                        }
                                    }
                                }
                                Section::Obsoletes => {
                                    if !ename.starts_with('(') {
                                        let spec = format_rpm_entry(ename, flags, epoch, ver, rel);
                                        if !spec.is_empty() && !obsoletes.contains(&spec) {
                                            obsoletes.push(spec);
                                        }
                                    }
                                }
                                Section::Recommends => {
                                    push_rpm_require(
                                        &mut recommends,
                                        ename,
                                        flags,
                                        epoch,
                                        ver,
                                        rel,
                                    );
                                }
                                Section::None => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            XmlEvent::Text(t) => {
                if !in_pkg {
                    continue;
                }
                match text_field {
                    TextField::Name => name.push_str(&t),
                    TextField::Arch => arch.push_str(&t),
                    TextField::Checksum => {
                        if checksum_verifiable {
                            checksum.push_str(t.trim());
                        }
                    }
                    TextField::Summary => description.push_str(&t),
                    TextField::License => license.push_str(&t),
                    TextField::SourceRpm => sourcerpm.push_str(&t),
                    TextField::File => file_buf.push_str(&t),
                    TextField::None => {}
                }
            }
            XmlEvent::End(tag) => {
                if !in_pkg {
                    continue;
                }
                let local = strip_xml_ns(&tag);
                match local {
                    "name" | "arch" | "summary" | "checksum" | "license" | "sourcerpm" => {
                        text_field = TextField::None;
                    }
                    "file" => {
                        text_field = TextField::None;
                        let f = file_buf.trim();
                        if !f.is_empty() {
                            provides.push(f.to_string());
                            // Mirror usrmerged paths so `/bin/sh` <-> `/usr/bin/sh` always resolve.
                            if let Some(rest) = f.strip_prefix("/usr/bin/") {
                                provides.push(format!("/bin/{}", rest));
                            } else if let Some(rest) = f.strip_prefix("/bin/") {
                                provides.push(format!("/usr/bin/{}", rest));
                            } else if let Some(rest) = f.strip_prefix("/usr/sbin/") {
                                provides.push(format!("/sbin/{}", rest));
                            } else if let Some(rest) = f.strip_prefix("/sbin/") {
                                provides.push(format!("/usr/sbin/{}", rest));
                            }
                        }
                    }
                    "provides" | "requires" | "conflicts" | "obsoletes" | "recommends" => {
                        section = Section::None;
                    }
                    "package" => {
                        in_pkg = false;
                        section = Section::None;
                        text_field = TextField::None;
                        let pkg_name = name.trim().to_string();
                        let pkg_arch = arch.trim().to_string();
                        if !pkg_name.is_empty()
                            && !version.is_empty()
                            && !location.is_empty()
                            && (pkg_arch == target_arch || pkg_arch == "noarch")
                        {
                            let (source, source_version) = parse_sourcerpm(sourcerpm.trim());
                            let download_url =
                                format!("{}/{}", base_trimmed, location.trim_start_matches('/'));
                            let mut pkg_conflicts = std::mem::take(&mut conflicts);
                            for obs in std::mem::take(&mut obsoletes) {
                                let target = crate::registry::strip_version_constraint(&obs);
                                if target != pkg_name && !pkg_conflicts.contains(&obs) {
                                    pkg_conflicts.push(obs);
                                }
                            }
                            index.insert(PackageMeta {
                                name: pkg_name,
                                version: std::mem::take(&mut version),
                                arch: pkg_arch,
                                description: description.trim().to_string(),
                                license: license.trim().to_string(),
                                size,
                                installed_size,
                                upstream_checksum: checksum.trim().to_string(),
                                download_url,
                                depends: std::mem::take(&mut depends),
                                recommends: std::mem::take(&mut recommends),
                                provides: std::mem::take(&mut provides),
                                provider_priority,
                                conflicts: pkg_conflicts,
                                essential: false,
                                source,
                                source_version,
                                alternatives: std::collections::BTreeMap::new(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

/// Formats an RPM `(epoch, ver, rel)` tuple into a Graft version string (`epoch:ver-rel`).
pub fn format_rpm_evr(epoch: &str, ver: &str, rel: &str) -> String {
    let mut out = String::new();
    let epoch = epoch.trim();
    if !epoch.is_empty() && epoch != "0" {
        out.push_str(epoch);
        out.push(':');
    }
    out.push_str(ver.trim());
    let rel = rel.trim();
    if !rel.is_empty() {
        out.push('-');
        out.push_str(rel);
    }
    out
}

fn format_rpm_entry(name: &str, flags: Option<&str>, epoch: &str, ver: &str, rel: &str) -> String {
    let name = name.trim();
    if name.is_empty() {
        return String::new();
    }
    let op = match flags {
        Some("EQ") => "=",
        Some("GE") => ">=",
        Some("LE") => "<=",
        Some("GT") => ">",
        Some("LT") => "<",
        _ => return name.to_string(),
    };
    let evr = format_rpm_evr(epoch, ver, rel);
    if evr.is_empty() {
        name.to_string()
    } else {
        format!("{}{}{}", name, op, evr)
    }
}

/// Parses an RPM `<rpm:sourcerpm>` value like `jq-1.7.1-2.fc42.src.rpm` into `(source, source_version)`.
pub fn parse_sourcerpm(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw
        .trim()
        .strip_suffix(".src.rpm")
        .or_else(|| raw.trim().strip_suffix(".nosrc.rpm"))
        .unwrap_or(raw.trim());
    if trimmed.is_empty() {
        return (None, None);
    }
    // Split off `-rel`, then `-ver` from the right: `<name>-<ver>-<rel>`.
    let Some((name_ver, rel)) = trimmed.rsplit_once('-') else {
        return (Some(trimmed.to_string()), None);
    };
    let Some((name, ver)) = name_ver.rsplit_once('-') else {
        return (Some(trimmed.to_string()), None);
    };
    if name.is_empty() || ver.is_empty() || rel.is_empty() {
        return (None, None);
    }
    (Some(name.to_string()), Some(format!("{}-{}", ver, rel)))
}

fn is_ignored_rpm_require(name: &str) -> bool {
    name.starts_with("rpmlib(")
        || name.starts_with("rpm_macro(")
        || name == "uname(release)"
        || name.starts_with("uname(release)")
}

fn push_rpm_require(
    out: &mut Vec<String>,
    name: &str,
    flags: Option<&str>,
    epoch: &str,
    ver: &str,
    rel: &str,
) {
    let name = name.trim();
    if name.is_empty() || is_ignored_rpm_require(name) {
        return;
    }
    if name.starts_with('(') && name.ends_with(')') {
        for dep in translate_rpm_rich_dep(name) {
            if !dep.is_empty() && !out.contains(&dep) {
                out.push(dep);
            }
        }
        return;
    }
    let spec = format_rpm_entry(name, flags, epoch, ver, rel);
    if !spec.is_empty() && !out.contains(&spec) {
        out.push(spec);
    }
}

/// Translates an RPM rich/boolean dependency like `(coreutils or coreutils-single)`,
/// `(foo >= 1.0 and bar)`, `(a or (b and c))`, `(a if b)`, `(a if b else c)`, `(a unless b)`,
/// `(a with b)` into Graft solver dependency specs in CNF (each returned entry is a conjunction
/// term; alternatives inside a term are joined by `|`).
pub fn translate_rpm_rich_dep(raw: &str) -> Vec<String> {
    let clauses = translate_rpm_rich_dep_cnf(raw);
    let mut out = Vec::new();
    for clause in clauses {
        if !clause.is_empty() {
            let joined = clause.join("|");
            if !out.contains(&joined) {
                out.push(joined);
            }
        }
    }
    out
}

/// Max CNF clauses emitted when distributing `or` over `and`/`with` so pathological nested
/// expressions cannot cause exponential blowup.
const MAX_RICH_CNF_CLAUSES: usize = 64;

fn distribute_or_cnf(left: Vec<Vec<String>>, right: Vec<Vec<String>>) -> Vec<Vec<String>> {
    if left.is_empty() {
        return right;
    }
    if right.is_empty() {
        return left;
    }
    if left.len().saturating_mul(right.len()) > MAX_RICH_CNF_CLAUSES {
        // Fallback: combine first clause of each side to stay bounded.
        let mut combined = left[0].clone();
        for lit in &right[0] {
            if !combined.contains(lit) {
                combined.push(lit.clone());
            }
        }
        return vec![combined];
    }
    let mut out = Vec::with_capacity(left.len() * right.len());
    for ca in &left {
        for cb in &right {
            let mut merged = ca.clone();
            for lit in cb {
                if !merged.contains(lit) {
                    merged.push(lit.clone());
                }
            }
            if !merged.is_empty() && !out.contains(&merged) {
                out.push(merged);
            }
        }
    }
    out
}

fn translate_rpm_rich_dep_cnf(raw: &str) -> Vec<Vec<String>> {
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return Vec::new();
    }

    // Handle top-level `if` / `unless` first (lowest precedence in RPM rich deps).
    if let Some((lhs, rhs)) = split_top_level_kw(s, "if") {
        // `(A if B else C)`: if B isn't selected, C is required; distribute `C or A` in CNF.
        if let Some((_cond, else_branch)) = split_top_level_kw(rhs, "else") {
            let else_cnf = translate_rpm_rich_dep_cnf(else_branch);
            let left_cnf = translate_rpm_rich_dep_cnf(lhs);
            return distribute_or_cnf(else_cnf, left_cnf);
        }
        // `(A if B)` without `else` is a conditional enhancement (only triggered when B is present).
        return Vec::new();
    }

    if let Some((lhs, rhs)) = split_top_level_kw(s, "unless") {
        // `(A unless B)` (or `else C`): satisfied by A or B.
        let rhs_clean = split_top_level_kw(rhs, "else")
            .map(|(cond, _)| cond)
            .unwrap_or(rhs);
        let left_cnf = translate_rpm_rich_dep_cnf(lhs);
        let right_cnf = translate_rpm_rich_dep_cnf(rhs_clean);
        return distribute_or_cnf(left_cnf, right_cnf);
    }

    // Top-level `and` / `with` splits into separate conjunctive clauses.
    if let Some((lhs, rhs)) = split_top_level_kw(s, "and").or_else(|| split_top_level_kw(s, "with"))
    {
        let mut out = translate_rpm_rich_dep_cnf(lhs);
        for clause in translate_rpm_rich_dep_cnf(rhs) {
            if !out.contains(&clause) {
                out.push(clause);
            }
        }
        return out;
    }

    // Top-level `without`: require LHS (cannot express negative rich dep directly as a requirement).
    if let Some((lhs, _rhs)) = split_top_level_kw(s, "without") {
        return translate_rpm_rich_dep_cnf(lhs);
    }

    // Top-level `or`: distribute over any inner `and`/`with` clauses in CNF.
    if let Some((lhs, rhs)) = split_top_level_kw(s, "or") {
        let left_cnf = translate_rpm_rich_dep_cnf(lhs);
        let right_cnf = translate_rpm_rich_dep_cnf(rhs);
        return distribute_or_cnf(left_cnf, right_cnf);
    }

    // Single atomic spec inside parens (e.g. `bash >= 5.0`).
    let atom = normalize_rpm_rich_atom(s);
    if atom.is_empty() || is_ignored_rpm_require(&atom) {
        Vec::new()
    } else {
        vec![vec![atom]]
    }
}

/// Translates a parenthesized RPM `<rpm:conflicts>` entry into individual conflict specs.
///
/// In RPM, `Conflicts: (A or B)` means the package cannot co-exist with `A` and cannot co-exist
/// with `B`; a parenthesized single atom `(foo >= 1.0)` normalizes to `foo>=1.0`. Conjunctive
/// conflicts (`(A and B)` / `(A with B)`) only forbid having both together and are skipped to
/// avoid false single-package conflicts.
pub fn translate_rpm_rich_conflict(raw: &str) -> Vec<String> {
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return Vec::new();
    }
    if let Some((lhs, rhs)) = split_top_level_kw(s, "or") {
        let mut out = translate_rpm_rich_conflict(lhs);
        for item in translate_rpm_rich_conflict(rhs) {
            if !out.contains(&item) {
                out.push(item);
            }
        }
        return out;
    }
    if split_top_level_kw(s, "and").is_some()
        || split_top_level_kw(s, "with").is_some()
        || split_top_level_kw(s, "without").is_some()
        || split_top_level_kw(s, "if").is_some()
        || split_top_level_kw(s, "unless").is_some()
    {
        return Vec::new();
    }
    let atom = normalize_rpm_rich_atom(s);
    if atom.is_empty() || is_ignored_rpm_require(&atom) {
        Vec::new()
    } else {
        vec![atom]
    }
}

fn normalize_rpm_rich_atom(atom: &str) -> String {
    let atom = strip_outer_parens(atom.trim());
    if atom.is_empty() {
        return String::new();
    }
    // Convert `foo >= 1.2` -> `foo>=1.2` while preserving capability names like `libc.so.6(GLIBC_2.34)(64bit)`.
    let parts: Vec<&str> = atom.split_whitespace().collect();
    if parts.len() == 3 && matches!(parts[1], "=" | "==" | ">=" | "<=" | ">" | "<") {
        format!("{}{}{}", parts[0], parts[1], parts[2])
    } else {
        parts.first().copied().unwrap_or("").to_string()
    }
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, ch) in trimmed.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && idx + ch.len_utf8() < trimmed.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

/// Splits `s` at the first occurrence of whitespace-delimited keyword `kw` at parenthesis depth 0.
fn split_top_level_kw<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && i + kw_bytes.len() <= bytes.len() => {
                let before_ok = i > 0 && bytes[i - 1].is_ascii_whitespace();
                let after_idx = i + kw_bytes.len();
                let after_ok = after_idx < bytes.len() && bytes[after_idx].is_ascii_whitespace();
                if before_ok && after_ok && bytes[i..after_idx].eq_ignore_ascii_case(kw_bytes) {
                    return Some((s[..i].trim(), s[after_idx..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency streaming XML scanner (shared by repomd.xml & primary.xml)
// ---------------------------------------------------------------------------

enum XmlEvent {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        empty: bool,
    },
    End(String),
    Text(String),
}

struct XmlScanner<R: BufRead> {
    reader: R,
    buf: Vec<u8>,
    pending_tag: bool,
}

impl<R: BufRead> XmlScanner<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(256),
            pending_tag: false,
        }
    }

    fn next_event(&mut self) -> Result<Option<XmlEvent>, String> {
        loop {
            if !self.pending_tag {
                self.buf.clear();
                let n = self
                    .reader
                    .read_until(b'<', &mut self.buf)
                    .map_err(|e| format!("xml read error: {}", e))?;
                if n == 0 {
                    return Ok(None);
                }
                let hit_lt = self.buf.last() == Some(&b'<');
                if hit_lt {
                    self.buf.pop();
                    self.pending_tag = true;
                }
                if !self.buf.is_empty() {
                    let text = String::from_utf8_lossy(&self.buf);
                    if !text.trim().is_empty() {
                        return Ok(Some(XmlEvent::Text(unescape_xml(&text))));
                    }
                }
                if !hit_lt {
                    return Ok(None);
                }
            }

            // Read tag body up to the matching unquoted `>` (handling quoted `>` inside
            // attributes, `<!-- ... -->`, `<![CDATA[...]]>`, and `<!DOCTYPE ... [ ... ]>`).
            self.pending_tag = false;
            self.buf.clear();
            if !self.read_tag_body()? {
                return Ok(None);
            }

            if self.buf.starts_with(b"!--") {
                continue;
            }
            if self.buf.starts_with(b"![CDATA[") {
                let inner = &self.buf[8..self.buf.len().saturating_sub(2)];
                return Ok(Some(XmlEvent::Text(
                    String::from_utf8_lossy(inner).into_owned(),
                )));
            }
            // Skip XML declarations `<?...?>` and DOCTYPE/entity declarations `<!...>`
            if self.buf.starts_with(b"?") || self.buf.starts_with(b"!") {
                continue;
            }

            let raw = String::from_utf8_lossy(&self.buf);
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(end_name) = trimmed.strip_prefix('/') {
                return Ok(Some(XmlEvent::End(end_name.trim().to_string())));
            }
            let (body, empty) = match trimmed.strip_suffix('/') {
                Some(b) => (b.trim_end(), true),
                None => (trimmed, false),
            };
            let (name, attrs) = parse_tag_and_attrs(body);
            if name.is_empty() {
                continue;
            }
            return Ok(Some(XmlEvent::Start { name, attrs, empty }));
        }
    }

    /// Reads bytes after `<` into `self.buf` (excluding the closing `>`), respecting quoted
    /// attribute values (`"` / `'`), comments (`-->`), CDATA (`]]>`), processing instructions
    /// (`?>`), and DOCTYPE internal subsets (`[...]`). Returns `Ok(false)` on EOF.
    fn read_tag_body(&mut self) -> Result<bool, String> {
        let mut quote: Option<u8> = None;
        let mut bracket_depth: usize = 0;
        let mut saw_any = false;

        loop {
            let chunk = self
                .reader
                .fill_buf()
                .map_err(|e| format!("xml tag read error: {}", e))?;
            if chunk.is_empty() {
                return Ok(saw_any);
            }
            saw_any = true;

            let mut consumed = 0usize;
            let mut done = false;
            for &b in chunk {
                consumed += 1;
                if self.buf.starts_with(b"!--") {
                    if b == b'>' && self.buf.ends_with(b"--") {
                        done = true;
                        break;
                    }
                    self.buf.push(b);
                    continue;
                }
                if self.buf.starts_with(b"![CDATA[") {
                    if b == b'>' && self.buf.ends_with(b"]]") {
                        done = true;
                        break;
                    }
                    self.buf.push(b);
                    continue;
                }
                if self.buf.starts_with(b"?") {
                    if b == b'>' && self.buf.ends_with(b"?") {
                        done = true;
                        break;
                    }
                    self.buf.push(b);
                    continue;
                }
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                    self.buf.push(b);
                    continue;
                }
                match b {
                    b'"' | b'\'' => {
                        quote = Some(b);
                        self.buf.push(b);
                    }
                    b'[' if self.buf.starts_with(b"!") => {
                        bracket_depth += 1;
                        self.buf.push(b);
                    }
                    b']' if self.buf.starts_with(b"!") => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        self.buf.push(b);
                    }
                    b'>' if bracket_depth == 0 => {
                        done = true;
                        break;
                    }
                    _ => self.buf.push(b),
                }
            }
            self.reader.consume(consumed);
            if done {
                return Ok(true);
            }
        }
    }
}

fn strip_xml_ns(tag: &str) -> &str {
    tag.rsplit_once(':').map(|(_, l)| l).unwrap_or(tag)
}

fn attr_val<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn parse_tag_and_attrs(s: &str) -> (String, Vec<(String, String)>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name = s[..i].to_string();
    let mut attrs = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &s[k_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let raw = &s[v_start..i];
            if i < bytes.len() {
                i += 1;
            }
            unescape_xml(raw)
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            unescape_xml(&s[v_start..i])
        };
        if !key.is_empty() {
            attrs.push((key.to_string(), val));
        }
    }
    (name, attrs)
}

pub(crate) fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Some(ch) = u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Some(ch) = ent[1..].parse::<u32>().ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::solver;

    #[test]
    fn parse_repomd_extracts_primary_href_and_sha256() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="filelists">
    <checksum type="sha256">aaaa</checksum>
    <location href="repodata/aaaa-filelists.xml.zst"/>
  </data>
  <data type="primary">
    <checksum type="sha256">0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</checksum>
    <location href="repodata/0123-primary.xml.zst"/>
  </data>
</repomd>"#;
        let primary = parse_repomd_primary(xml).expect("primary entry");
        assert_eq!(primary.href, "repodata/0123-primary.xml.zst");
        assert_eq!(primary.checksum_type, "sha256");
        assert_eq!(
            primary.checksum,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn parse_primary_xml_resolves_provides_files_rich_deps_and_filters_arch() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>jq</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.7.1" rel="2.fc42"/>
    <checksum type="sha256" pkgid="YES">aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</checksum>
    <summary>Command-line JSON processor</summary>
    <size package="200000" installed="450000"/>
    <location href="Packages/j/jq-1.7.1-2.fc42.x86_64.rpm"/>
    <format>
      <rpm:license>MIT</rpm:license>
      <rpm:sourcerpm>jq-1.7.1-2.fc42.src.rpm</rpm:sourcerpm>
      <rpm:provides>
        <rpm:entry name="jq" flags="EQ" epoch="0" ver="1.7.1" rel="2.fc42"/>
        <rpm:entry name="libjq.so.1()(64bit)"/>
      </rpm:provides>
      <rpm:requires>
        <rpm:entry name="rpmlib(CompressedFileNames)" flags="LE" epoch="0" ver="3.0.4" rel="1"/>
        <rpm:entry name="libc.so.6(GLIBC_2.34)(64bit)"/>
        <rpm:entry name="(oniguruma &gt;= 6.9 or oniguruma-compat)"/>
        <rpm:entry name="(jq-doc if docs-meta)"/>
        <rpm:entry name="/usr/bin/sh"/>
      </rpm:requires>
    </format>
  </package>
  <package type="rpm">
    <name>jq</name>
    <arch>i686</arch>
    <version epoch="0" ver="1.7.1" rel="2.fc42"/>
    <checksum type="sha256">bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</checksum>
    <location href="Packages/j/jq-1.7.1-2.fc42.i686.rpm"/>
  </package>
  <package type="rpm">
    <name>glibc</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="2.41" rel="1.fc42"/>
    <checksum type="sha256">cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc</checksum>
    <location href="Packages/g/glibc-2.41-1.fc42.x86_64.rpm"/>
    <format>
      <rpm:provides>
        <rpm:entry name="libc.so.6(GLIBC_2.34)(64bit)"/>
      </rpm:provides>
    </format>
  </package>
  <package type="rpm">
    <name>oniguruma</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="6.9.9" rel="1.fc42"/>
    <checksum type="sha256">dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd</checksum>
    <location href="Packages/o/oniguruma-6.9.9-1.fc42.x86_64.rpm"/>
    <format>
      <rpm:provides>
        <rpm:entry name="oniguruma" flags="EQ" epoch="0" ver="6.9.9" rel="1.fc42"/>
      </rpm:provides>
    </format>
  </package>
  <package type="rpm">
    <name>bash</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="5.2.32" rel="1.fc42"/>
    <checksum type="sha256">eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee</checksum>
    <location href="Packages/b/bash-5.2.32-1.fc42.x86_64.rpm"/>
    <format>
      <file>/bin/sh</file>
    </format>
  </package>
</metadata>"#;

        let domain = AbiDomain {
            provider: "fedora".into(),
            release: "42".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = RegistryIndex::new(domain);
        parse_primary_xml_reader(
            Cursor::new(xml.as_bytes()),
            "https://example.org/fedora/42",
            "x86_64",
            10,
            &mut idx,
        )
        .unwrap();

        // i686 jq must have been skipped.
        assert_eq!(idx.packages["jq"].len(), 1);
        let jq = idx.get_latest("jq").unwrap();
        assert_eq!(jq.arch, "x86_64");
        assert_eq!(jq.source.as_deref(), Some("jq"));
        assert_eq!(jq.source_version.as_deref(), Some("1.7.1-2.fc42"));
        assert_eq!(
            jq.download_url,
            "https://example.org/fedora/42/Packages/j/jq-1.7.1-2.fc42.x86_64.rpm"
        );
        assert!(jq.depends.iter().all(|d| !d.starts_with("rpmlib(")));
        assert!(jq
            .depends
            .contains(&"oniguruma>=6.9|oniguruma-compat".to_string()));

        // Solving `jq` should pull in `glibc`, `oniguruma`, and `bash` (via usrmerged `/bin/sh` -> `/usr/bin/sh`).
        let graph = solver::resolve(&idx, &["jq".into()]).expect("fedora jq resolves");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["bash", "glibc", "jq", "oniguruma"]);
    }

    #[test]
    fn rpm_repo_plan_covers_fedora_and_opensuse_variants() {
        let f42 = AbiDomain {
            provider: "fedora".into(),
            release: "42".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = rpm_repo_plan(&f42).unwrap();
        assert_eq!(plan.len(), 2);
        assert!(plan[0].base_url.contains("/updates/42/Everything/x86_64"));
        assert!(plan[1]
            .base_url
            .contains("/releases/42/Everything/x86_64/os"));

        let tw_arm = AbiDomain {
            provider: "opensuse".into(),
            release: "tumbleweed".into(),
            arch: "aarch64".into(),
            repos: Default::default(),
        };
        let plan = rpm_repo_plan(&tw_arm).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0]
            .base_url
            .ends_with("/ports/aarch64/tumbleweed/repo/oss"));

        let leap = AbiDomain {
            provider: "opensuse".into(),
            release: "15.6".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = rpm_repo_plan(&leap).unwrap();
        assert_eq!(plan.len(), 4);
        assert!(plan
            .iter()
            .any(|r| r.base_url.ends_with("/distribution/leap/15.6/repo/oss")));
        assert!(plan
            .iter()
            .any(|r| r.base_url.ends_with("/update/leap/15.6/sle")));
    }

    #[test]
    fn rich_dep_translation_handles_boolean_operators() {
        assert_eq!(
            translate_rpm_rich_dep("(coreutils or coreutils-single)"),
            vec!["coreutils|coreutils-single"]
        );
        assert_eq!(
            translate_rpm_rich_dep("(foo >= 1.2 and bar)"),
            vec!["foo>=1.2", "bar"]
        );
        // Exact CNF distribution: `A or (B and C)` == `(A or B) and (A or C)`.
        assert_eq!(
            translate_rpm_rich_dep("(glibc-minimal or (glibc-langpack and tzdata))"),
            vec!["glibc-minimal|glibc-langpack", "glibc-minimal|tzdata"]
        );
        assert_eq!(
            translate_rpm_rich_dep("((a and b) or (c with d))"),
            vec!["a|c", "a|d", "b|c", "b|d"]
        );
        assert!(translate_rpm_rich_dep("(langpack-ko if glibc-all-langpacks)").is_empty());
        assert_eq!(
            translate_rpm_rich_dep("(foo if bar else baz)"),
            vec!["baz|foo"]
        );
        assert_eq!(translate_rpm_rich_dep("(foo unless bar)"), vec!["foo|bar"]);
        assert_eq!(
            translate_rpm_rich_conflict("(old-a or old-b < 2.0)"),
            vec!["old-a", "old-b<2.0"]
        );
        assert_eq!(
            translate_rpm_rich_conflict("(legacy >= 1.0)"),
            vec!["legacy>=1.0"]
        );
        assert!(translate_rpm_rich_conflict("(a and b)").is_empty());
    }

    #[test]
    fn xml_scanner_handles_quoted_gt_doctype_subset_rich_conflicts_and_obsoletes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE metadata [
  <!ENTITY unused "ignored">
]>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>app</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="2.0" rel="1.fc44"/>
    <summary note="a > b">Test > summary</summary>
    <location href="Packages/a/app-2.0-1.fc44.x86_64.rpm"/>
    <format>
      <rpm:requires>
        <rpm:entry name="(opt-a or (need-b >= 1.0 and need-c))"/>
      </rpm:requires>
      <rpm:conflicts>
        <rpm:entry name="(bad-x or bad-y < 2.0)"/>
      </rpm:conflicts>
      <rpm:obsoletes>
        <rpm:entry name="legacy-app" flags="LT" epoch="0" ver="2.0" rel="0"/>
        <rpm:entry name="app" flags="LT" epoch="0" ver="2.0" rel="0"/>
      </rpm:obsoletes>
    </format>
  </package>
  <package type="rpm">
    <name>need-b</name><arch>x86_64</arch><version epoch="0" ver="1.5" rel="1"/>
    <location href="Packages/n/need-b.rpm"/>
  </package>
  <package type="rpm">
    <name>need-c</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1"/>
    <location href="Packages/n/need-c.rpm"/>
  </package>
  <package type="rpm">
    <name>legacy-app</name><arch>x86_64</arch><version epoch="0" ver="1.0" rel="1"/>
    <location href="Packages/l/legacy-app.rpm"/>
  </package>
</metadata>"#;
        let domain = AbiDomain {
            provider: "fedora".into(),
            release: "44".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = RegistryIndex::new(domain);
        parse_primary_xml_reader(
            Cursor::new(xml.as_bytes()),
            "https://example.invalid/os",
            "x86_64",
            10,
            &mut idx,
        )
        .unwrap();

        let app = idx
            .get_latest("app")
            .expect("app parsed despite raw > in attr");
        assert_eq!(app.depends, vec!["opt-a|need-b>=1.0", "opt-a|need-c"]);
        assert_eq!(
            app.conflicts,
            vec!["bad-x", "bad-y<2.0", "legacy-app<2.0-0"]
        );
        // Because `opt-a` is absent, CNF distribution pulls BOTH `need-b` and `need-c`.
        let g = solver::resolve(&idx, &["app".into()]).unwrap();
        let names: Vec<&str> = g.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["app", "need-b", "need-c"]);
        // Obsoleted `legacy-app` cannot be co-installed with `app`.
        assert!(solver::resolve(&idx, &["app".into(), "legacy-app".into()]).is_err());
    }

    #[test]
    fn repo_digest_supports_sha256_and_sha512() {
        assert_eq!(
            RepoDigest::from_name("SHA256").unwrap().hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(RepoDigest::from_name("sha512")
            .unwrap()
            .hex(b"abc")
            .starts_with("ddaf35a193617aba"));
        assert!(RepoDigest::from_name("md5").is_none());
    }

    #[test]
    fn xz_primary_xml_is_streamed_from_disk() {
        let xml = r#"<metadata><package type="rpm"><name>xzpkg</name><arch>noarch</arch>
<version epoch="0" ver="1.0" rel="1"/><location href="Packages/x/xzpkg-1.0-1.noarch.rpm"/>
</package></metadata>"#;
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(xml.as_bytes()), &mut xz).unwrap();
        let path = std::env::temp_dir().join(format!(
            "graft-rpm-xz-{}-primary.xml.xz",
            std::process::id()
        ));
        fs::write(&path, &xz).unwrap();
        let domain = AbiDomain {
            provider: "opensuse".into(),
            release: "tumbleweed".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = RegistryIndex::new(domain);
        parse_primary_xml_file(&path, "https://example.org/oss", "x86_64", 10, &mut idx).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(idx.get_latest("xzpkg").unwrap().version, "1.0-1");
    }

    #[test]
    fn fedora_plan_falls_back_to_the_archive_mirror() {
        let f = AbiDomain {
            provider: "fedora".into(),
            release: "40".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = rpm_repo_plan(&f).unwrap();
        for repo in &plan {
            let fb = repo
                .fallback
                .as_deref()
                .expect("stable releases have an archive fallback");
            assert!(
                fb.base_url.starts_with(FEDORA_ARCHIVE_MIRROR)
                    || std::env::var("GRAFT_FEDORA_ARCHIVE_MIRROR").is_ok()
            );
            assert!(fb.immutable, "archived releases are frozen");
            assert_ne!(fb.cache_file_tag, repo.cache_file_tag);
        }
    }

    #[test]
    fn opensuse_tumbleweed_snapshots_and_leap_archive_fallback() {
        let snap_x64 = AbiDomain {
            provider: "opensuse".into(),
            release: "tumbleweed@20261130".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let plan = rpm_repo_plan(&snap_x64).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(
            plan[0]
                .base_url
                .ends_with("/history/20261130/tumbleweed/repo/oss"),
            "{}",
            plan[0].base_url
        );
        assert!(plan[0].immutable, "pinned snapshots must be immutable");

        let snap_arm = AbiDomain {
            provider: "opensuse".into(),
            release: "tumbleweed@20261130".into(),
            arch: "aarch64".into(),
            repos: Default::default(),
        };
        let plan_arm = rpm_repo_plan(&snap_arm).unwrap();
        assert!(plan_arm[0]
            .base_url
            .ends_with("/ports/aarch64/history/20261130/tumbleweed/repo/oss"));
        assert!(plan_arm[0].immutable);

        let bad_snap = AbiDomain {
            provider: "opensuse".into(),
            release: "tumbleweed@../etc".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        assert!(rpm_repo_plan(&bad_snap).is_err());

        let leap = AbiDomain {
            provider: "opensuse".into(),
            release: "15.5".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let leap_plan = rpm_repo_plan(&leap).unwrap();
        assert!(!leap_plan.is_empty());
        for repo in &leap_plan {
            let fb = repo
                .fallback
                .as_deref()
                .expect("Leap repos have a discontinued archive fallback");
            assert!(
                fb.base_url.starts_with(OPENSUSE_ARCHIVE_MIRROR)
                    || std::env::var("GRAFT_OPENSUSE_ARCHIVE_MIRROR").is_ok()
            );
            assert!(fb.immutable);
            assert_ne!(fb.cache_file_tag, repo.cache_file_tag);
        }
    }

    fn build_rpm_header(entries: &[(u32, u32, &[u8], u32)]) -> Vec<u8> {
        let mut store = Vec::new();
        let mut idx = Vec::new();
        for &(tag, dtype, bytes, count) in entries {
            // Align INT32 entries to 4 bytes as RPM requires.
            if dtype == RPM_INT32_TYPE {
                while store.len() % 4 != 0 {
                    store.push(0);
                }
            }
            let offset = store.len() as u32;
            store.extend_from_slice(bytes);
            idx.extend_from_slice(&tag.to_be_bytes());
            idx.extend_from_slice(&dtype.to_be_bytes());
            idx.extend_from_slice(&offset.to_be_bytes());
            idx.extend_from_slice(&count.to_be_bytes());
        }
        let mut hdr = Vec::with_capacity(16 + idx.len() + store.len());
        hdr.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        hdr.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&(store.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&idx);
        hdr.extend_from_slice(&store);
        hdr
    }

    fn assemble_rpm(sig_hdr: &[u8], main_hdr: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        rpm.extend_from_slice(sig_hdr);
        let sig_body_len = sig_hdr.len() - 16;
        let pad = (8 - (sig_body_len % 8)) % 8;
        rpm.extend(std::iter::repeat_n(0u8, pad));
        rpm.extend_from_slice(main_hdr);
        rpm.extend_from_slice(payload);
        rpm
    }

    #[test]
    fn rpm_package_openpgp_signature_and_payload_digest_verification() {
        use std::os::unix::fs::PermissionsExt;

        let gpg = crate::runtime::find_host_binary("gpg");
        let gpgv = crate::runtime::find_host_binary("gpgv");
        if !(gpg.is_absolute() && gpg.exists() && gpgv.is_absolute() && gpgv.exists()) {
            eprintln!("skipping: gpg/gpgv not installed");
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "graft-rpm-sig-{}-{}",
            std::process::id(),
            &crate::store::sha256_hex(b"rpm-sig-test")[..8]
        ));
        let _ = fs::remove_dir_all(&dir);
        let gnupg = dir.join("gnupg");
        let cache = dir.join("cache");
        let key_dir = dir.join("keydir");
        fs::create_dir_all(&gnupg).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&key_dir).unwrap();
        fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700)).unwrap();

        let status = std::process::Command::new(&gpg)
            .env("GNUPGHOME", &gnupg)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Graft Test <test@graft.invalid>",
                "rsa2048",
                "sign",
                "never",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        if !status.success() {
            eprintln!("skipping: gpg key generation unavailable in this environment");
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let pub_asc = dir.join("pub.asc");
        let exp = std::process::Command::new(&gpg)
            .env("GNUPGHOME", &gnupg)
            .args(["--batch", "--armor", "--export", "--output"])
            .arg(&pub_asc)
            .status()
            .unwrap();
        assert!(exp.success());
        fs::copy(&pub_asc, key_dir.join("fedora.asc")).unwrap();

        let sign_bytes = |data: &[u8], tag: &str| -> Vec<u8> {
            let in_p = dir.join(format!("in-{}.bin", tag));
            let sig_p = dir.join(format!("out-{}.sig", tag));
            fs::write(&in_p, data).unwrap();
            let st = std::process::Command::new(&gpg)
                .env("GNUPGHOME", &gnupg)
                .args([
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--detach-sign",
                    "--output",
                ])
                .arg(&sig_p)
                .arg(&in_p)
                .status()
                .unwrap();
            assert!(st.success());
            fs::read(&sig_p).unwrap()
        };

        let payload = b"synthetic compressed cpio payload bytes";
        let payload_sha256 = format!("{}\0", hex::encode(Sha256::digest(payload)));
        let payload_sha512 = format!("{}\0", hex::encode(Sha512::digest(payload)));

        // 1. Valid RPM with RSAHEADER + SHA-256 PAYLOADDIGEST (both file keyring and directory keyring).
        let main_sha256 = build_rpm_header(&[
            (
                RPMTAG_PAYLOADDIGEST,
                RPM_STRING_ARRAY_TYPE,
                payload_sha256.as_bytes(),
                1,
            ),
            (
                RPMTAG_PAYLOADDIGESTALGO,
                RPM_INT32_TYPE,
                &8u32.to_be_bytes(),
                1,
            ),
        ]);
        let sig_bytes = sign_bytes(&main_sha256, "sha256");
        let sig_hdr = build_rpm_header(&[(
            RPMSIGTAG_RSA,
            RPM_BIN_TYPE,
            &sig_bytes,
            sig_bytes.len() as u32,
        )]);
        let rpm_ok = dir.join("ok-sha256.rpm");
        fs::write(&rpm_ok, assemble_rpm(&sig_hdr, &main_sha256, payload)).unwrap();
        verify_rpm_file_with_keyring(&rpm_ok, &pub_asc, &cache).expect("valid sha256 RPM");
        verify_rpm_file_with_keyring(&rpm_ok, &key_dir, &cache)
            .expect("valid sha256 RPM with directory keyring");

        // 2. Valid RPM with RSAHEADER + SHA-512 PAYLOADDIGEST.
        let main_sha512 = build_rpm_header(&[
            (
                RPMTAG_PAYLOADDIGEST,
                RPM_STRING_ARRAY_TYPE,
                payload_sha512.as_bytes(),
                1,
            ),
            (
                RPMTAG_PAYLOADDIGESTALGO,
                RPM_INT32_TYPE,
                &10u32.to_be_bytes(),
                1,
            ),
        ]);
        let sig_512 = sign_bytes(&main_sha512, "sha512");
        let sig_hdr_512 =
            build_rpm_header(&[(RPMSIGTAG_RSA, RPM_BIN_TYPE, &sig_512, sig_512.len() as u32)]);
        let rpm_512 = dir.join("ok-sha512.rpm");
        fs::write(&rpm_512, assemble_rpm(&sig_hdr_512, &main_sha512, payload)).unwrap();
        verify_rpm_file_with_keyring(&rpm_512, &pub_asc, &cache).expect("valid sha512 RPM");

        // 3. Swapped payload under validly signed header MUST fail PAYLOADDIGEST check!
        let rpm_bad_payload = dir.join("bad-payload.rpm");
        fs::write(
            &rpm_bad_payload,
            assemble_rpm(&sig_hdr, &main_sha256, b"attacker swapped payload"),
        )
        .unwrap();
        let err = verify_rpm_file_with_keyring(&rpm_bad_payload, &pub_asc, &cache).unwrap_err();
        assert!(err.contains("PAYLOADDIGEST mismatch"), "{}", err);

        // 4. Tampered main header MUST fail OpenPGP signature verification!
        let mut tampered_main = main_sha256.clone();
        *tampered_main.last_mut().unwrap() ^= 0x01;
        let rpm_bad_hdr = dir.join("bad-hdr.rpm");
        fs::write(
            &rpm_bad_hdr,
            assemble_rpm(&sig_hdr, &tampered_main, payload),
        )
        .unwrap();
        let err = verify_rpm_file_with_keyring(&rpm_bad_hdr, &pub_asc, &cache).unwrap_err();
        assert!(err.contains("signature verification FAILED"), "{}", err);

        // 5. Signed header without PAYLOADDIGEST MUST be rejected!
        let main_no_digest = build_rpm_header(&[]);
        let sig_no_digest = sign_bytes(&main_no_digest, "nodigest");
        let sig_hdr_nd = build_rpm_header(&[(
            RPMSIGTAG_RSA,
            RPM_BIN_TYPE,
            &sig_no_digest,
            sig_no_digest.len() as u32,
        )]);
        let rpm_no_digest = dir.join("no-digest.rpm");
        fs::write(
            &rpm_no_digest,
            assemble_rpm(&sig_hdr_nd, &main_no_digest, payload),
        )
        .unwrap();
        let err = verify_rpm_file_with_keyring(&rpm_no_digest, &pub_asc, &cache).unwrap_err();
        assert!(err.contains("missing PAYLOADDIGEST"), "{}", err);

        // 6. Unsigned RPM MUST be rejected!
        let empty_sig = build_rpm_header(&[]);
        let rpm_unsigned = dir.join("unsigned.rpm");
        fs::write(
            &rpm_unsigned,
            assemble_rpm(&empty_sig, &main_sha256, payload),
        )
        .unwrap();
        let err = verify_rpm_file_with_keyring(&rpm_unsigned, &pub_asc, &cache).unwrap_err();
        assert!(err.contains("no OpenPGP signature"), "{}", err);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_rpm_file_caps_maps_paths_from_main_header() {
        let dirnames = b"/usr/bin/\0/usr/sbin/\0";
        let basenames = b"ping\0normal\0arping\0";
        let dirindexes = [0u32, 0u32, 1u32]
            .iter()
            .flat_map(|v| v.to_be_bytes())
            .collect::<Vec<_>>();
        let filecaps = b"cap_net_raw=p\0\0cap_net_raw+ep\0";

        let main_hdr = build_rpm_header(&[
            (RPMTAG_DIRINDEXES, RPM_INT32_TYPE, &dirindexes, 3),
            (RPMTAG_BASENAMES, RPM_STRING_ARRAY_TYPE, basenames, 3),
            (RPMTAG_DIRNAMES, RPM_STRING_ARRAY_TYPE, dirnames, 2),
            (RPMTAG_FILECAPS, RPM_STRING_ARRAY_TYPE, filecaps, 3),
        ]);
        let caps = extract_rpm_file_caps(&main_hdr);
        assert_eq!(caps.len(), 2);
        assert_eq!(
            caps.get("usr/bin/ping").map(String::as_str),
            Some("cap_net_raw=p")
        );
        assert_eq!(
            caps.get("usr/sbin/arping").map(String::as_str),
            Some("cap_net_raw+ep")
        );
    }
}
