//! RPM-MD (`repomd.xml` + `primary.xml.{zst,gz,xz}`) registry provider for **Fedora** and **openSUSE**.

use crate::lang::types::AbiDomain;
use crate::registry::debian::{
    require_signatures, verify_release_signature, warn_unverified_once, SignaturePolicy,
};
use crate::registry::{
    cache_is_fresh, http_get_bytes, write_cache_atomic, PackageMeta, RegistryIndex,
};
use flate2::bufread::GzDecoder;
use ruzstd::StreamingDecoder;
use sha2::{Digest, Sha256, Sha512};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

const FEDORA_MIRROR: &str = "https://dl.fedoraproject.org/pub/fedora/linux";
/// End-of-life Fedora releases move here (frozen, so cached indices never expire).
const FEDORA_ARCHIVE_MIRROR: &str = "https://archives.fedoraproject.org/pub/archive/fedora/linux";
const OPENSUSE_MIRROR: &str = "https://download.opensuse.org";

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
    /// The distribution does not sign its repository metadata (Fedora signs packages only),
    /// so integrity of the index relies on TLS.
    UpstreamUnsigned { distro: &'static str },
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
            let sig = RpmSignature::UpstreamUnsigned { distro: "Fedora" };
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
                        &sig,
                    )));
                    plan.push(main);
                }
            }
        }
        "opensuse" => {
            let mirror = env_mirror("GRAFT_OPENSUSE_MIRROR", OPENSUSE_MIRROR);
            let sig = RpmSignature::Detached(SignaturePolicy::Archive {
                keyring: std::env::var("GRAFT_OPENSUSE_KEYRING")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from),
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

            if rel_lower == "tumbleweed" || rel_lower == "latest" {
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
                plan.push(repo(
                    format!("opensuse-leap-{}-update-oss", ver),
                    format!("{}/update/leap/{}/oss", mirror, ver),
                    format!("opensuse-leap-{}-update-oss-{}", safe_ver, arch),
                    12,
                    true,
                    false,
                    &sig,
                ));
                if ver.starts_with("15.") {
                    plan.push(repo(
                        format!("opensuse-leap-{}-update-sle", ver),
                        format!("{}/update/leap/{}/sle", mirror, ver),
                        format!("opensuse-leap-{}-update-sle-{}", safe_ver, arch),
                        12,
                        true,
                        false,
                        &sig,
                    ));
                    plan.push(repo(
                        format!("opensuse-leap-{}-update-backports", ver),
                        format!("{}/update/leap/{}/backports", mirror, ver),
                        format!("opensuse-leap-{}-update-backports-{}", safe_ver, arch),
                        11,
                        true,
                        false,
                        &sig,
                    ));
                }
                plan.push(repo(
                    format!("opensuse-leap-{}-oss", ver),
                    format!("{}/distribution/leap/{}/repo/oss", mirror, ver),
                    format!("opensuse-leap-{}-oss-{}", safe_ver, arch),
                    10,
                    false,
                    true,
                    &sig,
                ));
            } else {
                return Err(format!(
                    "unknown openSUSE release '{}' (use \"tumbleweed\", \"slowroll\", or a Leap version like \"15.6\" / \"16.0\")",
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
        RpmSignature::UpstreamUnsigned { distro } => {
            let msg = format!(
                "{} does not sign repomd.xml (only packages): the {} index is trusted on TLS only",
                distro, repo.name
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
    let mut scanner = XmlScanner::new(Cursor::new(xml.as_bytes()));
    let mut in_primary = false;
    let mut in_checksum = false;
    let mut href = String::new();
    let mut checksum_type = String::new();
    let mut checksum = String::new();

    while let Some(ev) = scanner.next_event().ok().flatten() {
        match ev {
            XmlEvent::Start { name, attrs, empty } => {
                let local = strip_xml_ns(&name);
                if local == "data" && attr_val(&attrs, "type") == Some("primary") {
                    in_primary = !empty;
                } else if in_primary {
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
                } else if local == "data" && in_primary {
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
                                    if !ename.starts_with('(') {
                                        let spec = format_rpm_entry(ename, flags, epoch, ver, rel);
                                        if !spec.is_empty() {
                                            conflicts.push(spec);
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
                    "provides" | "requires" | "conflicts" | "recommends" => {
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
                                conflicts: std::mem::take(&mut conflicts),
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
/// `(foo >= 1.0 and bar)`, `(a if b)`, `(a if b else c)`, `(a unless b)`, `(a with b)`
/// into Graft solver dependency specs (each entry is a conjunction term; alternatives are `|`).
pub fn translate_rpm_rich_dep(raw: &str) -> Vec<String> {
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return Vec::new();
    }

    // Handle top-level `if` / `unless` first (lowest precedence in RPM rich deps).
    if let Some((lhs, rhs)) = split_top_level_kw(s, "if") {
        // `(A if B else C)`: if B isn't selected, C is required; emit `C|A` so either satisfies.
        if let Some((_cond, else_branch)) = split_top_level_kw(rhs, "else") {
            let left_alts = flatten_or_branch(lhs);
            let else_alts = flatten_or_branch(else_branch);
            let mut combined = else_alts;
            for a in left_alts {
                if !combined.contains(&a) {
                    combined.push(a);
                }
            }
            return if combined.is_empty() {
                Vec::new()
            } else {
                vec![combined.join("|")]
            };
        }
        // `(A if B)` without `else` is a conditional enhancement (only triggered when B is present).
        return Vec::new();
    }

    if let Some((lhs, rhs)) = split_top_level_kw(s, "unless") {
        // `(A unless B)` (or `else C`): satisfied by A or B.
        let rhs_clean = split_top_level_kw(rhs, "else")
            .map(|(cond, _)| cond)
            .unwrap_or(rhs);
        let mut alts = flatten_or_branch(lhs);
        for b in flatten_or_branch(rhs_clean) {
            if !alts.contains(&b) {
                alts.push(b);
            }
        }
        return if alts.is_empty() {
            Vec::new()
        } else {
            vec![alts.join("|")]
        };
    }

    // Top-level `and` / `with` splits into separate conjunctive requirements.
    if let Some((lhs, rhs)) = split_top_level_kw(s, "and").or_else(|| split_top_level_kw(s, "with"))
    {
        let mut out = translate_rpm_rich_dep(lhs);
        out.extend(translate_rpm_rich_dep(rhs));
        return out;
    }

    // Top-level `without`: require LHS (cannot express negative rich dep directly as a requirement).
    if let Some((lhs, _rhs)) = split_top_level_kw(s, "without") {
        return translate_rpm_rich_dep(lhs);
    }

    // Top-level `or`: join alternatives with `|`.
    if split_top_level_kw(s, "or").is_some() {
        let alts = flatten_or_branch(s);
        return if alts.is_empty() {
            Vec::new()
        } else {
            vec![alts.join("|")]
        };
    }

    // Single atomic spec inside parens (e.g. `bash >= 5.0`).
    let atom = normalize_rpm_rich_atom(s);
    if atom.is_empty() || is_ignored_rpm_require(&atom) {
        Vec::new()
    } else {
        vec![atom]
    }
}

fn flatten_or_branch(expr: &str) -> Vec<String> {
    let s = strip_outer_parens(expr.trim());
    if let Some((lhs, rhs)) = split_top_level_kw(s, "or") {
        let mut out = flatten_or_branch(lhs);
        for item in flatten_or_branch(rhs) {
            if !out.contains(&item) {
                out.push(item);
            }
        }
        return out;
    }
    if let Some((lhs, _rhs)) =
        split_top_level_kw(s, "and").or_else(|| split_top_level_kw(s, "with"))
    {
        // Best-effort approximation inside an OR branch: take the primary LHS term.
        return flatten_or_branch(lhs);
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

            // Read tag body up to `>`.
            self.pending_tag = false;
            self.buf.clear();
            let n = self
                .reader
                .read_until(b'>', &mut self.buf)
                .map_err(|e| format!("xml tag read error: {}", e))?;
            if n == 0 {
                return Ok(None);
            }
            if self.buf.last() == Some(&b'>') {
                self.buf.pop();
            }

            // Handle comments `<!-- ... -->` spanning `>` characters.
            if self.buf.starts_with(b"!--") {
                while !self.buf.ends_with(b"--") {
                    self.buf.push(b'>');
                    let more = self
                        .reader
                        .read_until(b'>', &mut self.buf)
                        .map_err(|e| format!("xml comment read error: {}", e))?;
                    if more == 0 {
                        return Ok(None);
                    }
                    if self.buf.last() == Some(&b'>') {
                        self.buf.pop();
                    }
                }
                continue;
            }
            // Handle CDATA `<![CDATA[...]]>`
            if self.buf.starts_with(b"![CDATA[") {
                while !self.buf.ends_with(b"]]") {
                    self.buf.push(b'>');
                    let more = self
                        .reader
                        .read_until(b'>', &mut self.buf)
                        .map_err(|e| format!("xml cdata read error: {}", e))?;
                    if more == 0 {
                        return Ok(None);
                    }
                    if self.buf.last() == Some(&b'>') {
                        self.buf.pop();
                    }
                }
                let inner = &self.buf[8..self.buf.len().saturating_sub(2)];
                return Ok(Some(XmlEvent::Text(
                    String::from_utf8_lossy(inner).into_owned(),
                )));
            }
            // Skip XML declarations `<?...?>` and DOCTYPE `<!...>`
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
        assert!(translate_rpm_rich_dep("(langpack-ko if glibc-all-langpacks)").is_empty());
        assert_eq!(
            translate_rpm_rich_dep("(foo if bar else baz)"),
            vec!["baz|foo"]
        );
        assert_eq!(translate_rpm_rich_dep("(foo unless bar)"), vec!["foo|bar"]);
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
}
