//! Void Linux XBPS (`<arch>-repodata` -> `index.plist`) registry provider.

use crate::lang::types::AbiDomain;
use crate::registry::rpm::unescape_xml;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use flate2::read::GzDecoder;
use ruzstd::StreamingDecoder;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tar::Archive;

const VOID_MIRROR: &str = "https://repo-default.voidlinux.org";

fn default_void_mirror() -> String {
    std::env::var("GRAFT_VOID_MIRROR")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| VOID_MIRROR.to_string())
}

/// Void Linux's package signing key (RSA-4096, `signature-by: Void Linux`), exactly as every
/// official `<arch>-repodata` publishes it in `index-meta.plist` (x86_64, musl, aarch64 and
/// nonfree share it). It is pinned here because the repodata itself is not signed, so a key
/// read from a mirror would prove nothing. Override with `GRAFT_VOID_PUBKEY` (PEM file).
const VOID_SIGNING_KEY_PEM: &str = "\
-----BEGIN PUBLIC KEY-----\n\
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAvrSzBZMvgvOCI3AXbOja\n\
2rKRkJSTM3c/EjTIgCgDXgum93BPCtY8McFVoCU4OiXHGfTmq39BVNpLvLHL9Kk1\n\
p278SBhXVOtbB2EVmDKnvfIDETldLGze7rZNRJdtuN2mZ/TVrUB9S0yQc+Iuf4hv\n\
3+D97VIdTJHA7ASr0428ppEGJGwSShY2XJm9D5I0EuGRWc14MEG7dIKJiYiM0nE4\n\
tYo2/vH4IFTHdnVA3gYiZyDnbuCAR/8ESfUTU13SNCOdbudf3D5Bcy+UiMDJI3Ye\n\
4MFKBrT9ZhZ+GsXBZY482lqiZi6CL5ptc9IQFf8/eKZa8jatkiVFVgrKeNRjOTxN\n\
fWSu2nkxGNX+bhXYthiGWmJEY8cCAPyFN+Lv5RetK256gdcb2skmEqefv2zPC+wV\n\
WBbdH5bD4bZjn0N6Zl81rv5RzDvnvf+vD14aFUbZ8QFqu75PbL4w6mYM4ldM/g0R\n\
6NXE8Az9Bwx2tDfYeKuutw1EpPm2YvFyTUb1coyAuTGRyAap1UTHvg9lhPIJmhFQ\n\
J5kCg1qD7A31Wl0Rlne6hgGo0ZZNJ5cJM/v/zSTKJcuFgwo7H0hOGil6Dfo89B4j\n\
G96ACyPS+DVKPFXRYwj/AkbHpaQ2f1FMAoSpBquDqHh3ukk71KX6j19t0iF8DQLr\n\
vtFSSdIjDA02lweV9NaQpWsCAwEAAQ==\n\
-----END PUBLIC KEY-----\n";

/// Per-repository verification policy registered when loading Void indices so package downloads
/// know whether an overlay repository pins a PEM key, is explicitly unsigned, or is an official
/// mirror (possibly advertising a rotated signing key in `index-meta.plist`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum VoidRepoPolicy {
    Official {
        advertised_key_sha256: Option<String>,
    },
    OverlayKey {
        repo: String,
        key: PathBuf,
    },
    OverlayUnsigned {
        repo: String,
    },
}

static VOID_REPO_POLICIES: Mutex<BTreeMap<String, VoidRepoPolicy>> = Mutex::new(BTreeMap::new());
static WARNED_UNSIGNED_VOID_REPOS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn register_repo_policy(base_url: &str, policy: VoidRepoPolicy) {
    let key = base_url.trim_end_matches('/').to_string();
    VOID_REPO_POLICIES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(key, policy);
}

/// Registers verification policies for every repository of a Void `domain` without touching the
/// network, keeping any richer policy already registered by an index load.
///
/// Called when a registry import is evaluated, so replaying a lockfile (which never loads the
/// index) still verifies overlay packages against their configured `key` instead of treating
/// them as unsigned.
pub fn register_domain_policies(domain: &AbiDomain) {
    let Ok(plan) = void_repo_plan(domain) else {
        return;
    };
    let mut map = VOID_REPO_POLICIES.lock().unwrap_or_else(|p| p.into_inner());
    for repo in plan {
        let policy = static_repo_policy(&repo);
        map.entry(repo.base_url.trim_end_matches('/').to_string())
            .or_insert(policy);
    }
}

/// The policy for `repo` derived from its configuration alone (no `index-meta.plist` key info).
fn static_repo_policy(repo: &VoidRepo) -> VoidRepoPolicy {
    if repo.is_official {
        VoidRepoPolicy::Official {
            advertised_key_sha256: None,
        }
    } else if let Some(key) = repo.key.clone() {
        VoidRepoPolicy::OverlayKey {
            repo: repo.name.clone(),
            key,
        }
    } else {
        VoidRepoPolicy::OverlayUnsigned {
            repo: repo.name.clone(),
        }
    }
}

fn lookup_repo_policy(download_url: &str) -> Option<VoidRepoPolicy> {
    let map = VOID_REPO_POLICIES.lock().unwrap_or_else(|p| p.into_inner());
    // Longest base_url prefix wins (e.g. `/current/nonfree` over `/current`).
    map.iter()
        .filter(|(base, _)| {
            download_url.starts_with(base.as_str())
                && download_url.as_bytes().get(base.len()) == Some(&b'/')
        })
        .max_by_key(|(base, _)| base.len())
        .map(|(_, p)| p.clone())
}

fn warn_unsigned_overlay_once(repo_name: &str) {
    let mut warned = WARNED_UNSIGNED_VOID_REPOS
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if warned.insert(repo_name.to_string()) {
        eprintln!(
            "  [warn] Void overlay repo '{}' has no `key` configured; packages are verified by repodata SHA-256 over TLS only",
            repo_name
        );
    }
}

fn pinned_void_key_sha256() -> String {
    crate::store::sha256_hex(VOID_SIGNING_KEY_PEM.as_bytes())
}

fn format_void_sig_error(
    base_err: &str,
    download_url: &str,
    using_pinned_key: bool,
    advertised_key_sha256: Option<&str>,
) -> String {
    if using_pinned_key {
        let pinned = pinned_void_key_sha256();
        if let Some(adv) = advertised_key_sha256 {
            if !adv.eq_ignore_ascii_case(&pinned) {
                return format!(
                    "Void signing key changed (repo advertises sha256 {}, graft pins {}); \
                     update graft or set GRAFT_VOID_PUBKEY (while verifying {})",
                    &adv[..12.min(adv.len())],
                    &pinned[..12],
                    download_url
                );
            }
        }
    }
    format!("{} for {}", base_err, download_url)
}

/// Verifies a Void `.xbps` package against its detached `<file>.sig2` (RSA PKCS#1 v1.5 over
/// SHA-256, as `xbps-install` checks it) using the host's `openssl`.
///
/// - Packages from the configured Void mirror are verified against `GRAFT_VOID_PUBKEY` or the
///   pinned Void signing key (degrading to a warning if `openssl` is missing unless
///   `GRAFT_REQUIRE_SIGNATURES=1`).
/// - Packages from an overlay repo with `key` MUST verify against that PEM public key (erroring if
///   `openssl`, `.sig2`, or a valid signature is missing).
/// - Packages from an overlay repo without `key` warn once (TLS-only), or error under
///   `GRAFT_REQUIRE_SIGNATURES=1`.
pub fn verify_package_signature(download_url: &str, pkg_path: &Path) -> Result<(), String> {
    let mirror = default_void_mirror();
    let policy = match lookup_repo_policy(download_url) {
        Some(p) => p,
        None if download_url.starts_with(&format!("{}/", mirror)) => VoidRepoPolicy::Official {
            advertised_key_sha256: None,
        },
        None => {
            if crate::registry::debian::require_signatures() {
                return Err(format!(
                    "Void package {} comes from an unsigned overlay repo (GRAFT_REQUIRE_SIGNATURES=1)",
                    download_url
                ));
            }
            return Ok(());
        }
    };

    match policy {
        VoidRepoPolicy::OverlayUnsigned { repo } => {
            if crate::registry::debian::require_signatures() {
                return Err(format!(
                    "Void overlay repo '{}' has no `key` configured (GRAFT_REQUIRE_SIGNATURES=1)",
                    repo
                ));
            }
            warn_unsigned_overlay_once(&repo);
            Ok(())
        }
        VoidRepoPolicy::OverlayKey { repo, key } => {
            let openssl = crate::runtime::find_host_binary("openssl");
            if !(openssl.is_absolute() && openssl.exists()) {
                return Err(format!(
                    "Void overlay repo '{}' sets `key` but `openssl` was not found on the host",
                    repo
                ));
            }
            let sig_url = format!("{}.sig2", download_url);
            let sig = http_get_bytes(&sig_url).map_err(|e| {
                format!(
                    "Void overlay repo '{}' sets `key` but package signature {} is missing ({})",
                    repo, sig_url, e
                )
            })?;
            let key_pem = fs::read(&key).map_err(|e| {
                format!(
                    "failed reading Void overlay repo '{}' key {}: {}",
                    repo,
                    key.display(),
                    e
                )
            })?;
            verify_rsa_sha256_signature(&openssl, &key_pem, &sig, pkg_path)
                .map_err(|e| format!("{} for overlay repo '{}' ({})", e, repo, download_url))
        }
        VoidRepoPolicy::Official {
            advertised_key_sha256,
        } => {
            let openssl = crate::runtime::find_host_binary("openssl");
            if !(openssl.is_absolute() && openssl.exists()) {
                let msg =
                    "Void package signatures NOT verified (`openssl` not found on the host); \
                           packages are checked against repodata SHA-256 over TLS only";
                if crate::registry::debian::require_signatures() {
                    return Err(format!("{} (GRAFT_REQUIRE_SIGNATURES=1)", msg));
                }
                crate::registry::debian::warn_unverified_once("void-openssl", msg);
                return Ok(());
            }
            let sig_url = format!("{}.sig2", download_url);
            let sig = http_get_bytes(&sig_url)
                .map_err(|e| format!("missing Void package signature {}: {}", sig_url, e))?;
            let (key_pem, using_pinned) = match std::env::var("GRAFT_VOID_PUBKEY") {
                Ok(path) if !path.trim().is_empty() => (
                    fs::read(path.trim()).map_err(|e| {
                        format!("failed reading GRAFT_VOID_PUBKEY {}: {}", path.trim(), e)
                    })?,
                    false,
                ),
                _ => (VOID_SIGNING_KEY_PEM.as_bytes().to_vec(), true),
            };
            verify_rsa_sha256_signature(&openssl, &key_pem, &sig, pkg_path).map_err(|e| {
                format_void_sig_error(
                    &e,
                    download_url,
                    using_pinned,
                    advertised_key_sha256.as_deref(),
                )
            })
        }
    }
}

/// `openssl dgst -sha256 -verify <key> -signature <sig> <file>`.
fn verify_rsa_sha256_signature(
    openssl: &Path,
    key_pem: &[u8],
    sig: &[u8],
    file: &Path,
) -> Result<(), String> {
    let tag = format!(
        "{}-{}",
        std::process::id(),
        &crate::store::sha256_hex(sig)[..12]
    );
    let key_path = file.with_extension(format!("pubkey-{}.pem", tag));
    let sig_path = file.with_extension(format!("sig2-{}", tag));
    let result = (|| {
        fs::write(&key_path, key_pem)
            .map_err(|e| format!("write {}: {}", key_path.display(), e))?;
        fs::write(&sig_path, sig).map_err(|e| format!("write {}: {}", sig_path.display(), e))?;
        let status = std::process::Command::new(openssl)
            .args(["dgst", "-sha256", "-verify"])
            .arg(&key_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("failed running openssl: {}", e))?;
        if status.success() {
            Ok(())
        } else {
            Err("Void package RSA signature verification FAILED".to_string())
        }
    })();
    let _ = fs::remove_file(&key_path);
    let _ = fs::remove_file(&sig_path);
    result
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
    /// Optional PEM public key path for overlay `repos` (verified against `<pkg>.xbps.sig2`).
    pub key: Option<PathBuf>,
    /// True for official Void mirror repositories (`current` / `nonfree`).
    pub is_official: bool,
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
            key: r.key.as_ref().map(PathBuf::from),
            is_official: false,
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
        key: None,
        is_official: true,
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
        key: None,
        is_official: true,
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

    let fetched: Vec<Option<(VoidRepo, String, Option<String>)>> = std::thread::scope(|s| {
        let handles: Vec<_> = plan
            .iter()
            .map(|repo| {
                s.spawn(
                    move || -> Result<Option<(VoidRepo, String, Option<String>)>, String> {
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
                                    // Best effort: a failed cache write only costs a re-fetch next time.
                                    let _ = crate::registry::write_cache_atomic(&cache_file, &buf);
                                    buf
                                }
                                Err(e) if repo.optional => {
                                    eprintln!("  [skip] optional void repo {} ({})", repo.name, e);
                                    return Ok(None);
                                }
                                Err(e) => return Err(format!("void repo '{}': {}", repo.name, e)),
                            }
                        };

                        let (plist_xml, meta_xml) = extract_repodata_plists(&bytes)?;
                        Ok(Some((repo.clone(), plist_xml, meta_xml)))
                    },
                )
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

    let pinned_sha = pinned_void_key_sha256();
    let pubkey_overridden = std::env::var("GRAFT_VOID_PUBKEY")
        .ok()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    for (repo, plist_xml, meta_xml) in fetched.into_iter().flatten() {
        let policy = if repo.is_official {
            let advertised_key_sha256 = meta_xml
                .as_deref()
                .and_then(parse_index_meta_pubkey)
                .map(|pem| crate::store::sha256_hex(&pem));
            if !pubkey_overridden {
                if let Some(ref adv) = advertised_key_sha256 {
                    if !adv.eq_ignore_ascii_case(&pinned_sha) {
                        eprintln!(
                            "  [warn] Void repo '{}' advertises signing key sha256 {} (graft pins {}); \
                             if verification fails, update graft or set GRAFT_VOID_PUBKEY",
                            repo.name,
                            &adv[..12],
                            &pinned_sha[..12]
                        );
                    }
                }
            }
            VoidRepoPolicy::Official {
                advertised_key_sha256,
            }
        } else {
            static_repo_policy(&repo)
        };
        register_repo_policy(&repo.base_url, policy);
        parse_xbps_index_plist(&plist_xml, &repo.base_url, repo.priority, &mut index)?;
    }

    Ok(index)
}

/// Streams an XBPS `<arch>-repodata` archive (zstd, gzip, xz, or raw tar) and extracts the
/// UTF-8 contents of `index.plist` without materializing the decompressed tar.
pub fn extract_repodata_index_plist(repodata_bytes: &[u8]) -> Result<String, String> {
    extract_repodata_plists(repodata_bytes).map(|(index, _)| index)
}

/// Extracts `index.plist` (required) and `index-meta.plist` (optional) from an XBPS repodata
/// archive in a single pass.
pub fn extract_repodata_plists(repodata_bytes: &[u8]) -> Result<(String, Option<String>), String> {
    let data = repodata_bytes;
    if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let dec = StreamingDecoder::new(Cursor::new(data))
            .map_err(|e| format!("zstd init error in XBPS repodata: {}", e))?;
        find_repodata_plists(dec)
    } else if data.starts_with(&[0x1f, 0x8b]) {
        find_repodata_plists(GzDecoder::new(Cursor::new(data)))
    } else if data.starts_with(b"\xfd7zXZ\x00") {
        crate::store::with_xz_stream(Cursor::new(data), |pipe| find_repodata_plists(pipe))
    } else {
        find_repodata_plists(Cursor::new(data))
    }
}

fn find_repodata_plists<R: Read>(reader: R) -> Result<(String, Option<String>), String> {
    let mut archive = Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| format!("tar read error in XBPS repodata: {}", e))?;
    let mut index_plist: Option<String> = None;
    let mut meta_plist: Option<String> = None;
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
            index_plist = Some(text);
        } else if path == "index-meta.plist" || path == "./index-meta.plist" {
            let mut text = String::new();
            if entry.read_to_string(&mut text).is_ok() {
                meta_plist = Some(text);
            }
        }
        if index_plist.is_some() && meta_plist.is_some() {
            break;
        }
    }
    let idx = index_plist
        .ok_or_else(|| "index.plist not found inside XBPS repodata archive".to_string())?;
    Ok((idx, meta_plist))
}

/// Extracts and base64-decodes `<key>public-key</key><data>...</data>` from Void's
/// `index-meta.plist`. The decoded bytes are the repository's PEM public key.
pub fn parse_index_meta_pubkey(meta_xml: &str) -> Option<Vec<u8>> {
    let key_idx = meta_xml.find("<key>public-key</key>")?;
    let rest = &meta_xml[key_idx + "<key>public-key</key>".len()..];
    let data_start = rest.find("<data>")?;
    let after_open = &rest[data_start + "<data>".len()..];
    let data_end = after_open.find("</data>")?;
    let b64 = after_open[..data_end].trim();
    if b64.is_empty() {
        return None;
    }
    let mut bytes = crate::registry::debian::base64_decode_str(b64)?;
    // Normalize CRLF to LF for stable comparison with the pinned PEM.
    if bytes.contains(&b'\r') {
        bytes.retain(|&b| b != b'\r');
    }
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    Some(bytes)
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
        replaces: Vec<String>,
        alternatives: BTreeMap<String, Vec<String>>,
    }

    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut cur_pkg = PkgAcc::default();
    let mut current_field = String::new();
    let mut current_alt_group = String::new();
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
                    if dict_depth == 3 {
                        current_alt_group.clear();
                    } else if dict_depth == 2 {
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
                                let source_version = source.as_ref().map(|_| version.clone());
                                // In XBPS, `replaces` implies an implicit conflict against the
                                // superseded package (excluding self-replaces on older versions of
                                // the same package name).
                                let mut conflicts = std::mem::take(&mut cur_pkg.conflicts);
                                for rep in std::mem::take(&mut cur_pkg.replaces) {
                                    let target = crate::registry::strip_version_constraint(&rep);
                                    if !rep.is_empty()
                                        && target != name
                                        && !conflicts.contains(&rep)
                                    {
                                        conflicts.push(rep);
                                    }
                                }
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
                                    conflicts,
                                    essential: false,
                                    source,
                                    source_version,
                                    alternatives: std::mem::take(&mut cur_pkg.alternatives),
                                });
                            }
                        }
                        cur_pkg = PkgAcc::default();
                        current_field.clear();
                        current_alt_group.clear();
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
                        } else if dict_depth == 3 && current_field == "alternatives" {
                            current_alt_group = val;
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
                                // XBPS `replaces` never satisfies a dependency (unlike `provides`),
                                // but acts as an implicit conflict against the replaced package.
                                "replaces" => {
                                    let norm = normalize_xbps_spec(&val);
                                    if !norm.is_empty() && !cur_pkg.replaces.contains(&norm) {
                                        cur_pkg.replaces.push(norm);
                                    }
                                }
                                "provides" => {
                                    let norm = normalize_xbps_provide(&val);
                                    if !norm.is_empty() && !cur_pkg.provides.contains(&norm) {
                                        cur_pkg.provides.push(norm);
                                    }
                                }
                                "shlib-provides"
                                    if !val.is_empty() && !cur_pkg.provides.contains(&val) =>
                                {
                                    cur_pkg.provides.push(val);
                                }
                                "conflicts" => {
                                    let norm = normalize_xbps_spec(&val);
                                    if !norm.is_empty() && !cur_pkg.conflicts.contains(&norm) {
                                        cur_pkg.conflicts.push(norm);
                                    }
                                }
                                _ => {}
                            }
                        } else if dict_depth == 3
                            && array_depth == 1
                            && current_field == "alternatives"
                            && !current_alt_group.is_empty()
                            && !val.is_empty()
                        {
                            let list = cur_pkg
                                .alternatives
                                .entry(current_alt_group.clone())
                                .or_default();
                            if !list.contains(&val) {
                                list.push(val);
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

        // XBPS `alternatives` dict is preserved on PackageMeta.
        let gawk = idx.get_latest("gawk").unwrap();
        assert_eq!(
            gawk.alternatives.get("awk"),
            Some(&vec!["awk:/usr/bin/gawk".to_string()])
        );
    }

    #[test]
    fn parse_xbps_plist_populates_source_version_and_multiple_alternatives() {
        let plist = r#"<plist version="1.0"><dict>
  <key>dash</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>pkgver</key><string>dash-0.5.12_2</string>
    <key>sourcepkg</key><string>dash</string>
    <key>alternatives</key>
    <dict>
      <key>sh</key>
      <array>
        <string>sh:/usr/bin/dash</string>
        <string>sh.1:/usr/share/man/man1/dash.1</string>
      </array>
    </dict>
  </dict>
  <key>openssl-devel</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>pkgver</key><string>openssl-devel-3.3.2_1</string>
    <key>sourcepkg</key><string>openssl</string>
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

        let dash = idx.get_latest("dash").unwrap();
        assert_eq!(dash.source.as_deref(), Some("dash"));
        assert_eq!(dash.source_version.as_deref(), Some("0.5.12_2"));
        assert_eq!(
            dash.alternatives.get("sh"),
            Some(&vec![
                "sh:/usr/bin/dash".to_string(),
                "sh.1:/usr/share/man/man1/dash.1".to_string(),
            ])
        );

        let devel = idx.get_latest("openssl-devel").unwrap();
        assert_eq!(devel.source.as_deref(), Some("openssl"));
        assert_eq!(devel.source_version.as_deref(), Some("3.3.2_1"));
    }

    #[test]
    fn xbps_replaces_is_implicit_conflict_and_not_provides() {
        let plist = r#"<plist version="1.0"><dict>
  <key>newtool</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>pkgver</key><string>newtool-2.0_1</string>
    <key>replaces</key><array>
      <string>oldtool&gt;=0</string>
      <string>newtool&lt;2.0_1</string>
    </array>
    <key>provides</key><array><string>tool-0_1</string></array>
  </dict>
  <key>oldtool</key>
  <dict>
    <key>architecture</key><string>x86_64</string>
    <key>pkgver</key><string>oldtool-1.0_1</string>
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
        // Non-self `replaces` becomes a conflict; self-replaces (`newtool<2.0_1`) is skipped.
        assert_eq!(pkg.conflicts, vec!["oldtool>=0".to_string()]);
        // Co-installing `newtool` and `oldtool` must fail due to the implicit conflict.
        assert!(solver::resolve(&idx, &["newtool".into(), "oldtool".into()]).is_err());
        assert!(solver::resolve(&idx, &["newtool".into()]).is_ok());
    }

    #[test]
    fn pinned_void_key_is_a_pem_public_key() {
        assert!(VOID_SIGNING_KEY_PEM.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(VOID_SIGNING_KEY_PEM.ends_with("-----END PUBLIC KEY-----\n"));
        assert_eq!(
            crate::store::sha256_hex(VOID_SIGNING_KEY_PEM.as_bytes()),
            "82245eb3db6b89e2bc93a8a308d2cd06557aaf62c638eab5d9672de0a05612ee"
        );
    }

    #[test]
    fn rsa_sha256_signature_accepts_valid_and_rejects_tampered_packages() {
        let openssl = crate::runtime::find_host_binary("openssl");
        if !(openssl.is_absolute() && openssl.exists()) {
            eprintln!("skipping: openssl not installed");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "graft-void-sig-{}-{}",
            std::process::id(),
            &crate::store::sha256_hex(b"void-sig-test")[..8]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.pem");
        let pubkey = dir.join("pub.pem");
        let pkg = dir.join("pkg.xbps");
        let sig = dir.join("pkg.xbps.sig2");
        fs::write(&pkg, b"void package payload").unwrap();
        let run = |args: &[&std::ffi::OsStr]| {
            assert!(std::process::Command::new(&openssl)
                .args(args)
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success());
        };
        run(&[
            "genpkey".as_ref(),
            "-algorithm".as_ref(),
            "RSA".as_ref(),
            "-pkeyopt".as_ref(),
            "rsa_keygen_bits:2048".as_ref(),
            "-out".as_ref(),
            key.as_os_str(),
        ]);
        run(&[
            "pkey".as_ref(),
            "-in".as_ref(),
            key.as_os_str(),
            "-pubout".as_ref(),
            "-out".as_ref(),
            pubkey.as_os_str(),
        ]);
        run(&[
            "dgst".as_ref(),
            "-sha256".as_ref(),
            "-sign".as_ref(),
            key.as_os_str(),
            "-out".as_ref(),
            sig.as_os_str(),
            pkg.as_os_str(),
        ]);
        let pem = fs::read(&pubkey).unwrap();
        let sig_bytes = fs::read(&sig).unwrap();
        verify_rsa_sha256_signature(&openssl, &pem, &sig_bytes, &pkg).expect("valid signature");

        fs::write(&pkg, b"tampered payload").unwrap();
        assert!(verify_rsa_sha256_signature(&openssl, &pem, &sig_bytes, &pkg).is_err());
        // The real Void key must not accept a signature made by another key.
        fs::write(&pkg, b"void package payload").unwrap();
        assert!(verify_rsa_sha256_signature(
            &openssl,
            VOID_SIGNING_KEY_PEM.as_bytes(),
            &sig_bytes,
            &pkg
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xz_repodata_streams_index_plist() {
        let mut tar_buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_buf);
            for (path, body) in [
                ("index-meta.plist", &b"<plist/>"[..]),
                ("index.plist", b"<plist>x</plist>"),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(body.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, path, body).unwrap();
            }
            b.finish().unwrap();
        }
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(&tar_buf), &mut xz).unwrap();
        assert_eq!(
            extract_repodata_index_plist(&xz).unwrap(),
            "<plist>x</plist>"
        );
        // Corrupt xz input is an error, not a silently empty index.
        let mut bad = xz.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xff;
        assert!(extract_repodata_index_plist(&bad).is_err());
    }

    #[test]
    fn parse_index_meta_pubkey_and_key_rotation_diagnostic() {
        // Base64 of "-----BEGIN PUBLIC KEY-----\nROTATED\n-----END PUBLIC KEY-----\n"
        let meta = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>public-key</key>
  <data>LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KUk9UQVRFRAotLS0tLUVORCBQVUJMSUMgS0VZLS0tLS0K</data>
  <key>signature-by</key>
  <string>Void Linux</string>
</dict>
</plist>"#;
        let pem = parse_index_meta_pubkey(meta).expect("decoded pubkey");
        assert_eq!(
            String::from_utf8(pem.clone()).unwrap(),
            "-----BEGIN PUBLIC KEY-----\nROTATED\n-----END PUBLIC KEY-----\n"
        );

        let adv_sha = crate::store::sha256_hex(&pem);
        let msg = format_void_sig_error(
            "Void package RSA signature verification FAILED",
            "https://repo-default.voidlinux.org/current/foo-1.0_1.x86_64.xbps",
            true,
            Some(&adv_sha),
        );
        assert!(msg.contains("Void signing key changed"), "{}", msg);
        assert!(msg.contains("GRAFT_VOID_PUBKEY"), "{}", msg);

        // When using an overridden key or when the advertised key matches the pinned key, report
        // the normal verification failure instead of claiming rotation.
        let same_msg = format_void_sig_error(
            "Void package RSA signature verification FAILED",
            "https://repo-default.voidlinux.org/current/foo-1.0_1.x86_64.xbps",
            true,
            Some(&pinned_void_key_sha256()),
        );
        assert!(
            same_msg.contains("Void package RSA signature verification FAILED"),
            "{}",
            same_msg
        );
        assert!(!same_msg.contains("key changed"), "{}", same_msg);
    }

    #[test]
    fn void_repo_plan_preserves_overlay_key_and_marks_official_repos() {
        let domain = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: std::sync::Arc::new(vec![crate::lang::types::RepoSource {
                name: "custom".into(),
                url: "https://void.example.org/$xbps_arch".into(),
                suite: String::new(),
                components: Vec::new(),
                key: Some("/tmp/custom.pub.pem".into()),
            }]),
        };
        let plan = void_repo_plan(&domain).unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].name, "custom");
        assert_eq!(plan[0].base_url, "https://void.example.org/x86_64");
        assert_eq!(plan[0].key, Some(PathBuf::from("/tmp/custom.pub.pem")));
        assert!(!plan[0].is_official);
        assert!(plan[1].is_official);
        assert!(plan[2].is_official);
    }

    #[test]
    fn register_domain_policies_keeps_overlay_key_for_lockfile_replay() {
        // Unique host so the process-global policy map does not collide with other tests.
        let base = format!("https://replay-{}.example.org", std::process::id());
        let domain = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: std::sync::Arc::new(vec![
                crate::lang::types::RepoSource {
                    name: "keyed".into(),
                    url: format!("{}/keyed/$xbps_arch", base),
                    suite: String::new(),
                    components: Vec::new(),
                    key: Some("/tmp/keyed.pub.pem".into()),
                },
                crate::lang::types::RepoSource {
                    name: "plain".into(),
                    url: format!("{}/plain/$xbps_arch", base),
                    suite: String::new(),
                    components: Vec::new(),
                    key: None,
                },
            ]),
        };
        let keyed_pkg = format!("{}/keyed/x86_64/foo-1.0_1.x86_64.xbps", base);
        let plain_pkg = format!("{}/plain/x86_64/bar-1.0_1.x86_64.xbps", base);
        assert_eq!(lookup_repo_policy(&keyed_pkg), None);

        crate::registry::register_signature_policies(&domain);
        assert_eq!(
            lookup_repo_policy(&keyed_pkg),
            Some(VoidRepoPolicy::OverlayKey {
                repo: "keyed".into(),
                key: PathBuf::from("/tmp/keyed.pub.pem"),
            })
        );
        assert_eq!(
            lookup_repo_policy(&plain_pkg),
            Some(VoidRepoPolicy::OverlayUnsigned {
                repo: "plain".into()
            })
        );

        // A policy registered by an index load is not clobbered by a later evaluation.
        let richer = VoidRepoPolicy::OverlayUnsigned {
            repo: "from-index".into(),
        };
        register_repo_policy(&format!("{}/plain/x86_64", base), richer.clone());
        crate::registry::register_signature_policies(&domain);
        assert_eq!(lookup_repo_policy(&plain_pkg), Some(richer));
    }
}
