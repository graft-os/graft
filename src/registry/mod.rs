pub mod alpine;
pub mod arch;
pub mod archive;
pub mod debian;
pub mod nix;
pub mod pkgbuild;
pub mod rpm;
pub mod solver;
pub mod version;
pub mod void;

use crate::lang::types::AbiDomain;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

const DEFAULT_INDEX_TTL_SECS: u64 = 6 * 3600;

/// Shared pooled HTTP client (`Keep-Alive` + TLS session reuse across concurrent fetches).
pub fn http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(15))
            .build()
    })
}

/// Shared pooled HTTP client with redirects disabled (for probing channel `Location` headers).
pub fn http_agent_no_redirect() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(30))
            .build()
    })
}

/// Returns true when global offline mode is enabled via `GRAFT_OFFLINE=1` (or `true`/`yes`).
pub fn is_offline() -> bool {
    std::env::var("GRAFT_OFFLINE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Returns true if a cached upstream index file exists and is still fresh.
/// Immutable pinned snapshots (e.g. `trixie@20251101T000000Z` or Arch `YYYY-MM-DD`) never expire;
/// live mirrors expire after `GRAFT_INDEX_TTL_SECS` (default 6 hours) so stale URLs do not 404.
/// In offline mode (`GRAFT_OFFLINE=1`), any existing cached file is treated as fresh unless
/// `force_refresh` was explicitly requested.
pub fn cache_is_fresh(path: &Path, immutable: bool, force_refresh: bool) -> bool {
    if force_refresh || !path.exists() {
        return false;
    }
    if immutable || is_offline() {
        return true;
    }
    let ttl_secs = std::env::var("GRAFT_INDEX_TTL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_INDEX_TTL_SECS);
    if ttl_secs == 0 {
        return false;
    }
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mtime| mtime.elapsed().ok())
        .map(|age| age < Duration::from_secs(ttl_secs))
        .unwrap_or(false)
}

/// Atomically replaces the index cache file `path` with `bytes` (unique temp file + rename),
/// so concurrent fetch threads or processes never observe a half-written cache entry.
pub(crate) fn write_cache_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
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

/// Result of streaming an HTTP GET directly to disk while computing its SHA256.
#[derive(Debug, Clone)]
pub struct DownloadedFile {
    pub bytes: u64,
    pub sha256: String,
}

/// Parses a local `file://` URL (`file:///abs/path` or `file://localhost/abs/path`) into a local
/// filesystem path. Rejects non-local hosts and relative paths.
pub fn parse_file_url(url: &str) -> Result<std::path::PathBuf, String> {
    let rest = url
        .strip_prefix("file://")
        .ok_or_else(|| format!("not a file:// URL: {}", url))?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let path_str = if let Some(p) = rest.strip_prefix("localhost/") {
        format!("/{}", p)
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return Err(format!(
            "invalid file:// URL '{}' (must use an absolute path like file:///path/to/archive)",
            url
        ));
    };
    Ok(std::path::PathBuf::from(path_str))
}

/// Tries per HTTP request. Mirrors such as snapshot.debian.org drop connections mid-body often
/// enough that three quick tries were not enough; five with backoff ride out a bad minute.
const HTTP_ATTEMPTS: u32 = 5;

/// Wait before retry `attempt + 1`: 0.5 s, 1 s, 2 s, 4 s.
fn retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(500u64 << attempt.min(4))
}

/// HTTP GET with timeouts, pooled connections, and bounded retries for transient network / 5xx errors.
/// Also supports local `file://` URLs. Refuses network requests immediately when `GRAFT_OFFLINE=1`.
pub fn http_get_bytes(url: &str) -> Result<Vec<u8>, String> {
    if url.starts_with("file://") {
        let path = parse_file_url(url)?;
        return fs::read(&path).map_err(|e| format!("failed reading {}: {}", path.display(), e));
    }
    if is_offline() {
        return Err(format!(
            "offline mode (GRAFT_OFFLINE=1): refused network fetch for {}",
            url
        ));
    }
    let agent = http_agent();

    // Fragments are client-side only (graft uses them to annotate Nix NAR URLs in lockfiles).
    let url = url.split('#').next().unwrap_or(url);
    let mut last_err = String::new();
    for attempt in 0..HTTP_ATTEMPTS {
        match agent.get(url).call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                match resp.into_reader().read_to_end(&mut buf) {
                    Ok(_) => return Ok(buf),
                    Err(e) => {
                        last_err = format!("error reading {}: {}", url, e);
                    }
                }
            }
            Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) && code != 429 => {
                // Client errors (404, 403, ...) will not succeed on retry.
                return Err(format!("HTTP {} fetching {}", code, url));
            }
            Err(e) => {
                last_err = format!("HTTP error fetching {}: {}", url, e);
            }
        }
        if attempt + 1 < HTTP_ATTEMPTS {
            std::thread::sleep(retry_delay(attempt));
        }
    }
    Err(last_err)
}

/// Streams an HTTP GET response directly into `dest` while computing its SHA256 digest, avoiding
/// buffering large package archives completely in memory.
///
/// `on_progress(bytes_so_far, total_expected)` is invoked as chunks arrive (resetting from `0` if
/// a transient failure triggers a retry).
pub fn http_get_to_file_with_progress<F>(
    url: &str,
    dest: &Path,
    mut on_progress: F,
) -> Result<DownloadedFile, String>
where
    F: FnMut(u64, Option<u64>),
{
    if url.starts_with("file://") {
        let src_path = parse_file_url(url)?;
        let mut src = fs::File::open(&src_path)
            .map_err(|e| format!("failed opening {}: {}", src_path.display(), e))?;
        let total_expected = src.metadata().ok().map(|m| m.len());
        on_progress(0, total_expected);

        let mut dst = fs::File::create(dest)
            .map_err(|e| format!("failed creating {}: {}", dest.display(), e))?;
        let mut hasher = Sha256::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = src
                .read(&mut chunk)
                .map_err(|e| format!("error reading {}: {}", src_path.display(), e))?;
            if n == 0 {
                break;
            }
            let slice = &chunk[..n];
            hasher.update(slice);
            dst.write_all(slice)
                .map_err(|e| format!("error writing {}: {}", dest.display(), e))?;
            written += n as u64;
            on_progress(written, total_expected);
        }
        dst.flush()
            .map_err(|e| format!("error flushing {}: {}", dest.display(), e))?;
        return Ok(DownloadedFile {
            bytes: written,
            sha256: hex::encode(hasher.finalize()),
        });
    }
    if is_offline() {
        return Err(format!(
            "offline mode (GRAFT_OFFLINE=1): refused network fetch for {}",
            url
        ));
    }
    let agent = http_agent();
    let url = url.split('#').next().unwrap_or(url);
    let mut last_err = String::new();
    let mut chunk = vec![0u8; 64 * 1024];

    for attempt in 0..HTTP_ATTEMPTS {
        match agent.get(url).call() {
            Ok(resp) => {
                let total_expected = resp
                    .header("content-length")
                    .and_then(|v| v.trim().parse::<u64>().ok());
                on_progress(0, total_expected);

                let mut file = fs::File::create(dest)
                    .map_err(|e| format!("failed creating {}: {}", dest.display(), e))?;
                let mut reader = resp.into_reader();
                let mut hasher = Sha256::new();
                let mut written = 0u64;
                let mut io_err = None;

                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let slice = &chunk[..n];
                            hasher.update(slice);
                            if let Err(e) = file.write_all(slice) {
                                io_err = Some(format!("error writing {}: {}", dest.display(), e));
                                break;
                            }
                            written += n as u64;
                            on_progress(written, total_expected);
                        }
                        Err(e) => {
                            io_err = Some(format!("error reading {}: {}", url, e));
                            break;
                        }
                    }
                }

                if let Some(err) = io_err {
                    let _ = fs::remove_file(dest);
                    last_err = err;
                } else {
                    file.flush()
                        .map_err(|e| format!("error flushing {}: {}", dest.display(), e))?;
                    return Ok(DownloadedFile {
                        bytes: written,
                        sha256: hex::encode(hasher.finalize()),
                    });
                }
            }
            Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) && code != 429 => {
                let _ = fs::remove_file(dest);
                return Err(format!("HTTP {} fetching {}", code, url));
            }
            Err(e) => {
                let _ = fs::remove_file(dest);
                last_err = format!("HTTP error fetching {}: {}", url, e);
            }
        }
        if attempt + 1 < HTTP_ATTEMPTS {
            std::thread::sleep(retry_delay(attempt));
        }
    }
    Err(last_err)
}

/// Unified Package Intermediate Representation (IR) shared across all foreign distro providers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub description: String,
    pub license: String,
    pub size: u64,
    pub installed_size: u64,
    /// Upstream checksum token (Debian/Arch SHA256 hex, Alpine Q1...)
    pub upstream_checksum: String,
    /// Direct download URL for the binary package archive (`.deb`, `.pkg.tar.zst`, `.apk`)
    pub download_url: String,
    /// Raw dependency specs (supports Debian OR `a|b`, versioned `libc6>=2.36`, Arch `foo>=1.0`, Alpine `so:...`)
    pub depends: Vec<String>,
    /// Optional Debian `Recommends` relations (same syntax as `depends`)
    #[serde(default)]
    pub recommends: Vec<String>,
    /// Virtual capabilities provided by this package (optionally versioned, e.g. `foo=1.2`)
    pub provides: Vec<String>,
    pub provider_priority: u32,
    /// Packages this one cannot be installed alongside (Debian `Conflicts` + `Breaks`, Arch `CONFLICTS`),
    /// with optional version constraints (`foo<2.0`).
    #[serde(default)]
    pub conflicts: Vec<String>,
    /// Debian `Essential: yes`: always installed, never declared as a dependency.
    #[serde(default)]
    pub essential: bool,
    /// Source package this binary was built from (Debian `Source`, Arch `%BASE%`, Alpine
    /// origin), when it differs from or is known besides the binary name. Security trackers
    /// (OSV, Debian, Arch) key advisories by source package.
    #[serde(default)]
    pub source: Option<String>,
    /// Source package version when it differs from the binary version (Debian binNMUs etc.).
    #[serde(default)]
    pub source_version: Option<String>,
    /// Declarative alternatives symlinks (Void XBPS `alternatives`: group -> `link:target` list).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alternatives: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct RegistryIndex {
    pub domain: AbiDomain,
    pub packages: BTreeMap<String, Vec<PackageMeta>>,
    pub provides_map: BTreeMap<String, Vec<String>>,
    /// Store cache directory, for providers that fetch metadata lazily during resolution (Nix).
    pub cache_dir: Option<std::path::PathBuf>,
    /// Nix: the Hydra evaluation the channel was cut from (packages are looked up lazily).
    pub hydra_eval: Option<String>,
}

impl RegistryIndex {
    pub fn new(domain: AbiDomain) -> Self {
        Self {
            domain,
            packages: BTreeMap::new(),
            provides_map: BTreeMap::new(),
            cache_dir: None,
            hydra_eval: None,
        }
    }

    pub fn insert(&mut self, pkg: PackageMeta) {
        let pkg_name = pkg.name.clone();
        for prov in &pkg.provides {
            let cap = strip_version_constraint(prov).to_string();
            let entry = self.provides_map.entry(cap).or_default();
            if !entry.contains(&pkg_name) {
                entry.push(pkg_name.clone());
            }
        }
        self.packages.entry(pkg_name).or_default().push(pkg);
    }

    /// Returns the highest version of `name` present in the index.
    /// Names of all `Essential: yes` packages (Debian's implicit base, as debootstrap installs).
    pub fn essential_packages(&self) -> Vec<String> {
        self.packages
            .iter()
            .filter(|(_, v)| v.iter().any(|m| m.essential))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The version ordering this index's provider uses.
    pub fn scheme(&self) -> version::Scheme {
        version::Scheme::for_provider(&self.domain.provider)
    }

    pub fn get_latest(&self, name: &str) -> Option<&PackageMeta> {
        let scheme = self.scheme();
        self.packages.get(name).and_then(|v| {
            v.iter()
                .max_by(|a, b| scheme.compare(&a.version, &b.version))
        })
    }

    /// Returns the highest version of `name` that satisfies `constraint`.
    pub fn get_matching(
        &self,
        name: &str,
        constraint: &version::Constraint,
    ) -> Option<&PackageMeta> {
        let scheme = self.scheme();
        self.packages.get(name).and_then(|v| {
            v.iter()
                .filter(|m| constraint.matches(&m.version))
                .max_by(|a, b| scheme.compare(&a.version, &b.version))
        })
    }

    /// Returns all versions of `name` matching every constraint in `constraints`, sorted newest-first.
    pub fn get_all_matching<'a>(
        &'a self,
        name: &str,
        constraints: &[&version::Constraint],
    ) -> Vec<&'a PackageMeta> {
        let Some(versions) = self.packages.get(name) else {
            return Vec::new();
        };
        let mut out: Vec<&PackageMeta> = versions
            .iter()
            .filter(|m| constraints.iter().all(|c| c.matches(&m.version)))
            .collect();
        let scheme = self.scheme();
        out.sort_by(|a, b| scheme.compare(&b.version, &a.version));
        out
    }

    /// Returns true if `pkg` satisfies virtual capability `constraint` via its `provides` list.
    /// If `constraint` is versioned, a matching `provides` entry must either carry a version
    /// that satisfies `constraint` (e.g. `foo=1.2`), or (for unversioned virtual provides when
    /// the constraint is unversioned) simply match the capability name.
    pub fn provides_satisfies(pkg: &PackageMeta, constraint: &version::Constraint) -> bool {
        for raw in &pkg.provides {
            let p = version::Constraint::parse_with(raw, constraint.scheme);
            if p.name != constraint.name {
                continue;
            }
            if constraint.op.is_none() {
                return true;
            }
            if let Some(ref pver) = p.version {
                if constraint.matches(pver) {
                    return true;
                }
            } else if constraint.matches(&pkg.version) {
                return true;
            }
        }
        false
    }
}

pub fn strip_version_constraint(spec: &str) -> &str {
    let spec = spec.trim_start_matches('!');
    for sep in [">=", "<=", "==", "~=", "=", ">", "<", "~"] {
        if let Some(idx) = spec.find(sep) {
            return &spec[..idx];
        }
    }
    spec
}

/// Registers per-repository package signature policies for `domain` without network access.
///
/// Policies are normally registered while loading an index; registering them when a registry
/// import is evaluated lets lockfile replay (which skips index loading) verify packages from
/// keyed overlay repositories the same way a fresh resolve does.
pub fn register_signature_policies(domain: &AbiDomain) {
    match domain.provider.as_str() {
        "void" => void::register_domain_policies(domain),
        "fedora" | "opensuse" => rpm::register_domain_policies(domain),
        _ => {}
    }
}
/// Fetch (or load from local cache) the unified `RegistryIndex` for a given `AbiDomain`.
pub fn load_registry_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    match domain.provider.as_str() {
        "debian" | "ubuntu" => debian::load_debian_index(domain, cache_dir, refresh),
        "arch" | "cachyos" => arch::load_arch_index(domain, cache_dir, refresh),
        "alpine" => alpine::load_alpine_index(domain, cache_dir, refresh),
        "fedora" | "opensuse" => rpm::load_rpm_index(domain, cache_dir, refresh),
        "void" => void::load_void_index(domain, cache_dir, refresh),
        "nix" => nix::load_nix_index(domain, cache_dir, refresh),
        other => Err(format!(
            "unsupported registry provider '{}' (supported: {})",
            other,
            crate::lang::types::SUPPORTED_PROVIDERS.join(", ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_is_fresh_respects_force_and_immutable_snapshots() {
        let tmp = std::env::temp_dir().join(format!("graft-ttl-test-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        assert!(!cache_is_fresh(&tmp, false, false));
        fs::write(&tmp, b"cached").unwrap();
        assert!(cache_is_fresh(&tmp, false, false));
        assert!(cache_is_fresh(&tmp, true, false));
        assert!(!cache_is_fresh(&tmp, false, true));
        assert!(!cache_is_fresh(&tmp, true, true));
        let _ = fs::remove_file(&tmp);
    }
}
