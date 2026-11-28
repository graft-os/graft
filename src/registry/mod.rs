pub mod alpine;
pub mod arch;
pub mod debian;
pub mod solver;

use crate::lang::types::AbiDomain;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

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
    /// Upstream checksum token (Alpine Q1..., Debian/Arch SHA256 hex)
    pub upstream_checksum: String,
    /// Direct download URL for the binary package archive (`.apk`, `.deb`, `.pkg.tar.zst`)
    pub download_url: String,
    /// Raw dependency specs (supports Alpine `so:...`, Debian OR `a|b`, Arch `foo>=1.0`)
    pub depends: Vec<String>,
    /// Virtual capabilities provided by this package
    pub provides: Vec<String>,
    pub provider_priority: u32,
}

#[derive(Debug, Clone)]
pub struct RegistryIndex {
    pub domain: AbiDomain,
    pub packages: BTreeMap<String, Vec<PackageMeta>>,
    pub provides_map: BTreeMap<String, Vec<String>>,
}

impl RegistryIndex {
    pub fn new(domain: AbiDomain) -> Self {
        Self {
            domain,
            packages: BTreeMap::new(),
            provides_map: BTreeMap::new(),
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

    pub fn get_latest(&self, name: &str) -> Option<&PackageMeta> {
        self.packages.get(name).and_then(|v| v.first())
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

/// Fetch (or load from local cache) the unified `RegistryIndex` for a given `AbiDomain`.
pub fn load_registry_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    match domain.provider.as_str() {
        "alpine" => alpine::load_alpine_index(domain, cache_dir, refresh),
        "debian" => debian::load_debian_index(domain, cache_dir, refresh),
        "arch" => arch::load_arch_index(domain, cache_dir, refresh),
        other => Err(format!(
            "unsupported registry provider '{}' (supported live providers: alpine, debian, arch)",
            other
        )),
    }
}
