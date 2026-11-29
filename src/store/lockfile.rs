use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: u32,
    pub environments: BTreeMap<String, LockedEnv>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedEnv {
    pub domain: String,
    pub provider: String,
    pub release: String,
    pub arch: String,
    pub roots: Vec<String>,
    pub packages: Vec<LockedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
    pub upstream_checksum: String,
    pub size: u64,
    pub depends: Vec<String>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

impl Lockfile {
    pub fn new() -> Self {
        Self {
            version: 1,
            environments: BTreeMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn load(path: &Path) -> Result<Self, String> {
        let data = fs::read_to_string(path)
            .map_err(|e| format!("failed reading lockfile {}: {}", path.display(), e))?;
        serde_json::from_str(&data)
            .map_err(|e| format!("failed parsing lockfile {}: {}", path.display(), e))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing lockfile: {}", e))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating lockfile dir: {}", e))?;
            }
        }
        let tmp = path.with_extension(format!("lock.tmp-{}", std::process::id()));
        fs::write(&tmp, json + "\n")
            .map_err(|e| format!("failed writing lockfile {}: {}", path.display(), e))?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed committing lockfile {}: {}", path.display(), e)
        })
    }
}
