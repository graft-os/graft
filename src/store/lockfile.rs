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
        let lf: Self = serde_json::from_str(&data)
            .map_err(|e| format!("failed parsing lockfile {}: {}", path.display(), e))?;
        if lf.version != 1 {
            return Err(format!(
                "unsupported lockfile version {} in {} (this version of graft supports version 1)",
                lf.version,
                path.display()
            ));
        }
        for (env_key, env) in &lf.environments {
            for pkg in &env.packages {
                if pkg.name.is_empty() {
                    return Err(format!(
                        "corrupt lockfile {}: environment '{}' contains a package with an empty name",
                        path.display(),
                        env_key
                    ));
                }
                if pkg.sha256.len() != 64 || !pkg.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(format!(
                        "corrupt lockfile {}: package '{}' in '{}' has invalid sha256 '{}'",
                        path.display(),
                        pkg.name,
                        env_key,
                        pkg.sha256
                    ));
                }
            }
        }
        Ok(lf)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_validates_version_and_sha256() {
        let tmp = std::env::temp_dir().join(format!("graft-lf-test-{}.lock", std::process::id()));
        fs::write(&tmp, r#"{"version": 99, "environments": {}}"#).unwrap();
        let err = Lockfile::load(&tmp).unwrap_err();
        assert!(err.contains("unsupported lockfile version 99"), "{}", err);

        fs::write(
            &tmp,
            r#"{"version":1,"environments":{"primary":{"domain":"debian:trixie:x86_64","provider":"debian","release":"trixie","arch":"x86_64","roots":["jq"],"packages":[{"name":"jq","version":"1","arch":"amd64","url":"https://x","sha256":"not-a-sha","upstream_checksum":"","size":1,"depends":[]}]}}}"#,
        )
        .unwrap();
        let err2 = Lockfile::load(&tmp).unwrap_err();
        assert!(err2.contains("invalid sha256"), "{}", err2);
        let _ = fs::remove_file(&tmp);
    }
}
