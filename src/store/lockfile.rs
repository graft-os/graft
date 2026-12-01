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
    /// How the closure was derived beyond `roots` (`None` for plain resolution). `sandbox(...)`
    /// apps record their closure augmentation (GPU drivers, input-method frontends) here so a
    /// lock resolved for another mode or input method is not silently replayed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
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
    /// Source package (see `PackageMeta::source`), used by `graft audit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    /// Declarative alternatives symlinks (Void XBPS `alternatives`: group -> `link:target` list).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alternatives: BTreeMap<String, Vec<String>>,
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

    /// Renders a concise human-readable diff between an old lockfile (`self`) and a new lockfile
    /// (`next`), showing added, removed, and version-changed packages per environment.
    pub fn render_diff(&self, next: &Lockfile) -> String {
        let mut out = String::new();
        let mut env_keys = std::collections::BTreeSet::new();
        for k in self.environments.keys().chain(next.environments.keys()) {
            env_keys.insert(k.as_str());
        }
        for key in env_keys {
            match (self.environments.get(key), next.environments.get(key)) {
                (None, Some(new_env)) => {
                    out.push_str(&format!(
                        "  + env [{}] ({}, {} package(s))\n",
                        key,
                        new_env.domain,
                        new_env.packages.len()
                    ));
                }
                (Some(old_env), None) => {
                    out.push_str(&format!(
                        "  - env [{}] ({}, {} package(s))\n",
                        key,
                        old_env.domain,
                        old_env.packages.len()
                    ));
                }
                (Some(old_env), Some(new_env)) => {
                    let old_map: BTreeMap<&str, &str> = old_env
                        .packages
                        .iter()
                        .map(|p| (p.name.as_str(), p.version.as_str()))
                        .collect();
                    let new_map: BTreeMap<&str, &str> = new_env
                        .packages
                        .iter()
                        .map(|p| (p.name.as_str(), p.version.as_str()))
                        .collect();
                    let mut lines = Vec::new();
                    for (name, ver) in &new_map {
                        match old_map.get(name) {
                            None => lines.push(format!("    + {} {}", name, ver)),
                            Some(old_ver) if old_ver != ver => {
                                lines.push(format!("    ~ {} {} -> {}", name, old_ver, ver))
                            }
                            _ => {}
                        }
                    }
                    for (name, old_ver) in &old_map {
                        if !new_map.contains_key(name) {
                            lines.push(format!("    - {} {}", name, old_ver));
                        }
                    }
                    if !lines.is_empty() {
                        out.push_str(&format!("  [{}] changes:\n", key));
                        for l in lines {
                            out.push_str(&l);
                            out.push('\n');
                        }
                    }
                }
                (None, None) => {}
            }
        }
        out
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

        let mk = |name: &str, ver: &str| LockedPackage {
            name: name.into(),
            version: ver.into(),
            arch: "amd64".into(),
            url: "https://example.com".into(),
            sha256: "a".repeat(64),
            upstream_checksum: "a".repeat(64),
            size: 10,
            depends: vec![],
            source: None,
            source_version: None,
            alternatives: BTreeMap::new(),
        };
        let mut old_lf = Lockfile::new();
        old_lf.environments.insert(
            "primary".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["jq".into()],
                packages: vec![mk("jq", "1.7-1"), mk("oldlib", "1.0")],
                variant: None,
            },
        );
        let mut new_lf = Lockfile::new();
        new_lf.environments.insert(
            "primary".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["jq".into()],
                packages: vec![mk("jq", "1.7-2"), mk("newlib", "2.0")],
                variant: None,
            },
        );
        let diff = old_lf.render_diff(&new_lf);
        assert!(diff.contains("~ jq 1.7-1 -> 1.7-2"), "{}", diff);
        assert!(diff.contains("+ newlib 2.0"), "{}", diff);
        assert!(diff.contains("- oldlib 1.0"), "{}", diff);
    }
}
