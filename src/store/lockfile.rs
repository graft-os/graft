use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: u32,
    /// The closure of one target on one architecture: the default target on the machine that
    /// ran `graft lock` (what graft before multi-target locks reads).
    pub environments: BTreeMap<String, LockedEnv>,
    /// Every locked target per architecture, keyed `<target>@<arch>` (see [`target_key`]).
    /// Written only when a recipe locks more than one target or architecture.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<String, BTreeMap<String, LockedEnv>>,
}

/// The `targets` key for binding `name` resolved for `arch`.
pub fn target_key(name: &str, arch: &str) -> String {
    format!("{}@{}", name, arch)
}

/// Splits a `targets` key into binding name and architecture.
pub fn split_target_key(key: &str) -> Option<(&str, &str)> {
    key.rsplit_once('@')
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Leading path components stripped on extraction (`tar --strip-components=N`) for remote archives.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub strip: u32,
    /// Rootfs mount prefix for remote archive packages (e.g. `/graft/pkg/llvm-abcdef012345`).
    /// `None` for normal distribution packages that merge directly into `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Detached OpenPGP signature URL recorded for remote archives with signature verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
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
            targets: BTreeMap::new(),
        }
    }

    /// A lockfile holding only `environments`.
    pub fn from_environments(environments: BTreeMap<String, LockedEnv>) -> Self {
        Self {
            environments,
            ..Self::new()
        }
    }

    /// The closure of target `name` on `arch`: its `targets` entry, else the single-target
    /// `environments` (which callers then check against the target, as before).
    pub fn for_target(&self, name: &str, arch: &str) -> Lockfile {
        match self.targets.get(&target_key(name, arch)) {
            Some(envs) => Self::from_environments(envs.clone()),
            None => Self::from_environments(self.environments.clone()),
        }
    }

    /// [`Lockfile::load`] then [`Lockfile::for_target`] for the architecture graft resolves for.
    pub fn load_target(path: &Path, name: &str) -> Result<Self, String> {
        Ok(Self::load(path)?.for_target(name, crate::lang::types::default_arch()))
    }

    /// Architectures with entries in `targets`.
    pub fn arches(&self) -> BTreeSet<String> {
        self.targets
            .keys()
            .filter_map(|k| split_target_key(k).map(|(_, a)| a.to_string()))
            .collect()
    }

    /// Every locked environment, keyed `env` (single-target) or `target@arch/env`.
    pub fn all_environments(&self) -> BTreeMap<String, &LockedEnv> {
        let mut out: BTreeMap<String, &LockedEnv> = self
            .environments
            .iter()
            .map(|(k, e)| (k.clone(), e))
            .collect();
        for (tk, envs) in &self.targets {
            for (k, e) in envs {
                out.insert(format!("{}/{}", tk, k), e);
            }
        }
        out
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
        for (env_key, env) in lf.all_environments() {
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
                if let Some(ref pref) = pkg.prefix {
                    if !pref.starts_with("/graft/pkg/")
                        || pref.len() <= "/graft/pkg/".len()
                        || pref.contains("..")
                        || pref.contains('\0')
                    {
                        return Err(format!(
                            "corrupt lockfile {}: package '{}' in '{}' has invalid prefix '{}'",
                            path.display(),
                            pkg.name,
                            env_key,
                            pref
                        ));
                    }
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
        let (old_envs, new_envs) = (self.all_environments(), next.all_environments());
        let mut env_keys = BTreeSet::new();
        for k in old_envs.keys().chain(new_envs.keys()) {
            env_keys.insert(k.as_str());
        }
        for key in env_keys {
            match (old_envs.get(key).copied(), new_envs.get(key).copied()) {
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

    fn env(arch: &str, roots: &[&str]) -> LockedEnv {
        LockedEnv {
            domain: format!("debian:trixie:{}", arch),
            provider: "debian".into(),
            release: "trixie".into(),
            arch: arch.into(),
            roots: roots.iter().map(|r| r.to_string()).collect(),
            packages: vec![],
            variant: None,
        }
    }

    #[test]
    fn targets_are_per_binding_and_arch_and_optional_on_disk() {
        let tmp =
            std::env::temp_dir().join(format!("graft-lf-targets-{}.lock", std::process::id()));
        let mut lf = Lockfile::new();
        lf.environments
            .insert("toolchain".into(), env("x86_64", &["gcc"]));
        // A single-target lockfile keeps the old format: no `targets` key.
        lf.save(&tmp).unwrap();
        assert!(!fs::read_to_string(&tmp).unwrap().contains("\"targets\""));

        let dev = BTreeMap::from([("primary".to_string(), env("x86_64", &["git"]))]);
        let dev_arm = BTreeMap::from([("primary".to_string(), env("aarch64", &["git"]))]);
        lf.targets.insert(target_key("dev", "x86_64"), dev.clone());
        lf.targets
            .insert(target_key("dev", "aarch64"), dev_arm.clone());
        lf.save(&tmp).unwrap();
        let loaded = Lockfile::load(&tmp).unwrap();
        assert_eq!(loaded.for_target("dev", "x86_64").environments, dev);
        assert_eq!(loaded.for_target("dev", "aarch64").environments, dev_arm);
        // Unknown targets fall back to the single-target closure.
        assert_eq!(
            loaded.for_target("default", "x86_64").environments,
            lf.environments
        );
        assert_eq!(
            loaded.arches().into_iter().collect::<Vec<_>>(),
            ["aarch64", "x86_64"]
        );
        let all = loaded.all_environments();
        assert!(all.contains_key("toolchain") && all.contains_key("dev@aarch64/primary"));
        assert_eq!(split_target_key("dev@aarch64"), Some(("dev", "aarch64")));
        let _ = fs::remove_file(&tmp);
    }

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
            strip: 0,
            prefix: None,
            sig_url: None,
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

    #[test]
    fn archive_fields_round_trip_and_validate_prefix() {
        let tmp =
            std::env::temp_dir().join(format!("graft-lf-archive-{}.lock", std::process::id()));
        let mut lf = Lockfile::new();
        lf.environments.insert(
            "primary".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["bash".into(), "llvm".into()],
                packages: vec![
                    LockedPackage {
                        name: "bash".into(),
                        version: "5.2".into(),
                        arch: "amd64".into(),
                        url: "https://deb.debian.org/bash.deb".into(),
                        sha256: "b".repeat(64),
                        upstream_checksum: "b".repeat(64),
                        size: 100,
                        depends: vec![],
                        source: Some("bash".into()),
                        source_version: Some("5.2".into()),
                        alternatives: BTreeMap::new(),
                        strip: 0,
                        prefix: None,
                        sig_url: None,
                    },
                    LockedPackage {
                        name: "llvm".into(),
                        version: "llvmorg-23.1.3".into(),
                        arch: "x86_64".into(),
                        url: "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.3/LLVM-23.1.3-Linux-X64.tar.zst".into(),
                        sha256: "c".repeat(64),
                        upstream_checksum: "c".repeat(64),
                        size: 987_654_321,
                        depends: vec![],
                        source: None,
                        source_version: None,
                        alternatives: BTreeMap::new(),
                        strip: 1,
                        prefix: Some("/graft/pkg/llvm-cccccccccccc".into()),
                        sig_url: Some("https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.3/LLVM-23.1.3-Linux-X64.tar.zst.sig".into()),
                    },
                ],
                variant: None,
            },
        );
        lf.save(&tmp).unwrap();
        let raw = fs::read_to_string(&tmp).unwrap();
        // Regular distro packages omit archive-only fields.
        assert!(!raw.contains("\"strip\": 0"), "{}", raw);
        let loaded = Lockfile::load(&tmp).unwrap();
        let llvm = &loaded.environments["primary"].packages[1];
        assert_eq!(llvm.strip, 1);
        assert_eq!(llvm.prefix.as_deref(), Some("/graft/pkg/llvm-cccccccccccc"));
        assert!(llvm.sig_url.as_deref().unwrap().ends_with(".sig"));

        // Corrupt traversal prefix is rejected on load.
        let bad = raw.replace("/graft/pkg/llvm-cccccccccccc", "/graft/pkg/../escape");
        fs::write(&tmp, bad).unwrap();
        let err = Lockfile::load(&tmp).unwrap_err();
        assert!(err.contains("invalid prefix"), "{}", err);
        let _ = fs::remove_file(&tmp);
    }
}
