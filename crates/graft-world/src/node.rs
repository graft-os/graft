//! Node.js and global npm tools, managed by graft instead of nvm and `npm install -g`.
//!
//! * Node.js releases come from nodejs.org's official Linux tarballs (glibc builds that run as is
//!   on Debian), checked against the release's `SHASUMS256.txt`, unpacked under
//!   `<store>/world/node/<version>`.
//! * Each global npm tool gets its own prefix under `<store>/world/npm/<name>` and stays pinned
//!   to the Node.js release it was installed with, so switching the default Node.js never breaks
//!   it (the problem nvm has with global packages).
//! * Executables reach `PATH` through small shim scripts linked into the graft profile
//!   (`~/.graft/profile/bin`). The `npm` shim hands `npm install -g` / `npm uninstall -g` to graft,
//!   so the usual command keeps working and lands in the world record.

use graft_core::profile::{InstallRoots, ProfileManager};
use graft_core::registry;
use graft_core::store::{sha256_hex, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const NODE_DIST: &str = "https://nodejs.org/dist";

/// What graft has actually installed (the world record says what was asked for).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorldState {
    #[serde(default)]
    pub node: Option<NodeState>,
    #[serde(default)]
    pub npm: BTreeMap<String, NpmState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeState {
    pub spec: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpmState {
    pub spec: String,
    pub version: String,
    pub node_version: String,
    pub bins: Vec<String>,
}

/// Directory layout under `<store>/world`.
pub struct WorldDirs {
    pub root: PathBuf,
}

impl WorldDirs {
    pub fn open(store: &Store) -> Result<WorldDirs, String> {
        let root = store.root.join("world");
        fs::create_dir_all(&root).map_err(|e| format!("mkdir {}: {}", root.display(), e))?;
        Ok(WorldDirs { root })
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".world.lock")
    }

    pub fn node_dir(&self, version: &str) -> PathBuf {
        self.root.join("node").join(version)
    }

    pub fn npm_prefix(&self, name: &str) -> PathBuf {
        self.root.join("npm").join(sanitize(name))
    }

    fn shim_dir(&self, entry: &str) -> PathBuf {
        self.root.join("shims").join(sanitize(entry))
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    pub fn load_state(&self) -> WorldState {
        fs::read_to_string(self.state_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_state(&self, state: &WorldState) -> Result<(), String> {
        let path = self.state_path();
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
        fs::write(&tmp, json + "\n").map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {}", path.display(), e))
    }
}

/// `@scope/pkg` -> `scope__pkg` (one safe path component).
fn sanitize(name: &str) -> String {
    name.replace('@', "").replace('/', "__").replace(':', "-")
}

fn node_platform() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("linux-x64"),
        "aarch64" => Ok("linux-arm64"),
        other => Err(format!(
            "no official Node.js Linux build for architecture '{}'",
            other
        )),
    }
}

// ---------------------------------------------------------------- Node.js releases

/// Picks a release from nodejs.org's `index.json` (newest first).
/// `lts`, `latest`/`current`, `24`, `24.11`, `24.11.1` or `v24.11.1`.
pub fn pick_node_version(index: &serde_json::Value, spec: &str, platform: &str) -> Option<String> {
    let spec = spec.trim().trim_start_matches('v');
    let releases = index.as_array()?;
    releases
        .iter()
        .filter(|r| {
            r.get("files")
                .and_then(|f| f.as_array())
                .is_some_and(|f| f.iter().any(|x| x.as_str() == Some(platform)))
        })
        .find(|r| {
            let v = r.get("version").and_then(|v| v.as_str()).unwrap_or("");
            let bare = v.trim_start_matches('v');
            match spec {
                "lts" => r.get("lts").is_some_and(|l| l.is_string()),
                "latest" | "current" => true,
                s => bare == s || bare.starts_with(&format!("{}.", s)),
            }
        })
        .and_then(|r| {
            r.get("version")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
}

fn is_exact_version(spec: &str) -> bool {
    let s = spec.trim_start_matches('v');
    s.split('.').count() == 3 && s.split('.').all(|p| p.parse::<u64>().is_ok())
}

pub fn resolve_node_version(spec: &str) -> Result<String, String> {
    let platform = node_platform()?;
    let bytes = registry::http_get_bytes(&format!("{}/index.json", NODE_DIST))?;
    let index: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid Node.js release index: {}", e))?;
    pick_node_version(&index, spec, platform).ok_or_else(|| {
        format!(
            "no Node.js release matches '{}' for {} (try `node@lts`, `node@24`, `node@26`)",
            spec, platform
        )
    })
}

/// Downloads, verifies and unpacks a Node.js release unless it is already present.
pub fn ensure_node_release(dirs: &WorldDirs, version: &str) -> Result<PathBuf, String> {
    let dest = dirs.node_dir(version);
    if dest.join("bin/node").is_file() {
        return Ok(dest);
    }
    let platform = node_platform()?;
    let file = format!("node-{}-{}.tar.gz", version, platform);
    let base = format!("{}/{}", NODE_DIST, version);

    let sums = registry::http_get_bytes(&format!("{}/SHASUMS256.txt", base))?;
    let sums = String::from_utf8_lossy(&sums);
    let expected = sums
        .lines()
        .find_map(|l| {
            let (sha, name) = l.split_once("  ")?;
            (name.trim() == file).then(|| sha.trim().to_ascii_lowercase())
        })
        .ok_or_else(|| format!("{} is not listed in {}/SHASUMS256.txt", file, base))?;

    let staging = dirs
        .root
        .join("node")
        .join(format!(".staging-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("mkdir {}: {}", staging.display(), e))?;
    let cleanup = |r: Result<PathBuf, String>| {
        let _ = fs::remove_dir_all(&staging);
        r
    };

    eprintln!("Downloading Node.js {} ({})...", version, platform);
    let tarball = staging.join(&file);
    let got = match registry::http_get_to_file_with_progress(
        &format!("{}/{}", base, file),
        &tarball,
        |_, _| {},
    ) {
        Ok(d) => d,
        Err(e) => return cleanup(Err(e)),
    };
    if got.sha256 != expected {
        return cleanup(Err(format!(
            "SHA256 mismatch for {}: expected {}, got {}",
            file, expected, got.sha256
        )));
    }

    let unpack = (|| -> Result<(), String> {
        let f = fs::File::open(&tarball).map_err(|e| e.to_string())?;
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(f));
        ar.set_preserve_permissions(true);
        ar.unpack(staging.join("x"))
            .map_err(|e| format!("unpacking {}: {}", file, e))
    })();
    if let Err(e) = unpack {
        return cleanup(Err(e));
    }
    let inner = staging
        .join("x")
        .join(format!("node-{}-{}", version, platform));
    if !inner.join("bin/node").is_file() {
        return cleanup(Err(format!("{} has no bin/node", file)));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Err(e) = fs::rename(&inner, &dest) {
        return cleanup(Err(format!("rename {}: {}", dest.display(), e)));
    }
    cleanup(Ok(dest))
}

// ---------------------------------------------------------------- shims

fn write_script(path: &Path, body: &str) -> Result<(), String> {
    fs::write(path, body).map_err(|e| format!("write {}: {}", path.display(), e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {}: {}", path.display(), e))
}

fn sh_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', r"'\''"))
}

fn fresh_dir(dir: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))
}

fn graft_exe() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(p).ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "graft".into())
}

/// Shim for the default `node`, `npx`, `corepack`, and the `npm` that routes `-g` to graft.
fn write_node_shims(dir: &Path, node_dir: &Path, version: &str) -> Result<(), String> {
    fresh_dir(dir)?;
    let bin = node_dir.join("bin");
    let qbin = sh_quote(&bin);
    for name in ["node", "npx", "corepack"] {
        if !bin.join(name).exists() {
            continue;
        }
        write_script(
            &dir.join(name),
            &format!(
                "#!/bin/sh\n# graft world shim: Node.js {version}\nexport PATH={qbin}:\"$PATH\"\nexec {qbin}/{name} \"$@\"\n"
            ),
        )?;
    }
    let graft = sh_quote(Path::new(&graft_exe()));
    write_script(
        &dir.join("npm"),
        &format!(
            r#"#!/bin/sh
# graft world shim: npm from Node.js {version}
# `npm install -g` / `npm uninstall -g` go through graft so they are recorded in the world file.
# Set GRAFT_NPM_PASSTHROUGH=1 to talk to npm directly.
if [ "${{GRAFT_NPM_PASSTHROUGH:-}}" != 1 ]; then
  for a in "$@"; do
    case "$a" in
      -g|--global|--location=global)
        if command -v graft >/dev/null 2>&1; then exec graft __npm-global "$@"; fi
        exec {graft} __npm-global "$@" ;;
    esac
  done
fi
export PATH={qbin}:"$PATH"
exec {qbin}/npm "$@"
"#
        ),
    )
}

fn write_tool_shims(
    dir: &Path,
    node_dir: &Path,
    prefix: &Path,
    bins: &[String],
) -> Result<(), String> {
    fresh_dir(dir)?;
    let qbin = sh_quote(&node_dir.join("bin"));
    for b in bins {
        let target = sh_quote(&prefix.join("bin").join(b));
        write_script(
            &dir.join(b),
            &format!("#!/bin/sh\n# graft world shim (npm tool)\nexport PATH={qbin}:\"$PATH\"\nexec {target} \"$@\"\n"),
        )?;
    }
    Ok(())
}

fn link_into_profile(
    profile: &ProfileManager,
    entry: &str,
    shim_dir: &Path,
    fingerprint: &str,
) -> Result<(), String> {
    // A world entry has no `origin`, so `graft upgrade` leaves it to `graft add` / `graft apply`.
    profile
        .install_from_bin_dir_with_roots(
            entry,
            &sha256_hex(fingerprint.as_bytes()),
            shim_dir,
            InstallRoots::default(),
        )
        .map(|_| ())
}

fn unlink_from_profile(profile: &ProfileManager, entry: &str) {
    if profile
        .load_current_manifest()
        .installed
        .contains_key(entry)
    {
        let _ = profile.remove_package(entry);
    }
}

// ---------------------------------------------------------------- operations

/// Installs `spec` as the default Node.js and returns the resolved version.
pub fn install_node(
    dirs: &WorldDirs,
    profile: &ProfileManager,
    state: &mut WorldState,
    spec: &str,
) -> Result<String, String> {
    let version = if is_exact_version(spec) {
        format!("v{}", spec.trim_start_matches('v'))
    } else {
        resolve_node_version(spec)?
    };
    let node_dir = ensure_node_release(dirs, &version)?;
    let shims = dirs.shim_dir("node");
    write_node_shims(&shims, &node_dir, &version)?;
    link_into_profile(profile, "node", &shims, &format!("world:node:{}", version))?;
    state.node = Some(NodeState {
        spec: spec.to_string(),
        version: version.clone(),
    });
    Ok(version)
}

pub fn remove_node(dirs: &WorldDirs, profile: &ProfileManager, state: &mut WorldState) {
    unlink_from_profile(profile, "node");
    let _ = fs::remove_dir_all(dirs.shim_dir("node"));
    state.node = None;
}

/// Installs a global npm tool into its own prefix, pinned to `node_version`.
pub fn install_npm(
    dirs: &WorldDirs,
    profile: &ProfileManager,
    state: &mut WorldState,
    spec: &str,
    node_version: &str,
) -> Result<NpmState, String> {
    let name = super::npm_name(spec).to_string();
    let node_dir = ensure_node_release(dirs, node_version)?;
    let node_bin = node_dir.join("bin");
    let prefix = dirs.npm_prefix(&name);
    let staging = prefix.with_extension(format!("new-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("mkdir {}: {}", staging.display(), e))?;

    let path = std::env::var("PATH").unwrap_or_default();
    let status = Command::new(node_bin.join("npm"))
        .args(["install", "--global", "--no-fund", "--no-audit", "--prefix"])
        .arg(&staging)
        .arg(spec)
        .env("PATH", format!("{}:{}", node_bin.display(), path))
        .env("GRAFT_NPM_PASSTHROUGH", "1")
        .env("npm_config_update_notifier", "false")
        .status()
        .map_err(|e| format!("running npm: {}", e))?;
    if !status.success() {
        let _ = fs::remove_dir_all(&staging);
        return Err(format!("npm install of '{}' failed ({})", spec, status));
    }

    let pkg_json = staging
        .join("lib/node_modules")
        .join(&name)
        .join("package.json");
    let version = fs::read_to_string(&pkg_json)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("version")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "?".into());
    let mut bins: Vec<String> = fs::read_dir(staging.join("bin"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    bins.sort();
    if bins.is_empty() {
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "'{}' installs no executables; global npm installs are for CLI tools (use a project dependency instead)",
            spec
        ));
    }

    let _ = fs::remove_dir_all(&prefix);
    fs::rename(&staging, &prefix).map_err(|e| format!("rename {}: {}", prefix.display(), e))?;

    let entry = format!("npm:{}", name);
    let shims = dirs.shim_dir(&entry);
    write_tool_shims(&shims, &node_dir, &prefix, &bins)?;
    link_into_profile(
        profile,
        &entry,
        &shims,
        &format!("world:{}:{}:{}", entry, version, node_version),
    )?;
    let st = NpmState {
        spec: spec.to_string(),
        version,
        node_version: node_version.to_string(),
        bins,
    };
    state.npm.insert(name, st.clone());
    Ok(st)
}

pub fn remove_npm(dirs: &WorldDirs, profile: &ProfileManager, state: &mut WorldState, name: &str) {
    let entry = format!("npm:{}", name);
    unlink_from_profile(profile, &entry);
    let _ = fs::remove_dir_all(dirs.shim_dir(&entry));
    let _ = fs::remove_dir_all(dirs.npm_prefix(name));
    state.npm.remove(name);
}

/// Deletes Node.js releases that neither the default nor any npm tool uses any more.
pub fn prune_node_releases(dirs: &WorldDirs, state: &WorldState) -> Vec<String> {
    let mut keep: BTreeSet<&str> = state
        .npm
        .values()
        .map(|n| n.node_version.as_str())
        .collect();
    if let Some(ref n) = state.node {
        keep.insert(&n.version);
    }
    let mut removed = Vec::new();
    if let Ok(rd) = fs::read_dir(dirs.root.join("node")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('v')
                && !keep.contains(name.as_str())
                && fs::remove_dir_all(e.path()).is_ok()
            {
                removed.push(name);
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> serde_json::Value {
        serde_json::json!([
            { "version": "v26.1.0", "lts": false, "files": ["linux-x64", "linux-arm64"] },
            { "version": "v25.9.0", "lts": false, "files": ["linux-x64"] },
            { "version": "v24.11.1", "lts": "Krypton", "files": ["linux-x64"] },
            { "version": "v24.11.0", "lts": "Krypton", "files": ["linux-x64"] },
            { "version": "v24.2.0", "lts": false, "files": ["linux-arm64"] },
            { "version": "v22.20.0", "lts": "Jod", "files": ["linux-x64"] }
        ])
    }

    #[test]
    fn picks_node_versions() {
        let i = index();
        let p = |s| pick_node_version(&i, s, "linux-x64");
        assert_eq!(p("lts").as_deref(), Some("v24.11.1"));
        assert_eq!(p("latest").as_deref(), Some("v26.1.0"));
        assert_eq!(p("26").as_deref(), Some("v26.1.0"));
        assert_eq!(p("24").as_deref(), Some("v24.11.1"));
        assert_eq!(p("24.11.0").as_deref(), Some("v24.11.0"));
        assert_eq!(p("v22.20.0").as_deref(), Some("v22.20.0"));
        assert_eq!(p("24.2").as_deref(), None, "no linux-x64 build");
        assert_eq!(p("2").as_deref(), None, "`2` must not match v22/v24/v26");
        assert_eq!(p("27"), None);
    }

    #[test]
    fn exact_versions_and_sanitize() {
        assert!(is_exact_version("24.11.1"));
        assert!(is_exact_version("v24.11.1"));
        assert!(!is_exact_version("24"));
        assert!(!is_exact_version("lts"));
        assert_eq!(sanitize("@biomejs/biome"), "biomejs__biome");
        assert_eq!(sanitize("npm:pnpm"), "npm-pnpm");
    }
}
