//! Read-only inventory of what is installed on the host, gathered from the records each tool
//! already keeps (apt's history log, dnf's transaction history, cargo's `.crates2.json`, rustup's toolchains, npm's global
//! tree) plus the executables in the usual per-user bin directories. `graft status` compares it
//! with the world record to show what is tracked, untracked, or missing.

use super::{contract_home, expand_home, home_dir, presets, WorldRecord};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Inventory {
    /// Packages the user asked apt for (from apt's history log) that are still installed and
    /// still marked manual.
    pub apt_requested: Vec<String>,
    /// Every installed Debian package name (to tell which recorded ones are missing).
    #[serde(skip)]
    pub apt_installed: BTreeSet<String>,
    /// Packages the user asked dnf for (from dnf's transaction history) that are still installed.
    pub dnf_requested: Vec<String>,
    /// Every installed RPM package name.
    #[serde(skip)]
    pub rpm_installed: BTreeSet<String>,
    /// Installed comps groups and environments (libdnf5's system state).
    pub dnf_comps: DnfComps,
    /// `cargo install` crates: name -> (version, bins).
    pub cargo: BTreeMap<String, CargoCrate>,
    pub rustup_toolchains: Vec<String>,
    /// Global packages of a host (not graft-managed) npm.
    pub host_npm_global: Vec<String>,
    /// Executables in per-user bin directories and `/usr/local/bin`.
    pub user_bins: Vec<UserBin>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CargoCrate {
    pub version: String,
    pub bins: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserBin {
    pub name: String,
    pub path: PathBuf,
    /// Resolved symlink target (equal to `path` for regular files).
    pub target: PathBuf,
}

/// Directories scanned for hand-installed executables.
pub fn user_bin_dirs() -> Vec<PathBuf> {
    let home = home_dir();
    let mut dirs = vec![
        home.join(".local/bin"),
        home.join("bin"),
        cargo_home().join("bin"),
        home.join("go/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    dirs.dedup();
    dirs
}

pub fn cargo_home() -> PathBuf {
    std::env::var_os("CARGO_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".cargo"))
}

fn rustup_home() -> PathBuf {
    std::env::var_os("RUSTUP_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".rustup"))
}

/// Paths graft itself manages (shims, node, npm prefixes); never reported as untracked.
pub fn graft_managed_roots() -> Vec<PathBuf> {
    let store = graft_core::store::Store::default_root();
    vec![store]
}

impl Inventory {
    pub fn collect() -> Inventory {
        let apt_installed = dpkg_installed();
        let manual = apt_manual();
        let apt_requested = apt_history_requested()
            .into_iter()
            .filter(|p| apt_installed.contains(p) && manual.contains(p))
            .collect();
        let rpm_installed = rpm_installed();
        let dnf_requested = if rpm_installed.is_empty() {
            Vec::new()
        } else {
            dnf_history_requested()
                .into_iter()
                .filter(|p| rpm_installed.contains(p))
                .collect()
        };
        Inventory {
            apt_requested,
            apt_installed,
            dnf_requested,
            rpm_installed,
            dnf_comps: DnfComps::load(Path::new(LIBDNF5_STATE)),
            cargo: cargo_installs(&cargo_home()),
            rustup_toolchains: rustup_toolchains(),
            host_npm_global: host_npm_global(),
            user_bins: scan_user_bins(&user_bin_dirs()),
        }
    }
}

// ---------------------------------------------------------------- apt

pub fn dpkg_installed() -> BTreeSet<String> {
    let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f", "${Package}\t${db:Status-Abbrev}\n"])
        .output()
    else {
        return BTreeSet::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (name, status) = l.split_once('\t')?;
            status.starts_with("ii").then(|| name.to_string())
        })
        .collect()
}

fn apt_manual() -> BTreeSet<String> {
    let Ok(out) = Command::new("apt-mark").arg("showmanual").output() else {
        return BTreeSet::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Packages explicitly requested through apt (oldest log first), minus those removed later.
fn apt_history_requested() -> BTreeSet<String> {
    parse_apt_history(&apt_history_text())
}

/// All of apt's history logs concatenated, oldest first.
pub fn apt_history_text() -> String {
    let dir = Path::new("/var/log/apt");
    let mut logs: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "history.log" {
                logs.push((0, e.path()));
            } else if let Some(rest) = name.strip_prefix("history.log.") {
                let n = rest.trim_end_matches(".gz");
                if let Ok(n) = n.parse::<u32>() {
                    logs.push((n, e.path()));
                }
            }
        }
    }
    // history.log.12.gz is the oldest; history.log the newest.
    logs.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut text = String::new();
    for (_, path) in logs {
        if let Some(t) = read_maybe_gz(&path) {
            text.push_str(&t);
            text.push('\n');
        }
    }
    text
}

/// When each user-requested package was first installed, as `(package, "YYYY-MM-DD  HH:MM:SS")`
/// in the host's local time (apt's `Start-Date`), skipping the Debian installer's blocks.
pub fn parse_apt_install_dates(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for block in text.split("\n\n") {
        let mut date = None;
        let mut from_installer = false;
        let mut installs = Vec::new();
        for line in block.lines() {
            if let Some(d) = line.strip_prefix("Start-Date:") {
                date = Some(d.trim().to_string());
            } else if let Some(cmd) = line.strip_prefix("Commandline:") {
                from_installer = cmd.contains("APT::Status-Fd");
            } else if let Some(list) = line.strip_prefix("Install:") {
                installs.extend(parse_pkg_list(list));
            }
        }
        if let (Some(d), false) = (date, from_installer) {
            for (name, automatic) in installs {
                if !automatic {
                    out.entry(name).or_insert_with(|| d.clone());
                }
            }
        }
    }
    out
}

fn read_maybe_gz(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if path.extension().is_some_and(|e| e == "gz") {
        let mut s = String::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_string(&mut s)
            .ok()?;
        Some(s)
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Replays apt history blocks. A block run by the Debian installer (its command line carries
/// `APT::Status-Fd`) is part of the base system, not something the user asked for.
pub fn parse_apt_history(text: &str) -> BTreeSet<String> {
    let mut requested = BTreeSet::new();
    for block in text.split("\n\n") {
        let mut from_installer = false;
        let mut installs = Vec::new();
        let mut removes = Vec::new();
        for line in block.lines() {
            if let Some(cmd) = line.strip_prefix("Commandline:") {
                from_installer = cmd.contains("APT::Status-Fd");
            } else if let Some(list) = line.strip_prefix("Install:") {
                installs.extend(parse_pkg_list(list));
            } else if let Some(list) = line
                .strip_prefix("Remove:")
                .or_else(|| line.strip_prefix("Purge:"))
            {
                removes.extend(parse_pkg_list(list).into_iter().map(|(n, _)| n));
            }
        }
        if !from_installer {
            for (name, automatic) in installs {
                if !automatic {
                    requested.insert(name);
                }
            }
        }
        for name in removes {
            requested.remove(&name);
        }
    }
    requested
}

/// `gh:amd64 (2.46.0-3), libfoo:amd64 (1.0, automatic)` -> [("gh", false), ("libfoo", true)]
fn parse_pkg_list(list: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut rest = list.trim();
    while !rest.is_empty() {
        let (item, tail) = match rest.find(')') {
            Some(i) => (&rest[..=i], &rest[i + 1..]),
            None => (rest, ""),
        };
        rest = tail.trim_start_matches(',').trim();
        let (head, paren) = match item.split_once('(') {
            Some((h, p)) => (h.trim(), p),
            None => (item.trim(), ""),
        };
        let name = head.split(':').next().unwrap_or(head).trim();
        if !name.is_empty() {
            out.push((name.to_string(), paren.contains("automatic")));
        }
    }
    out
}

// ---------------------------------------------------------------- dnf / rpm

/// Every installed RPM package name (empty where there is no `rpm`).
pub fn rpm_installed() -> BTreeSet<String> {
    rpm_versions().into_keys().collect()
}

/// Installed RPM packages: name -> `[epoch:]version-release`, as dnf prints versions (empty
/// where there is no `rpm`).
pub fn rpm_versions() -> BTreeMap<String, String> {
    if !Path::new("/var/lib/rpm").exists() && !Path::new("/usr/lib/sysimage/rpm").exists() {
        return BTreeMap::new();
    }
    let Ok(out) = Command::new("rpm")
        .args([
            "-qa",
            "--qf",
            "%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n",
        ])
        .output()
    else {
        return BTreeMap::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (name, ver) = l.split_once('\t')?;
            // `gpg-pubkey` entries are imported signing keys, not packages.
            (name != "gpg-pubkey").then(|| (name.to_string(), ver.to_string()))
        })
        .collect()
}

/// Where libdnf5 keeps the system state (installed groups and environments).
pub const LIBDNF5_STATE: &str = "/usr/lib/sysimage/libdnf5";

/// One installed comps group, as libdnf5 records it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DnfGroup {
    /// The packages installing the group brought in (packages excluded at the time are not
    /// listed, so a listed package that is gone was removed afterwards).
    pub packages: Vec<String>,
    /// Installed on its own (`dnf install @group`), not only as part of an environment.
    pub userinstalled: bool,
}

/// Installed comps groups and environments: the base a Fedora system was built from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DnfComps {
    pub groups: BTreeMap<String, DnfGroup>,
    /// Environment id -> the groups it is made of.
    pub environments: BTreeMap<String, Vec<String>>,
}

impl DnfComps {
    /// Reads `groups.toml` and `environments.toml` in `dir`; missing or unreadable files give an
    /// empty state (dnf4 systems and non-Fedora hosts).
    pub fn load(dir: &Path) -> DnfComps {
        let read = |name: &str| {
            fs::read_to_string(dir.join(name))
                .ok()
                .and_then(|src| super::minitoml::parse(&src).ok())
        };
        let strings = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut comps = DnfComps::default();
        if let Some(v) = read("groups.toml") {
            if let Some(groups) = v.get("groups").and_then(|g| g.as_object()) {
                for (id, g) in groups {
                    comps.groups.insert(
                        id.clone(),
                        DnfGroup {
                            packages: strings(&g["packages"]),
                            userinstalled: g["userinstalled"].as_bool().unwrap_or(false),
                        },
                    );
                }
            }
        }
        if let Some(v) = read("environments.toml") {
            if let Some(envs) = v.get("environments").and_then(|g| g.as_object()) {
                for (id, e) in envs {
                    comps.environments.insert(id.clone(), strings(&e["groups"]));
                }
            }
        }
        comps
    }

    /// Whether `id` is an installed group or environment.
    pub fn has(&self, id: &str) -> bool {
        self.groups.contains_key(id) || self.environments.contains_key(id)
    }

    /// The base to record, as `@id`: every environment, plus the groups installed on their own
    /// that no installed environment already brings.
    pub fn base(&self) -> Vec<String> {
        let in_env: BTreeSet<&str> = self
            .environments
            .values()
            .flatten()
            .map(String::as_str)
            .collect();
        self.environments
            .keys()
            .map(|e| format!("@{}", e))
            .chain(
                self.groups
                    .iter()
                    .filter(|(id, g)| g.userinstalled && !in_env.contains(id.as_str()))
                    .map(|(id, _)| format!("@{}", id)),
            )
            .collect()
    }

    /// Packages an installed group brought in that are no longer installed: removed from the
    /// base by hand.
    pub fn removed(&self, installed: &BTreeSet<String>) -> BTreeSet<String> {
        self.groups
            .values()
            .flat_map(|g| &g.packages)
            .filter(|p| !installed.contains(*p))
            .cloned()
            .collect()
    }

    /// Whether some installed group lists `pkg` among the packages it brought in.
    pub fn brought_in(&self, pkg: &str) -> bool {
        self.groups
            .values()
            .any(|g| g.packages.iter().any(|p| p == pkg))
    }
}

/// Packages explicitly requested through dnf, minus those removed or demoted later.
fn dnf_history_requested() -> BTreeSet<String> {
    let Ok(out) = Command::new("dnf")
        .args(["history", "info", "--json", "1..last"])
        .env("LC_ALL", "C")
        .output()
    else {
        return BTreeSet::new();
    };
    parse_dnf_history(&String::from_utf8_lossy(&out.stdout))
}

/// `fcitx5-0:5.1.23-1.fc45.x86_64` -> `fcitx5`.
pub fn nevra_name(nevra: &str) -> &str {
    let mut it = nevra.rsplitn(3, '-');
    match (it.next(), it.next(), it.next()) {
        (Some(_), Some(_), Some(name)) if !name.is_empty() => name,
        _ => nevra,
    }
}

/// Whether a dnf transaction built the system rather than being asked for by its user: an
/// image build (`dnf5 --config /kiwi_dnf5.config ...`, `--installroot`) or the installer.
fn dnf_from_installer(description: &str, first: bool, altered: usize) -> bool {
    const MARKERS: &[&str] = &[
        "--installroot",
        "--config",
        "kiwi",
        "anaconda",
        "/builddir/",
    ];
    MARKERS.iter().any(|m| description.contains(m))
        // Anaconda leaves the base install as the first transaction, with no command line.
        || (first && description.trim().is_empty() && altered > 200)
}

/// Replays dnf5's `history info --json` output (oldest transaction first): packages installed
/// with reason `User` are requests; a removal, or a reason change away from `User`, drops one.
/// Transactions that built the system image or ran in the installer are skipped.
pub fn parse_dnf_history(json: &str) -> BTreeSet<String> {
    let mut requested = BTreeSet::new();
    let Ok(serde_json::Value::Array(mut txs)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return requested;
    };
    let id = |t: &serde_json::Value| t.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
    txs.sort_by_key(id);
    let first_id = txs.first().map(id);
    for tx in &txs {
        let status = tx.get("status").and_then(|v| v.as_str()).unwrap_or("Ok");
        if status != "Ok" {
            continue;
        }
        let pkgs = tx
            .get("packages")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let description = tx.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let installer = dnf_from_installer(description, Some(id(tx)) == first_id, pkgs.len());
        for p in pkgs {
            let field = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("");
            let name = nevra_name(field("nevra")).to_string();
            let user = field("reason") == "User";
            match field("action") {
                "Install" if user && !installer => {
                    requested.insert(name);
                }
                "Reason Change" if user && !installer => {
                    requested.insert(name);
                }
                "Reason Change" if !user => {
                    requested.remove(&name);
                }
                "Remove" | "Removed" | "Obsoleted" => {
                    requested.remove(&name);
                }
                _ => {}
            }
        }
    }
    requested
}

// ---------------------------------------------------------------- cargo / rustup

pub fn cargo_installs(cargo_home: &Path) -> BTreeMap<String, CargoCrate> {
    let mut out = BTreeMap::new();
    let Ok(data) = fs::read_to_string(cargo_home.join(".crates2.json")) else {
        return out;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&data) else {
        return out;
    };
    if let Some(installs) = json.get("installs").and_then(|v| v.as_object()) {
        for (key, info) in installs {
            // "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)"
            let mut parts = key.split_whitespace();
            let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
                continue;
            };
            let bins = info
                .get("bins")
                .and_then(|b| b.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                name.to_string(),
                CargoCrate {
                    version: version.to_string(),
                    bins,
                },
            );
        }
    }
    out
}

fn rustup_toolchains() -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(rustup_home().join("toolchains"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

// ---------------------------------------------------------------- npm

/// Global packages of the first `npm` on `PATH` that graft does not manage.
fn host_npm_global() -> Vec<String> {
    let managed = graft_managed_roots();
    let Some(npm) = find_on_path("npm", &managed) else {
        return Vec::new();
    };
    let Ok(out) = Command::new(&npm)
        .args(["ls", "-g", "--depth=0", "--json"])
        .env("GRAFT_NPM_PASSTHROUGH", "1")
        .output()
    else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    json.get("dependencies")
        .and_then(|d| d.as_object())
        .map(|d| {
            d.keys()
                .filter(|k| !matches!(k.as_str(), "npm" | "corepack"))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// First executable named `name` on `PATH` whose resolved location is outside `exclude`.
fn find_on_path(name: &str, exclude: &[PathBuf]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if !cand.is_file() {
            continue;
        }
        let real = fs::canonicalize(&cand).unwrap_or(cand.clone());
        if exclude
            .iter()
            .any(|r| cand.starts_with(r) || real.starts_with(r))
        {
            continue;
        }
        return Some(cand);
    }
    None
}

// ---------------------------------------------------------------- bins

fn scan_user_bins(dirs: &[PathBuf]) -> Vec<UserBin> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            let path = e.path();
            if !seen.insert(path.clone()) || !is_executable(&path) {
                continue;
            }
            // A self-updater's or editor's leftover copy is not a program anyone installed.
            if leftover_of(&e.file_name().to_string_lossy()).is_some() {
                continue;
            }
            let target = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            out.push(UserBin {
                name: e.file_name().to_string_lossy().to_string(),
                path,
                target,
            });
        }
    }
    out
}

/// Leftover copies in the user bin directories: `(path, the program it was left by)`, e.g.
/// `~/.local/bin/agy.1796365094685179102.old` from agy's self-update.
pub fn leftover_bins() -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for dir in user_bin_dirs() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(of) = leftover_of(&name) {
                if e.path()
                    .symlink_metadata()
                    .map(|m| !m.is_dir())
                    .unwrap_or(false)
                {
                    out.push((e.path(), of.to_string()));
                }
            }
        }
    }
    out
}

/// If `name` looks like a backup or a self-updater's leftover (`agy.123.old`, `uv.bak`, `foo~`,
/// `bar.dpkg-old`), the name of the program it is a copy of.
pub fn leftover_of(name: &str) -> Option<&str> {
    const SUFFIXES: &[&str] = &[
        ".old",
        ".bak",
        ".backup",
        ".orig",
        ".tmp",
        ".swp",
        ".dpkg-old",
        ".dpkg-new",
        ".dpkg-dist",
        ".dpkg-bak",
        ".rpmsave",
        ".rpmnew",
        "~",
    ];
    let base = SUFFIXES.iter().find_map(|s| name.strip_suffix(s))?;
    // Updaters often stamp the copy: `agy.1796365094685179102.old`, `tool.20261203.bak`.
    let base = match base.rsplit_once('.') {
        Some((head, tail))
            if !head.is_empty() && tail.len() >= 6 && tail.bytes().all(|b| b.is_ascii_digit()) =>
        {
            head
        }
        _ => base,
    };
    let base = base.trim_start_matches('.');
    (!base.is_empty()).then_some(base)
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

// ---------------------------------------------------------------- classification

/// Who owns an executable found in a user bin directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "lowercase")]
pub enum BinOwner {
    /// A vendor entry in the world record.
    Vendor(String),
    /// A known tool that is not in the world record yet.
    Preset(String),
    /// Installed by `cargo install`.
    Cargo(String),
    /// Managed by graft itself.
    Graft,
    Unknown,
}

fn path_under(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

pub fn classify_bin(bin: &UserBin, world: &WorldRecord, inv: &Inventory) -> BinOwner {
    if graft_managed_roots()
        .iter()
        .any(|r| path_under(&bin.target, r))
    {
        return BinOwner::Graft;
    }
    let owned_by = |owns: &[String]| {
        owns.iter().any(|o| {
            let root = expand_home(o);
            path_under(&bin.path, &root) || path_under(&bin.target, &root)
        })
    };
    // `cargo install` bins share `~/.cargo/bin` with rustup's proxies, so check them first.
    let in_cargo_bin = bin.path.parent() == Some(cargo_home().join("bin").as_path());
    if in_cargo_bin {
        for (name, c) in &inv.cargo {
            if c.bins.iter().any(|b| b == &bin.name) {
                return BinOwner::Cargo(name.clone());
            }
        }
    }
    for (name, v) in &world.vendor {
        if owned_by(&v.owns) {
            return BinOwner::Vendor(name.clone());
        }
    }
    for p in presets::PRESETS {
        let owns: Vec<String> = p.owns.iter().map(|s| s.to_string()).collect();
        if owned_by(&owns) {
            return BinOwner::Preset(p.name.to_string());
        }
    }
    BinOwner::Unknown
}

/// Guesses the paths an unknown tool owns: the executable, plus the directory its symlink points
/// into when that lives under `$HOME` (`~/.local/share/<x>`, `~/.<x>`, `~/opt/<x>`).
pub fn guess_owns(bin: &UserBin) -> Vec<String> {
    let mut owns = vec![contract_home(&bin.path)];
    let home = home_dir();
    if bin.target != bin.path {
        if let Ok(rel) = bin.target.strip_prefix(&home) {
            let comps: Vec<_> = rel.components().collect();
            let depth = if rel.starts_with(".local/share") || rel.starts_with(".local/lib") {
                3
            } else {
                1
            };
            if comps.len() > depth {
                let root: PathBuf = comps[..depth].iter().collect();
                let root = home.join(root);
                let in_bin_dir = user_bin_dirs().iter().any(|d| path_under(&root, d));
                if !in_bin_dir && root != home.join(".local") {
                    owns.push(contract_home(&root));
                }
            }
        }
    }
    owns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_history_keeps_user_requests_and_drops_installer_and_removals() {
        let log = "\
Start-Date: 2026-12-01  10:00:00
Commandline: apt-get -o APT::Status-Fd=4 -q -y install task-kde-desktop
Install: task-kde-desktop:amd64 (3.81), kde-plasma-desktop:amd64 (5:153, automatic)
End-Date: 2026-12-01  10:05:00

Start-Date: 2026-12-02  11:00:00
Commandline: apt install fcitx5 fcitx5-hangul
Requested-By: jihoo (1000)
Install: fcitx5:amd64 (5.1.12-1), libfcitx5core7:amd64 (5.1.12-1, automatic), fcitx5-hangul:amd64 (5.1.5-1)
End-Date: 2026-12-02  11:01:00

Start-Date: 2026-12-02  12:00:00
Commandline: apt install gh htop
Install: gh:amd64 (2.46.0-3), htop:amd64 (3.4.0-2)
End-Date: 2026-12-02  12:01:00

Start-Date: 2026-12-03  09:00:00
Commandline: apt remove htop
Remove: htop:amd64 (3.4.0-2)
End-Date: 2026-12-03  09:00:01
";
        let got: Vec<String> = parse_apt_history(log).into_iter().collect();
        assert_eq!(got, vec!["fcitx5", "fcitx5-hangul", "gh"]);
    }

    #[test]
    fn dnf_history_keeps_user_requests_and_drops_image_builds_and_removals() {
        let json = r#"[
  {"id":6,"status":"Ok","description":"dnf remove htop","packages":[
    {"nevra":"htop-0:3.4.1-1.fc45.x86_64","action":"Remove","reason":"User"}]},
  {"id":5,"status":"Ok","description":"dnf install fcitx5 fcitx5-hangul htop","packages":[
    {"nevra":"fcitx5-0:5.1.23-1.fc45.x86_64","action":"Install","reason":"User"},
    {"nevra":"fcitx5-hangul-0:5.1.11-1.fc45.x86_64","action":"Install","reason":"User"},
    {"nevra":"htop-0:3.4.1-1.fc45.x86_64","action":"Install","reason":"User"},
    {"nevra":"fcitx5-data-0:5.1.23-1.fc45.noarch","action":"Install","reason":"Dependency"}]},
  {"id":4,"status":"Ok","description":"","packages":[
    {"nevra":"gcc-0:16.2.1-3.fc45.x86_64","action":"Install","reason":"User"},
    {"nevra":"glibc-0:2.44-2.fc45.x86_64","action":"Upgrade","reason":"Group"}]},
  {"id":3,"status":"Error","description":"dnf install broken","packages":[
    {"nevra":"broken-0:1-1.fc45.x86_64","action":"Install","reason":"User"}]},
  {"id":2,"status":"Ok","description":"dnf5 --config /kiwi_dnf5.config -y install kernel @kde-desktop-environment","packages":[
    {"nevra":"kernel-0:7.2.11-300.fc45.x86_64","action":"Install","reason":"User"}]},
  {"id":1,"status":"Ok","description":"dnf5 --installroot /mnt/sysimage install @core","packages":[
    {"nevra":"bash-0:5.3-1.fc45.x86_64","action":"Install","reason":"User"}]}
]"#;
        let got: Vec<String> = parse_dnf_history(json).into_iter().collect();
        assert_eq!(got, vec!["fcitx5", "fcitx5-hangul", "gcc"]);
        assert!(parse_dnf_history("not json").is_empty());
    }

    #[test]
    fn comps_base_and_removals() {
        let dir = std::env::temp_dir().join(format!("graft-comps-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("groups.toml"),
            r#"version = "1.0"

[groups]
[groups.anaconda-tools]
packages = ["chrony"]
userinstalled = true

[groups.kde-apps]
packages = [
    "kcalc",
    "kmahjongg",
]
userinstalled = false

[groups.kde-desktop]
packages = ["plasma-desktop"]
userinstalled = true
"#,
        )
        .unwrap();
        fs::write(
            dir.join("environments.toml"),
            "version = \"1.0\"\n\n[environments]\nkde-desktop-environment = {groups = [\n    \"kde-apps\",\n    \"kde-desktop\",\n]}\n",
        )
        .unwrap();
        let comps = DnfComps::load(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            comps.base(),
            vec!["@kde-desktop-environment", "@anaconda-tools"],
            "kde-desktop comes with the environment"
        );
        assert!(comps.has("kde-apps") && comps.has("kde-desktop-environment"));
        assert!(!comps.has("gnome-desktop"));
        let installed: BTreeSet<String> = ["chrony", "kcalc", "plasma-desktop"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            comps.removed(&installed).into_iter().collect::<Vec<_>>(),
            vec!["kmahjongg"]
        );
        assert!(comps.brought_in("kmahjongg") && !comps.brought_in("gh"));
        assert_eq!(
            DnfComps::load(Path::new("/nonexistent")),
            DnfComps::default()
        );
    }

    #[test]
    fn nevra_names() {
        assert_eq!(
            nevra_name("fcitx5-hangul-0:5.1.11-1.fc45.x86_64"),
            "fcitx5-hangul"
        );
        assert_eq!(nevra_name("make-1:4.4.1-13.fc45.x86_64"), "make");
        assert_eq!(nevra_name("plain"), "plain");
    }

    #[test]
    fn leftovers_are_told_apart_from_programs() {
        assert_eq!(leftover_of("agy.1796365094685179102.old"), Some("agy"));
        assert_eq!(leftover_of("uv.bak"), Some("uv"));
        assert_eq!(leftover_of("rg~"), Some("rg"));
        assert_eq!(leftover_of("node.dpkg-old"), Some("node"));
        assert_eq!(leftover_of("python3.12.old"), Some("python3.12"));
        assert_eq!(leftover_of("tool.20261203.bak"), Some("tool"));
        assert_eq!(leftover_of(".old"), None);
        assert_eq!(leftover_of("agy"), None);
        assert_eq!(leftover_of("python3.12"), None);
        assert_eq!(leftover_of("goldfold"), None);
    }

    #[test]
    fn pkg_list_parsing() {
        assert_eq!(
            parse_pkg_list(" a:amd64 (1.0), b:all (2:3.0-1, automatic), c (4)"),
            vec![
                ("a".to_string(), false),
                ("b".to_string(), true),
                ("c".to_string(), false)
            ]
        );
    }

    #[test]
    fn cargo_crates2_parsing() {
        let dir = std::env::temp_dir().join(format!("graft-crates2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".crates2.json"),
            r#"{"installs":{"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["rg"]}}}"#,
        )
        .unwrap();
        let got = cargo_installs(&dir);
        assert_eq!(got["ripgrep"].version, "14.1.0");
        assert_eq!(got["ripgrep"].bins, vec!["rg".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
