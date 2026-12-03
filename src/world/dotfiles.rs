//! Who owns the files in `$HOME`: every dotfile in `~` and every entry of `~/.config`,
//! `~/.local/share`, `~/.local/state` and `~/.cache`, matched (most specific first) against
//!
//! 1. claims in the world record (`files = { "~/.xinputrc" = "keep" }`),
//! 2. files written by `graft home switch`,
//! 3. tools in the world record and known tools (their `owns` and `data` paths),
//! 4. the built-in catalog (desktop environments, shells, common programs),
//! 5. an installed Debian package or command of the same name (`~/.config/gh` -> `gh`).
//!
//! Anything else is *unknown*; for those, the entry's creation time is compared with when apt
//! packages and tools were installed to suggest a likely owner. An entry whose owner is no longer
//! installed is an *orphan*.

use super::inventory::{self, dpkg_installed};
use super::{catalog, contract_home, expand_home, home_dir, presets, WorldRecord};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Settings you would want on a new machine.
    Config,
    /// Application data (`~/.local/share`).
    Data,
    /// History, logs, session state.
    State,
    /// Regenerated on demand: safe to delete.
    Cache,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Config => "config",
            Kind::Data => "data",
            Kind::State => "state",
            Kind::Cache => "cache",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "lowercase")]
pub enum Owner {
    /// Claimed in the world record's `files`.
    Claimed(String),
    /// Tracked in graft's dotfiles repository (`graft home track`).
    Tracked,
    /// Written by `graft home switch`.
    Home,
    /// A tool (world record vendor entry or known tool).
    Tool(String),
    /// A catalog group (`KDE Plasma`, `bash`, ...).
    Group(String),
    /// A Debian package of the same name.
    Apt(String),
    /// A command of the same name on the system.
    Command(String),
    Unknown,
}

impl Owner {
    pub fn label(&self) -> String {
        match self {
            Owner::Claimed(l) => format!("{} (claimed)", l),
            Owner::Tracked => "tracked dotfiles".into(),
            Owner::Home => "graft home".into(),
            Owner::Tool(t) => format!("{} (tool)", t),
            Owner::Group(g) => g.clone(),
            Owner::Apt(p) => format!("{} (apt)", p),
            Owner::Command(c) => format!("{} (command)", c),
            Owner::Unknown => "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DotEntry {
    pub path: PathBuf,
    pub display: String,
    pub kind: Kind,
    pub size: u64,
    /// Seconds since the epoch.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub owner: Owner,
    /// The owner is no longer installed.
    pub orphan: bool,
    /// Why it is an orphan, or a guess at the owner of an unknown entry.
    pub note: Option<String>,
}

/// The directories whose entries are listed (besides the dotfiles directly in `~`).
pub fn scan_roots() -> Vec<(PathBuf, Kind)> {
    let home = home_dir();
    let xdg = |var: &str, default: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(default))
    };
    vec![
        (xdg("XDG_CONFIG_HOME", ".config"), Kind::Config),
        (xdg("XDG_DATA_HOME", ".local/share"), Kind::Data),
        (xdg("XDG_STATE_HOME", ".local/state"), Kind::State),
        (xdg("XDG_CACHE_HOME", ".cache"), Kind::Cache),
    ]
}

/// Lists the entries to classify: `~/.*` (minus the scan roots and `~/.local` itself) and the
/// direct children of every scan root.
pub fn list_entries() -> Vec<(PathBuf, Kind)> {
    let home = home_dir();
    let roots = scan_roots();
    let skip: BTreeSet<PathBuf> = roots
        .iter()
        .map(|(p, _)| p.clone())
        .chain([home.join(".local")])
        .collect();
    let mut out = Vec::new();
    let mut names: Vec<_> = fs::read_dir(&home)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    names.sort();
    for p in names {
        let is_dot = p
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with('.'));
        if is_dot && !skip.contains(&p) {
            out.push((p.clone(), home_kind(&p)));
        }
    }
    for (root, kind) in roots {
        let mut items: Vec<_> = fs::read_dir(&root)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        items.sort();
        out.extend(items.into_iter().map(|p| (p, kind)));
    }
    out
}

fn home_kind(p: &Path) -> Kind {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name.contains("history") || name.ends_with("hst") || name.contains("hsts") {
        Kind::State
    } else if name.contains("cache") {
        Kind::Cache
    } else {
        Kind::Config
    }
}

/// Disk usage of a path (allocated blocks, symlinks not followed).
pub fn disk_usage(p: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return 0;
    };
    let mut total = meta.blocks() * 512;
    if meta.is_dir() {
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                total += disk_usage(&e.path());
            }
        }
    }
    total
}

fn epoch(t: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    t.ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

/// Everything classification needs from the host, gathered once.
pub struct Context {
    pub world: WorldRecord,
    pub home_managed: BTreeSet<PathBuf>,
    pub apt_installed: BTreeSet<String>,
    /// (time, owner label) of installs, for guessing the owner of unknown entries.
    pub events: Vec<(i64, String)>,
    /// Tool name -> (paths it owns or uses, installed?)
    pub tools: BTreeMap<String, (Vec<PathBuf>, bool)>,
}

impl Context {
    pub fn collect(world: WorldRecord, home_managed: BTreeSet<PathBuf>) -> Context {
        let apt_installed = dpkg_installed();
        let mut tools: BTreeMap<String, (Vec<PathBuf>, bool)> = BTreeMap::new();
        let mut events = Vec::new();
        let mut add_tool = |name: &str, owns: &[String], data: &[String]| {
            let owns_p: Vec<PathBuf> = owns.iter().map(|o| expand_home(o)).collect();
            let installed =
                owns_p.is_empty() || owns_p.iter().any(|p| p.symlink_metadata().is_ok());
            let slot = tools.entry(name.to_string()).or_insert((Vec::new(), false));
            slot.0.extend(owns_p.iter().cloned());
            slot.0.extend(data.iter().map(|d| expand_home(d)));
            slot.1 |= installed;
            for p in &owns_p {
                if let Some(t) = fs::symlink_metadata(p)
                    .ok()
                    .and_then(|m| epoch(m.created()))
                {
                    events.push((t, format!("{} (tool)", name)));
                }
            }
        };
        for (name, v) in &world.vendor {
            add_tool(name, &v.owns, &v.data);
        }
        for p in presets::PRESETS {
            if world.vendor.contains_key(p.name) || p.is_installed() {
                let e = p.entry();
                add_tool(p.name, &e.owns, &e.data);
            }
        }
        let offset = local_utc_offset();
        for (pkg, date) in inventory::parse_apt_install_dates(&inventory::apt_history_text()) {
            if let Some(t) = parse_local_datetime(&date) {
                events.push((t - offset, format!("{} (apt)", pkg)));
            }
        }
        events.sort();
        Context {
            world,
            home_managed,
            apt_installed,
            events,
            tools,
        }
    }

    fn owner_installed(&self, owner: &Owner) -> Result<(), String> {
        match owner {
            Owner::Tool(t) => match self.tools.get(t) {
                Some((_, false)) => Err(format!("{} is not installed any more", t)),
                _ => Ok(()),
            },
            Owner::Group(g) => {
                let group = catalog::GROUPS.iter().find(|x| x.label == g);
                match group {
                    Some(gr)
                        if !gr.apt.is_empty()
                            && !gr.apt.iter().any(|p| self.apt_installed.contains(*p)) =>
                    {
                        Err(format!("{} is not installed ({})", g, gr.apt.join(" / ")))
                    }
                    _ => Ok(()),
                }
            }
            Owner::Claimed(label) => {
                if let Some(pkg) = label.strip_prefix("apt:") {
                    if !self.apt_installed.contains(pkg) {
                        return Err(format!("apt package {} is not installed", pkg));
                    }
                } else if self.tools.contains_key(label) {
                    return self.owner_installed(&Owner::Tool(label.clone()));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn classify(&self, path: &Path, area: Kind) -> (Owner, Option<Kind>) {
        let under = |root: &Path| path == root || path.starts_with(root);
        // 0. tracked dotfiles (or a link into the repository)
        let repo = super::track::repo_dir();
        if self.world.dotfiles.iter().any(|d| under(&expand_home(d)))
            || fs::read_link(path).is_ok_and(|t| t.starts_with(&repo))
        {
            return (Owner::Tracked, None);
        }
        // 1. claims (longest claimed path wins)
        let mut best: Option<(usize, &String)> = None;
        for (p, label) in &self.world.files {
            let root = expand_home(p);
            if under(&root) {
                let len = root.as_os_str().len();
                if best.is_none_or(|(l, _)| len > l) {
                    best = Some((len, label));
                }
            }
        }
        if let Some((_, label)) = best {
            return (Owner::Claimed(label.clone()), None);
        }
        // 2. graft home
        if self
            .home_managed
            .iter()
            .any(|m| m == path || m.starts_with(path))
        {
            return (Owner::Home, None);
        }
        // 3. tools
        for (name, (paths, _)) in &self.tools {
            if paths.iter().any(|r| under(r)) {
                return (Owner::Tool(name.clone()), None);
            }
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // 4. catalog
        if let Some(g) = catalog::find(&name) {
            return (Owner::Group(g.label.to_string()), g.kind);
        }
        // 5. same-named package or command
        let stem = normalize(&name);
        if !stem.is_empty() {
            if self.apt_installed.contains(&stem) {
                return (Owner::Apt(stem), None);
            }
            for dir in ["/usr/bin", "/usr/local/bin", "/usr/games"] {
                if Path::new(dir).join(&stem).is_file() {
                    return (Owner::Command(stem), None);
                }
            }
        }
        let _ = area;
        (Owner::Unknown, None)
    }

    /// The install that most closely precedes `created` (within an hour).
    fn guess(&self, created: i64) -> Option<String> {
        let (t, who) = self
            .events
            .iter()
            .rev()
            .find(|(t, _)| *t <= created + 60 && created - *t <= 3600)?;
        let mins = (created - t).max(0) / 60;
        Some(format!(
            "maybe {}: created {} after it was installed",
            who,
            if mins == 0 {
                "less than a minute".to_string()
            } else {
                format!("{} min", mins)
            }
        ))
    }
}

/// `.Foo-cli.conf` -> `foo`: the program name an entry most likely belongs to.
fn normalize(name: &str) -> String {
    let mut s = name.trim_start_matches('.').to_lowercase();
    for suffix in [
        ".conf", ".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".list",
    ] {
        if let Some(x) = s.strip_suffix(suffix) {
            s = x.to_string();
        }
    }
    if s.len() > 3 {
        if let Some(x) = s.strip_suffix("rc") {
            s = x.to_string();
        }
    }
    for suffix in ["-cli", "-nodejs", "-desktop"] {
        if let Some(x) = s.strip_suffix(suffix) {
            s = x.to_string();
        }
    }
    s
}

/// Scans and classifies every entry. `sizes` controls the (recursive) disk usage walk.
pub fn scan(ctx: &Context, sizes: bool) -> Vec<DotEntry> {
    let mut out = Vec::new();
    for (path, area) in list_entries() {
        let meta = fs::symlink_metadata(&path).ok();
        let created = meta.as_ref().and_then(|m| epoch(m.created()));
        let modified = meta.as_ref().and_then(|m| epoch(m.modified()));
        let (owner, kind_override) = ctx.classify(&path, area);
        let kind = kind_override.unwrap_or(area);
        let (orphan, mut note) = match ctx.owner_installed(&owner) {
            Ok(()) => (false, None),
            Err(why) => (true, Some(why)),
        };
        if owner == Owner::Unknown {
            note = created.and_then(|c| ctx.guess(c));
        }
        out.push(DotEntry {
            display: contract_home(&path),
            size: if sizes { disk_usage(&path) } else { 0 },
            path,
            kind,
            created,
            modified,
            owner,
            orphan,
            note,
        });
    }
    out
}

// ---------------------------------------------------------------- time helpers

/// The host's UTC offset in seconds (from `date +%z`; 0 if unavailable).
pub fn local_utc_offset() -> i64 {
    let out = std::process::Command::new("date").arg("+%z").output();
    let s = out
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    parse_utc_offset(&s).unwrap_or(0)
}

fn parse_utc_offset(s: &str) -> Option<i64> {
    if s.len() != 5 {
        return None;
    }
    let sign = match &s[..1] {
        "+" => 1,
        "-" => -1,
        _ => return None,
    };
    let h: i64 = s[1..3].parse().ok()?;
    let m: i64 = s[3..5].parse().ok()?;
    Some(sign * (h * 3600 + m * 60))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `2026-12-01  10:00:00` (local, as apt writes it) -> seconds since the epoch, as if UTC.
pub fn parse_local_datetime(s: &str) -> Option<i64> {
    let mut parts = s.split_whitespace();
    let date = parts.next()?;
    let time = parts.next().unwrap_or("00:00:00");
    let mut d = date.split('-').map(|x| x.parse::<i64>());
    let (y, mo, da) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let mut t = time.split(':').map(|x| x.parse::<i64>());
    let (h, mi, se) = (
        t.next()?.ok()?,
        t.next().unwrap_or(Ok(0)).ok()?,
        t.next().unwrap_or(Ok(0)).ok()?,
    );
    Some(days_from_civil(y, mo, da) * 86400 + h * 3600 + mi * 60 + se)
}

/// Seconds since the epoch -> `YYYY-MM-DD` in local time.
pub fn format_date(t: i64, offset: i64) -> String {
    let (y, m, d) = civil_from_days((t + offset).div_euclid(86400));
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Seconds since the epoch -> `YYYY-MM-DD HH:MM:SS` in local time.
pub fn format_datetime(t: i64, offset: i64) -> String {
    let local = t + offset;
    let secs = local.rem_euclid(86400);
    format!(
        "{} {:02}:{:02}:{:02}",
        format_date(t, offset),
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// `1536` -> `1.5K`.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{}B", bytes)
    } else if v < 10.0 {
        format!("{:.1}{}", v, UNITS[i])
    } else {
        format!("{:.0}{}", v, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        let t = parse_local_datetime("2026-12-01  18:45:30").unwrap();
        assert_eq!(format_date(t, 0), "2026-12-01");
        assert_eq!(format_date(t, 9 * 3600), "2026-12-02");
        assert_eq!(format_datetime(t, 9 * 3600), "2026-12-02 03:45:30");
        assert_eq!(parse_local_datetime("1970-01-01 00:00:00"), Some(0));
        assert_eq!(parse_utc_offset("+0900"), Some(32400));
        assert_eq!(parse_utc_offset("-0330"), Some(-12600));
        assert_eq!(parse_utc_offset("UTC"), None);
    }

    #[test]
    fn names_normalize_to_program_names() {
        assert_eq!(normalize("gh"), "gh");
        assert_eq!(normalize(".npmrc"), "npm");
        assert_eq!(normalize("claude-cli-nodejs"), "claude-cli");
        assert_eq!(normalize("Trolltech.conf"), "trolltech");
        assert_eq!(normalize(".rc"), "rc");
    }

    #[test]
    fn sizes_are_human() {
        assert_eq!(human_size(512), "512B");
        assert_eq!(human_size(1536), "1.5K");
        assert_eq!(human_size(50 * 1024 * 1024), "50M");
    }

    fn ctx_with(world: WorldRecord) -> Context {
        Context {
            world,
            home_managed: BTreeSet::new(),
            apt_installed: ["gh".to_string(), "plasma-workspace".to_string()]
                .into_iter()
                .collect(),
            events: vec![(1_000, "agy (tool)".into())],
            tools: [(
                "claude".to_string(),
                (vec![home_dir().join(".claude")], false),
            )]
            .into_iter()
            .collect(),
        }
    }

    #[test]
    fn classification_order_and_orphans() {
        let mut w = WorldRecord::default();
        w.files.insert("~/.config/kwinrc".into(), "mine".into());
        let ctx = ctx_with(w);
        let h = home_dir();
        let (o, _) = ctx.classify(&h.join(".config/kwinrc"), Kind::Config);
        assert_eq!(o, Owner::Claimed("mine".into()), "claims beat the catalog");
        let (o, _) = ctx.classify(&h.join(".config/kdeglobals"), Kind::Config);
        assert_eq!(o, Owner::Group("KDE Plasma".into()));
        let (o, _) = ctx.classify(&h.join(".config/gh"), Kind::Config);
        assert_eq!(o, Owner::Apt("gh".into()));
        let (o, _) = ctx.classify(&h.join(".claude"), Kind::Config);
        assert_eq!(o, Owner::Tool("claude".into()));
        assert!(ctx.owner_installed(&o).is_err(), "claude is not installed");
        let (o, k) = ctx.classify(&h.join(".cache/mesa_shader_cache"), Kind::Cache);
        assert_eq!(
            (o, k),
            (
                Owner::Group("graphics shader caches".into()),
                Some(Kind::Cache)
            )
        );
        let (o, _) = ctx.classify(&h.join(".config/zzz-nothing-zzz"), Kind::Config);
        assert_eq!(o, Owner::Unknown);
        assert!(ctx
            .owner_installed(&Owner::Group("Firefox".into()))
            .is_err());
        assert!(ctx.owner_installed(&Owner::Group("bash".into())).is_ok());
    }

    #[test]
    fn guesses_owner_from_creation_time() {
        let ctx = ctx_with(WorldRecord::default());
        assert!(ctx.guess(1_000 + 90).unwrap().contains("agy (tool)"));
        assert!(ctx.guess(1_000 + 7200).is_none(), "too late");
        assert!(ctx.guess(500).is_none(), "before the install");
    }
}
