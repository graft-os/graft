//! `graft status`, `graft add`, `graft adopt`, `graft forget`, `graft apply`, world-aware
//! `graft remove`, and the hidden `graft __npm-global` used by the npm shim.

use graft_core::profile::ProfileManager;
use graft_core::store::{Store, StoreLock};
use graft_world::inventory::{self, BinOwner, Inventory};
use graft_world::node::{self, WorldDirs, WorldState};
use graft_world::{
    self as world, cargo_name, contract_home, expand_home, home_dir, npm_name, presets, Spec,
    VendorEntry, WorldRecord,
};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

struct Ctx {
    profile: ProfileManager,
    dirs: WorldDirs,
    path: PathBuf,
    world: WorldRecord,
    state: WorldState,
    _lock: Option<StoreLock>,
}

impl Ctx {
    fn open(mutating: bool) -> Result<Ctx, String> {
        let store = Store::open(Store::default_root())?;
        let profile = ProfileManager::open(&store)?;
        let dirs = WorldDirs::open(&store)?;
        let lock = if mutating {
            Some(StoreLock::acquire_with_timeout(dirs.lock_path(), None)?)
        } else {
            None
        };
        let path = world::world_path();
        let world = world::load(&path)?;
        let state = dirs.load_state();
        Ok(Ctx {
            profile,
            dirs,
            path,
            world,
            state,
            _lock: lock,
        })
    }

    /// Persists both the record and graft's install state, and drops unused Node.js releases.
    fn save(&self) -> Result<(), String> {
        world::save(&self.path, &self.world)?;
        self.dirs.save_state(&self.state)?;
        for v in node::prune_node_releases(&self.dirs, &self.state) {
            println!("  pruned unused Node.js {}", v);
        }
        Ok(())
    }

    fn record(&mut self, spec: &Spec) -> Result<(), String> {
        if self.world.insert(spec) {
            println!(
                "  recorded {} in {}",
                spec.display(),
                contract_home(&self.path)
            );
        }
        self.save()
    }

    /// The Node.js version npm tools should use, installing the default first if needed.
    fn default_node_version(&mut self) -> Result<String, String> {
        if let Some(ref n) = self.state.node {
            if self.dirs.node_dir(&n.version).join("bin/node").is_file() {
                return Ok(n.version.clone());
            }
        }
        let spec = match self.world.node.clone() {
            Some(s) => s,
            None => {
                println!("No default Node.js yet: adding node@lts first (change it with `graft add node@26`).");
                "lts".to_string()
            }
        };
        let v = node::install_node(&self.dirs, &self.profile, &mut self.state, &spec)?;
        println!("INSTALLED Node.js {} (node@{})", v, spec);
        self.record(&Spec::Node(spec))?;
        Ok(v)
    }
}

/// `graft install` origins in the active profile: origin -> profile entry name.
fn profile_origins(profile: &ProfileManager) -> BTreeMap<String, String> {
    profile
        .load_current_manifest()
        .installed
        .values()
        .filter_map(|e| e.origin.clone().map(|o| (o, e.name.clone())))
        .collect()
}

fn install_origin(ctx: &Ctx, origin: &str) -> Result<(), String> {
    let store = Store::open(Store::default_root())?;
    super::install::install_installable(
        Some(origin),
        None,
        false,
        false,
        false,
        &store,
        &ctx.profile,
    )
}

/// After `graft install`: records the origins it added or changed (and drops replaced ones).
pub fn record_profile_install(before: &graft_core::profile::ProfileManifest) {
    let res = (|| -> Result<(), String> {
        let mut ctx = Ctx::open(true)?;
        let after = ctx.profile.load_current_manifest();
        let mut changed = false;
        for (name, entry) in &after.installed {
            let Some(ref origin) = entry.origin else {
                continue;
            };
            let old = before.installed.get(name).and_then(|e| e.origin.clone());
            if old.as_deref() == Some(origin.as_str()) && ctx.world.install.contains(origin) {
                continue;
            }
            if let Some(old) = old.filter(|o| o != origin) {
                changed |= ctx.world.remove(&Spec::Install(old));
            }
            changed |= ctx.world.insert(&Spec::Install(origin.clone()));
        }
        if changed {
            world::save(&ctx.path, &ctx.world)?;
            println!("  recorded in {}", contract_home(&ctx.path));
        }
        Ok(())
    })();
    if let Err(e) = res {
        eprintln!("warning: could not update the world record: {}", e);
    }
}

/// After `graft remove <profile package>`: drops its origin from the record.
pub fn forget_profile_origin(origin: Option<&str>) {
    let Some(origin) = origin else {
        return;
    };
    let res = (|| -> Result<(), String> {
        let mut ctx = Ctx::open(true)?;
        if ctx.world.remove(&Spec::Install(origin.to_string())) {
            world::save(&ctx.path, &ctx.world)?;
            println!(
                "  removed install:{} from {}",
                origin,
                contract_home(&ctx.path)
            );
        }
        Ok(())
    })();
    if let Err(e) = res {
        eprintln!("warning: could not update the world record: {}", e);
    }
}

// ---------------------------------------------------------------- helpers

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
    let status = cmd.status().map_err(|e| format!("{}: {}", what, e))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} failed ({})", what, status))
    }
}

fn apt(action: &str, pkgs: &[String]) -> Result<(), String> {
    let mut args = vec![action.to_string()];
    args.extend(pkgs.iter().cloned());
    apt_run(&args)
}

/// Runs apt as root (see [`root_run`]); without a terminal it is `apt-get -y`.
fn apt_run(args: &[String]) -> Result<(), String> {
    root_run(
        "apt",
        &["apt"],
        &["DEBIAN_FRONTEND=noninteractive", "apt-get", "-y"],
        args,
    )
}

fn dnf(action: &str, pkgs: &[String]) -> Result<(), String> {
    let mut args = vec![action.to_string()];
    args.extend(pkgs.iter().cloned());
    dnf_run(&args)
}

/// `dnf install` of packages and `@groups`. When a group is among them, the packages recorded
/// as removed from the base (`removed`) are excluded, so installing the group does not bring
/// them back.
fn dnf_install(pkgs: &[String], removed: &[String]) -> Result<(), String> {
    dnf_run(&dnf_install_args(pkgs, removed))
}

fn dnf_install_args(pkgs: &[String], removed: &[String]) -> Vec<String> {
    let mut args = Vec::new();
    if pkgs.iter().any(|p| p.starts_with('@')) {
        let exclude: Vec<&str> = removed
            .iter()
            .filter(|r| !pkgs.contains(r))
            .map(String::as_str)
            .collect();
        if !exclude.is_empty() {
            args.push(format!("--exclude={}", exclude.join(",")));
        }
    }
    args.push("install".into());
    args.extend(pkgs.iter().cloned());
    args
}

/// Whether an entry of the record's `dnf` list (a package or an `@group`) is on this machine.
fn dnf_entry_installed(inv: &Inventory, entry: &str) -> bool {
    match entry.strip_prefix('@') {
        Some(id) => inv.dnf_comps.has(id),
        None => inv.rpm_installed.contains(entry),
    }
}

/// Runs dnf as root (see [`root_run`]); without a terminal it is `dnf -y`.
fn dnf_run(args: &[String]) -> Result<(), String> {
    root_run("dnf", &["dnf"], &["dnf", "-y"], args)
}

/// Runs a package manager as root. At a terminal this is `sudo <interactive> ...`, which can
/// prompt there. Without one (`graft ui` runs graft with no terminal) it is `<batch> ...` through
/// `pkexec`, so the desktop's polkit agent asks for the password, else through `sudo -A` with a
/// desktop askpass dialog (Debian does not install pkexec by default; KDE ships ksshaskpass).
/// With neither it fails at once instead of hanging on a password prompt nobody can see.
fn root_run(
    name: &str,
    interactive: &[&str],
    batch: &[&str],
    args: &[String],
) -> Result<(), String> {
    let what = format!("{} {}", name, args.join(" "));
    if std::io::stdin().is_terminal() {
        let mut cmd = if is_root() {
            Command::new(interactive[0])
        } else {
            let mut c = Command::new("sudo");
            c.arg(interactive[0]);
            c
        };
        cmd.args(&interactive[1..]).args(args);
        return run(&mut cmd, &what);
    }
    let pkexec = graft_core::runtime::find_host_binary("pkexec");
    let mut cmd = if is_root() {
        Command::new("env")
    } else if pkexec.is_absolute() {
        Command::new(pkexec)
    } else if let Some(askpass) = askpass_program() {
        // `sudo -A` asks for the password in a desktop dialog (KDE's ksshaskpass, ...).
        let mut c = Command::new("sudo");
        c.arg("-A").env("SUDO_ASKPASS", askpass);
        c
    } else {
        return Err(format!(
            "{} needs root, and there is no way to ask for the password here: no terminal, \
             no pkexec, and no askpass program (ksshaskpass, ssh-askpass). Run it in a \
             terminal, or install pkexec or ksshaskpass",
            what
        ));
    };
    if !is_root() {
        cmd.arg("env");
    }
    cmd.args(batch).args(args);
    println!("  $ {} (as root)", what);
    run(&mut cmd, &what)
}

/// A program `sudo -A` can run to ask for the password in a window: `$SUDO_ASKPASS` if set,
/// else KDE's, GNOME's or the X11 one, and only when a graphical session is there to show it.
fn askpass_program() -> Option<PathBuf> {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return None;
    }
    if let Some(p) = std::env::var_os("SUDO_ASKPASS").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    [
        "/usr/bin/ksshaskpass",
        "/usr/libexec/openssh/gnome-ssh-askpass",
        "/usr/lib/openssh/gnome-ssh-askpass",
        "/usr/bin/ssh-askpass",
        "/usr/lib/ssh/ssh-askpass",
        "/usr/libexec/openssh/ssh-askpass",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

/// `graft upgrade apt` (apt update, then upgrade every package) or `graft upgrade apt:<pkg>`
/// (upgrade one package, installing nothing new).
pub fn cmd_upgrade_apt(only: Option<&str>) -> Result<(), String> {
    match only {
        Some(pkg) => {
            if pkg.is_empty() || pkg.starts_with('-') {
                return Err(format!("invalid package name '{}'", pkg));
            }
            apt_run(&["install".into(), "--only-upgrade".into(), pkg.into()])
        }
        None => {
            apt_run(&["update".into()])?;
            apt_run(&["upgrade".into()])
        }
    }
}

/// `graft upgrade dnf` (refresh the metadata, then upgrade every package) or
/// `graft upgrade dnf:<pkg>` (upgrade one package, installing nothing new).
pub fn cmd_upgrade_dnf(only: Option<&str>) -> Result<(), String> {
    match only {
        Some(pkg) => {
            if pkg.is_empty() || pkg.starts_with('-') {
                return Err(format!("invalid package name '{}'", pkg));
            }
            dnf_run(&["upgrade".into(), pkg.into()])
        }
        None => dnf_run(&["upgrade".into(), "--refresh".into()]),
    }
}

fn sh(script: &str, what: &str) -> Result<(), String> {
    println!("  $ {}", script);
    run(Command::new("sh").arg("-c").arg(script), what)
}

pub(crate) fn confirm(question: &str, yes: bool) -> Result<bool, String> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(format!("{} (re-run with --yes to confirm)", question));
    }
    print!("{} [y/N] ", question);
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// Paths `graft remove` refuses to delete even if a vendor entry lists them.
pub(crate) fn is_protected(p: &Path) -> bool {
    let home = home_dir();
    if !p.starts_with(&home) || p == home {
        return true;
    }
    let mut protected: Vec<PathBuf> = [
        ".local",
        ".local/bin",
        ".local/share",
        ".config",
        ".cache",
        ".ssh",
        ".gnupg",
    ]
    .iter()
    .map(|d| home.join(d))
    .collect();
    protected.extend(inventory::user_bin_dirs());
    protected.iter().any(|d| d == p)
}

fn cargo_installed() -> BTreeMap<String, inventory::CargoCrate> {
    inventory::cargo_installs(&inventory::cargo_home())
}

// ---------------------------------------------------------------- status

pub(crate) struct Report {
    pub untracked: Vec<(String, String, String)>, // (kind, what, hint)
    pub missing: Vec<(String, String)>,           // (kind, what)
}

/// What `graft status` reports as untracked and missing.
pub(crate) fn current_report() -> Result<Report, String> {
    let ctx = Ctx::open(false)?;
    let inv = Inventory::collect();
    Ok(build_report(&ctx, &inv))
}

fn build_report(ctx: &Ctx, inv: &Inventory) -> Report {
    let w = &ctx.world;
    let mut untracked = Vec::new();
    let mut missing = Vec::new();

    for p in &inv.apt_requested {
        if !w.apt.contains(p) {
            untracked.push(("apt".into(), p.clone(), format!("graft adopt apt:{}", p)));
        }
    }
    for p in &w.apt {
        if !inv.apt_installed.contains(p) {
            missing.push(("apt".into(), p.clone()));
        }
    }

    // The base (environments and groups) first, then what was added to and removed from it.
    let dnf_untracked = inv
        .dnf_comps
        .base()
        .into_iter()
        .chain(inv.dnf_requested.iter().cloned())
        .filter(|p| !w.dnf.contains(p));
    for p in dnf_untracked {
        untracked.push(("dnf".into(), p.clone(), format!("graft adopt dnf:{}", p)));
    }
    for p in inv.dnf_comps.removed(&inv.rpm_installed) {
        if !w.dnf_removed.contains(&p) && !w.dnf.contains(&p) {
            untracked.push((
                "dnf".into(),
                format!("-{}", p),
                format!("graft adopt dnf:-{}", p),
            ));
        }
    }
    for p in &w.dnf {
        if !dnf_entry_installed(inv, p) {
            missing.push(("dnf".into(), p.clone()));
        }
    }
    // A removal is "missing" while the package is still installed: `graft apply` removes it.
    for p in &w.dnf_removed {
        if inv.rpm_installed.contains(p) {
            missing.push(("dnf".into(), format!("-{}", p)));
        }
    }

    for name in inv.cargo.keys() {
        if !w.cargo.iter().any(|c| cargo_name(c) == name) {
            untracked.push((
                "cargo".into(),
                name.clone(),
                format!("graft adopt cargo:{}", name),
            ));
        }
    }
    for c in &w.cargo {
        if !inv.cargo.contains_key(cargo_name(c)) {
            missing.push(("cargo".into(), c.clone()));
        }
    }

    let origins = profile_origins(&ctx.profile);
    for origin in origins.keys() {
        if !w.install.contains(origin) {
            untracked.push((
                "install".into(),
                origin.clone(),
                format!("graft adopt install:{}", origin),
            ));
        }
    }
    for origin in &w.install {
        if !origins.contains_key(origin) {
            missing.push(("install".into(), origin.clone()));
        }
    }

    for p in &inv.host_npm_global {
        untracked.push((
            "npm -g".into(),
            format!("{} (host npm)", p),
            format!("graft add npm:{}", p),
        ));
    }
    if let Some(ref spec) = w.node {
        match ctx.state.node {
            Some(ref n) if n.spec == *spec => {}
            _ => missing.push(("node".into(), format!("node@{}", spec))),
        }
    }
    for spec in &w.npm {
        match ctx.state.npm.get(npm_name(spec)) {
            Some(st) if st.spec == *spec => {}
            _ => missing.push(("npm".into(), spec.clone())),
        }
    }

    let mut flagged_presets = std::collections::BTreeSet::new();
    for bin in &inv.user_bins {
        match inventory::classify_bin(bin, w, inv) {
            BinOwner::Preset(name) => {
                if flagged_presets.insert(name.clone()) {
                    untracked.push((
                        "tool".into(),
                        format!("{} ({})", name, contract_home(&bin.path)),
                        format!("graft adopt {}", name),
                    ));
                }
            }
            BinOwner::Unknown => untracked.push((
                "bin".into(),
                contract_home(&bin.path),
                format!("graft adopt {}", bin.name),
            )),
            _ => {}
        }
    }
    for p in presets::PRESETS {
        if !w.vendor.contains_key(p.name) && !flagged_presets.contains(p.name) && p.is_installed() {
            untracked.push((
                "tool".into(),
                p.name.to_string(),
                format!("graft adopt {}", p.name),
            ));
        }
    }
    for (name, v) in &w.vendor {
        if !v.owns.is_empty()
            && !v
                .owns
                .iter()
                .any(|o| expand_home(o).symlink_metadata().is_ok())
        {
            missing.push(("tool".into(), name.clone()));
        }
    }
    Report { untracked, missing }
}

pub fn cmd_status(json: bool) -> Result<ExitCode, String> {
    let ctx = Ctx::open(false)?;
    let inv = Inventory::collect();
    let report = build_report(&ctx, &inv);
    let profile_extra: Vec<String> = ctx
        .profile
        .load_current_manifest()
        .installed
        .values()
        .filter(|e| e.name != "node" && !e.name.starts_with("npm:") && e.origin.is_none())
        .map(|e| e.name.clone())
        .collect();

    let home = home_summary();
    if json {
        let out = serde_json::json!({
            "home": {
                "entries": home.entries,
                "unknown": home.unknown,
                "orphans": home.orphans,
                "tracked": home.tracked,
                "drifted": home.drifted,
            },
            "world_file": ctx.path,
            "world": ctx.world,
            "installed": {
                "node": ctx.state.node,
                "npm": ctx.state.npm,
                "rustup_toolchains": inv.rustup_toolchains,
                "graft_profile": profile_extra,
                "install_names": profile_origins(&ctx.profile),
            },
            "untracked": report.untracked.iter().map(|(k, w, h)| serde_json::json!({"kind": k, "item": w, "hint": h})).collect::<Vec<_>>(),
            "missing": report.missing.iter().map(|(k, w)| serde_json::json!({"kind": k, "item": w})).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(ExitCode::SUCCESS);
    }

    let w = &ctx.world;
    println!("World record: {}", contract_home(&ctx.path));
    if !ctx.path.exists() {
        println!("  (not created yet: `graft adopt --all` records what is already installed)");
    }
    println!();
    println!("Tracked");
    let row =
        |k: &str, v: String| println!("  {:<8} {}", k, if v.is_empty() { "-".into() } else { v });
    row(
        "node",
        match (&w.node, &ctx.state.node) {
            (Some(spec), Some(n)) => format!("{} (node@{})", n.version, spec),
            (Some(spec), None) => format!("node@{} (not installed)", spec),
            (None, _) => String::new(),
        },
    );
    let default_node = ctx.state.node.as_ref().map(|n| n.version.clone());
    row(
        "npm",
        w.npm
            .iter()
            .map(|s| match ctx.state.npm.get(npm_name(s)) {
                Some(st) if Some(&st.node_version) != default_node.as_ref() => {
                    format!(
                        "{} {} (on node {})",
                        npm_name(s),
                        st.version,
                        st.node_version
                    )
                }
                Some(st) => format!("{} {}", npm_name(s), st.version),
                None => format!("{} (not installed)", s),
            })
            .collect::<Vec<_>>()
            .join(", "),
    );
    row("cargo", w.cargo.join(", "));
    // The host's package manager always gets a row; the other one only when it has entries.
    let fedora = !inv.rpm_installed.is_empty() && inv.apt_installed.is_empty();
    if !w.apt.is_empty() || !fedora {
        row("apt", w.apt.join(", "));
    }
    if !w.dnf.is_empty() || !w.dnf_removed.is_empty() || fedora {
        let removed = w.dnf_removed.iter().map(|p| format!("-{}", p));
        row(
            "dnf",
            w.dnf
                .iter()
                .cloned()
                .chain(removed)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    row(
        "tools",
        w.vendor
            .keys()
            .map(|n| {
                if n == "rustup" && !inv.rustup_toolchains.is_empty() {
                    format!("rustup [{}]", inv.rustup_toolchains.join(", "))
                } else {
                    n.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", "),
    );
    if !w.install.is_empty() {
        row("install", w.install.join(", "));
    }
    if !profile_extra.is_empty() {
        row(
            "profile",
            format!(
                "{} (installed without a recorded origin; `graft apply` cannot repeat it)",
                profile_extra.join(", ")
            ),
        );
    }

    println!();
    if report.untracked.is_empty() {
        println!("Untracked: nothing; everything installed is in the record.");
    } else {
        println!("Untracked (installed, but not in the record)");
        let width = report
            .untracked
            .iter()
            .map(|(_, w, _)| w.len())
            .max()
            .unwrap_or(0)
            .min(48);
        for (kind, what, hint) in &report.untracked {
            println!("  {:<8} {:<width$}  -> {}", kind, what, hint, width = width);
        }
        println!(
            "  (`graft adopt --all` records every untracked system package, crate, and known tool)"
        );
    }
    if !report.missing.is_empty() {
        println!();
        println!("Missing (in the record, not on this machine): run `graft apply`");
        for (kind, what) in &report.missing {
            println!("  {:<8} {}", kind, what);
        }
    }
    println!();
    let mut parts = vec![format!("{} entries", home.entries)];
    if home.unknown > 0 {
        parts.push(format!("{} unknown", home.unknown));
    }
    if home.orphans > 0 {
        parts.push(format!("{} orphaned", home.orphans));
    }
    if home.tracked > 0 {
        parts.push(if home.drifted > 0 {
            format!(
                "{} tracked dotfiles ({} drifted)",
                home.tracked, home.drifted
            )
        } else {
            format!("{} tracked dotfiles", home.tracked)
        });
    }
    println!("Home files: {}  -> graft home status", parts.join(", "));
    Ok(ExitCode::SUCCESS)
}

struct HomeSummary {
    entries: usize,
    unknown: usize,
    orphans: usize,
    tracked: usize,
    drifted: usize,
}

fn home_summary() -> HomeSummary {
    use graft_world::dotfiles::Owner;
    use graft_world::track;
    let entries = super::home_files::scan(false)
        .map(|(_, es)| es)
        .unwrap_or_default();
    let record = world::load(&world::world_path()).unwrap_or_default();
    let tracked = track::tracked_paths(&record.dotfiles);
    HomeSummary {
        entries: entries.len(),
        unknown: entries.iter().filter(|e| e.owner == Owner::Unknown).count(),
        orphans: entries.iter().filter(|e| e.orphan).count(),
        drifted: tracked
            .iter()
            .filter(|p| track::state(p) != track::State::Linked)
            .count(),
        tracked: tracked.len(),
    }
}

// ---------------------------------------------------------------- add

pub fn cmd_add(raw: &[String]) -> Result<ExitCode, String> {
    if raw.is_empty() {
        return Err(
            "nothing to add (e.g. `graft add node@24 npm:pnpm apt:htop dnf:htop cargo:cargo-nextest`)"
                .into(),
        );
    }
    let specs = raw
        .iter()
        .map(|s| Spec::parse(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ctx = Ctx::open(true)?;

    let apt_pkgs: Vec<String> = specs
        .iter()
        .filter_map(|s| match s {
            Spec::Apt(p) => Some(p.clone()),
            _ => None,
        })
        .collect();
    if !apt_pkgs.is_empty() {
        apt("install", &apt_pkgs)?;
        for p in apt_pkgs {
            ctx.record(&Spec::Apt(p))?;
        }
    }
    let dnf_pkgs: Vec<String> = specs
        .iter()
        .filter_map(|s| match s {
            Spec::Dnf(p) => Some(p.clone()),
            _ => None,
        })
        .collect();
    if !dnf_pkgs.is_empty() {
        dnf_install(&dnf_pkgs, &ctx.world.dnf_removed)?;
        for p in dnf_pkgs {
            ctx.record(&Spec::Dnf(p))?;
        }
    }

    for spec in &specs {
        match spec {
            Spec::Apt(_) | Spec::Dnf(_) => {}
            Spec::DnfRemoved(p) => {
                dnf("remove", std::slice::from_ref(p))?;
                ctx.record(spec)?;
            }
            Spec::Node(v) => {
                let version = node::install_node(&ctx.dirs, &ctx.profile, &mut ctx.state, v)?;
                println!(
                    "INSTALLED Node.js {} as the default node/npm/npx (node@{})",
                    version, v
                );
                ctx.record(spec)?;
            }
            Spec::Npm(s) => add_npm(&mut ctx, s)?,
            Spec::Install(o) => {
                install_origin(&ctx, o)?;
                ctx.record(spec)?;
            }
            Spec::Cargo(s) => {
                run(
                    Command::new("cargo").arg("install").arg(s),
                    &format!("cargo install {}", s),
                )?;
                ctx.record(spec)?;
            }
            Spec::Vendor(name) => {
                let preset = presets::find(name);
                let installed = preset.is_some_and(|p| p.is_installed())
                    || inventory::user_bin_dirs()
                        .iter()
                        .any(|d| d.join(name).is_file());
                if !installed {
                    let installer = ctx
                        .world
                        .vendor
                        .get(name)
                        .map(|v| v.installer.clone())
                        .filter(|i| !i.is_empty())
                        .or_else(|| preset.map(|p| p.installer.to_string()).filter(|i| !i.is_empty()))
                        .ok_or_else(|| {
                            format!(
                                "graft does not know how to install '{}': install it yourself, then `graft adopt {}` (add `--installer '<command>'` so `graft apply` can reinstall it)",
                                name, name
                            )
                        })?;
                    sh(&installer, &format!("installing {}", name))?;
                }
                adopt_vendor(&mut ctx, name, &AdoptOpts::default())?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn add_npm(ctx: &mut Ctx, spec: &str) -> Result<(), String> {
    let node_version = ctx.default_node_version()?;
    let st = node::install_npm(&ctx.dirs, &ctx.profile, &mut ctx.state, spec, &node_version)?;
    println!(
        "INSTALLED npm:{} {} on Node.js {} -> {}",
        npm_name(spec),
        st.version,
        st.node_version,
        st.bins.join(", ")
    );
    ctx.record(&Spec::Npm(spec.to_string()))
}

// ---------------------------------------------------------------- adopt / forget

#[derive(Default)]
pub struct AdoptOpts {
    pub installer: Option<String>,
    pub uninstall: Option<String>,
    pub owns: Vec<String>,
    pub data: Vec<String>,
}

fn adopt_vendor(ctx: &mut Ctx, name: &str, opts: &AdoptOpts) -> Result<(), String> {
    let mut entry = match ctx.world.vendor.get(name) {
        Some(e) => e.clone(),
        None => {
            if let Some(p) = presets::find(name) {
                p.entry()
            } else {
                let found = inventory::user_bin_dirs()
                    .into_iter()
                    .map(|d| d.join(name))
                    .find(|p| p.is_file());
                match (found, opts.owns.is_empty()) {
                    (Some(path), _) => {
                        let target = std::fs::canonicalize(&path).unwrap_or(path.clone());
                        VendorEntry {
                            owns: inventory::guess_owns(&inventory::UserBin {
                                name: name.to_string(),
                                path,
                                target,
                            }),
                            ..Default::default()
                        }
                    }
                    (None, false) => VendorEntry::default(),
                    (None, true) => {
                        return Err(format!(
                            "'{}' is not a known tool and no executable named '{}' is in {}; pass --owns <path>",
                            name,
                            name,
                            inventory::user_bin_dirs()
                                .iter()
                                .map(|d| contract_home(d))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                    }
                }
            }
        }
    };
    if let Some(ref i) = opts.installer {
        entry.installer = i.clone();
    }
    if let Some(ref u) = opts.uninstall {
        entry.uninstall = u.clone();
    }
    if !opts.owns.is_empty() {
        entry.owns = opts
            .owns
            .iter()
            .map(|p| contract_home(&expand_home(p)))
            .collect();
    }
    if !opts.data.is_empty() {
        entry.data = opts
            .data
            .iter()
            .map(|p| contract_home(&expand_home(p)))
            .collect();
    }
    println!(
        "ADOPTED {} (owns: {})",
        name,
        if entry.owns.is_empty() {
            "-".into()
        } else {
            entry.owns.join(", ")
        }
    );
    if !entry.owns.is_empty()
        && !entry
            .owns
            .iter()
            .any(|o| expand_home(o).symlink_metadata().is_ok())
    {
        println!("  note: not installed on this machine yet; `graft apply` installs it");
    }
    if entry.installer.is_empty() {
        println!(
            "  note: no installer recorded; `graft adopt {} --installer '<command>'` lets `graft apply` reinstall it",
            name
        );
    }
    ctx.world.vendor.insert(name.to_string(), entry);
    println!("  recorded {} in {}", name, contract_home(&ctx.path));
    ctx.save()
}

pub fn cmd_adopt(raw: &[String], all: bool, opts: AdoptOpts) -> Result<ExitCode, String> {
    if raw.is_empty() && !all {
        return Err("nothing to adopt (e.g. `graft adopt claude`, `graft adopt apt:gh`, `graft adopt dnf:gh`, or `graft adopt --all`)".into());
    }
    let has_flags = opts.installer.is_some()
        || opts.uninstall.is_some()
        || !opts.owns.is_empty()
        || !opts.data.is_empty();
    if has_flags && (all || raw.len() != 1) {
        return Err("--installer/--uninstall/--owns/--data apply to exactly one tool".into());
    }
    let mut ctx = Ctx::open(true)?;
    let mut specs = raw
        .iter()
        .map(|s| Spec::parse(s))
        .collect::<Result<Vec<_>, _>>()?;

    if all {
        let inv = Inventory::collect();
        let report = build_report(&ctx, &inv);
        for (kind, item, _) in &report.untracked {
            match kind.as_str() {
                "apt" => specs.push(Spec::Apt(item.clone())),
                "dnf" => specs.push(Spec::parse(&format!("dnf:{}", item))?),
                "cargo" => specs.push(Spec::Cargo(item.clone())),
                "install" => specs.push(Spec::Install(item.clone())),
                "tool" => specs.push(Spec::Vendor(
                    item.split(' ').next().unwrap_or(item).to_string(),
                )),
                _ => {}
            }
        }
        let skipped: Vec<_> = report
            .untracked
            .iter()
            .filter(|(k, _, _)| k == "bin" || k == "npm -g")
            .map(|(_, w, h)| format!("{} ({})", w, h))
            .collect();
        if !skipped.is_empty() {
            println!(
                "Not adopted automatically (decide one by one): {}",
                skipped.join(", ")
            );
        }
        if specs.is_empty() {
            println!("Nothing untracked to adopt.");
            return Ok(ExitCode::SUCCESS);
        }
    }

    let installed = inventory::Inventory::collect();
    for spec in &specs {
        match spec {
            Spec::Apt(p) => {
                if !installed.apt_installed.contains(p) {
                    return Err(format!("apt package '{}' is not installed (use `graft add apt:{}`)", p, p));
                }
                println!("ADOPTED apt:{}", p);
                ctx.record(spec)?;
            }
            Spec::Dnf(p) => {
                if !dnf_entry_installed(&installed, p) {
                    let what = if p.starts_with('@') { "dnf group" } else { "dnf package" };
                    return Err(format!("{} '{}' is not installed (use `graft add dnf:{}`)", what, p, p));
                }
                println!("ADOPTED dnf:{}", p);
                ctx.record(spec)?;
            }
            Spec::DnfRemoved(p) => {
                if installed.rpm_installed.contains(p) {
                    return Err(format!(
                        "dnf package '{}' is still installed (`graft remove dnf:{}` removes it and records that)",
                        p, p
                    ));
                }
                println!("ADOPTED dnf:-{} (left out of the base)", p);
                ctx.record(spec)?;
            }
            Spec::Install(o) => {
                if !profile_origins(&ctx.profile).contains_key(o) {
                    return Err(format!(
                        "nothing in the graft profile was installed from '{}' (see `graft profile list`)",
                        o
                    ));
                }
                println!("ADOPTED install:{}", o);
                ctx.record(spec)?;
            }
            Spec::Cargo(c) => {
                if !installed.cargo.contains_key(cargo_name(c)) {
                    return Err(format!("crate '{}' is not installed with cargo (use `graft add cargo:{}`)", c, c));
                }
                println!("ADOPTED cargo:{}", c);
                ctx.record(spec)?;
            }
            Spec::Npm(p) => {
                return Err(format!(
                    "npm tools are installed by graft itself: `graft add npm:{}` (then remove the host copy with `GRAFT_NPM_PASSTHROUGH=1 npm uninstall -g {}`)",
                    p, npm_name(p)
                ))
            }
            Spec::Node(v) => return Err(format!("Node.js is installed by graft itself: `graft add node@{}`", v)),
            Spec::Vendor(name) => adopt_vendor(&mut ctx, name, &opts)?,
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_forget(raw: &[String]) -> Result<ExitCode, String> {
    let specs = raw
        .iter()
        .map(|s| Spec::parse(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mut ctx = Ctx::open(true)?;
    for spec in &specs {
        if ctx.world.remove(spec) {
            println!(
                "FORGOT {} (left installed; only the record changed)",
                spec.display()
            );
            if matches!(spec, Spec::Npm(_) | Spec::Node(_)) {
                println!("  note: graft still manages it; `graft apply` removes it, `graft remove` does it now");
            }
        } else {
            println!("{} is not in the record", spec.display());
        }
    }
    world::save(&ctx.path, &ctx.world)?;
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- remove

/// Whether `graft remove <name>` means a world entry rather than a `graft install` package.
pub fn remove_targets_world(name: &str) -> bool {
    if name.contains(':') || name.starts_with("node@") {
        return true;
    }
    let Ok(store) = Store::open(Store::default_root()) else {
        return false;
    };
    let Ok(profile) = ProfileManager::open(&store) else {
        return false;
    };
    if profile.load_current_manifest().installed.contains_key(name) && name != "node" {
        return false;
    }
    let w = world::load(&world::world_path()).unwrap_or_default();
    name == "node"
        || w.vendor.contains_key(name)
        || presets::find(name).is_some_and(|p| p.is_installed())
}

pub fn cmd_remove(raw: &str, yes: bool, purge: bool) -> Result<ExitCode, String> {
    let spec = Spec::parse(raw)?;
    let mut ctx = Ctx::open(true)?;
    // Recorded once the entry itself is dropped (a group member's removal).
    let mut then_record: Option<Spec> = None;
    match &spec {
        Spec::Install(o) => {
            let origins = profile_origins(&ctx.profile);
            match origins.get(o) {
                Some(name) => {
                    let (gen, bins) = ctx.profile.remove_package(name)?;
                    println!(
                        "REMOVED '{}' -> profile generation #{} (removed bins: {:?})",
                        name, gen, bins
                    );
                }
                None if ctx.world.contains(&spec) => {}
                None => return Err(format!("nothing was installed from '{}'", o)),
            }
        }
        Spec::Node(_) => {
            node::remove_node(&ctx.dirs, &ctx.profile, &mut ctx.state);
            println!(
                "REMOVED the default Node.js (npm tools keep the release they were installed with)"
            );
        }
        Spec::Npm(s) => {
            let name = npm_name(s).to_string();
            if !ctx.state.npm.contains_key(&name) && !ctx.world.contains(&spec) {
                return Err(format!("npm:{} is not installed by graft", name));
            }
            node::remove_npm(&ctx.dirs, &ctx.profile, &mut ctx.state, &name);
            println!("REMOVED npm:{}", name);
        }
        Spec::Cargo(c) => {
            run(
                Command::new("cargo").arg("uninstall").arg(cargo_name(c)),
                &format!("cargo uninstall {}", c),
            )?;
            println!("REMOVED cargo:{}", c);
        }
        Spec::Apt(p) => {
            // Entries named after the package (`~/.config/<pkg>`) are matched to it by name
            // while it is installed; remember them before it goes.
            let named: Vec<PathBuf> = if purge {
                super::home_files::scan(false)
                    .map(|(_, es)| {
                        es.into_iter()
                            .filter(|e| e.owner == graft_world::dotfiles::Owner::Apt(p.clone()))
                            .map(|e| e.path)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            apt(
                if purge { "purge" } else { "remove" },
                std::slice::from_ref(p),
            )?;
            println!("REMOVED apt:{}", p);
            if purge {
                let mut left = named;
                left.extend(pkg_leftovers("apt", p));
                let left = top_level_existing(left);
                if !left.is_empty() {
                    println!("Its files in your home:");
                    for x in &left {
                        println!("  trash    {}", contract_home(x));
                    }
                    if confirm("Move them to the trash?", yes)? {
                        trash_paths(&left, &format!("graft remove apt:{} --purge", p))?;
                    }
                }
            }
        }
        Spec::Dnf(g) if g.starts_with('@') => {
            if !confirm(
                &format!(
                    "Remove the dnf group {} and every package it brought in?",
                    g
                ),
                yes,
            )? {
                return Err("aborted".into());
            }
            dnf("remove", std::slice::from_ref(g))?;
            println!("REMOVED dnf:{}", g);
        }
        Spec::DnfRemoved(p) => {
            dnf_install(std::slice::from_ref(p), &[])?;
            println!("REINSTALLED {} (no longer left out of the base)", p);
        }
        Spec::Dnf(p) => {
            // dnf has no purge: `--purge` removes the package, then offers to trash what it left
            // in your home.
            let named: Vec<PathBuf> = if purge {
                super::home_files::scan(false)
                    .map(|(_, es)| {
                        es.into_iter()
                            .filter(|e| e.owner == graft_world::dotfiles::Owner::Dnf(p.clone()))
                            .map(|e| e.path)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            dnf("remove", std::slice::from_ref(p))?;
            println!("REMOVED dnf:{}", p);
            // A package an installed group brought in: record that it is left out on purpose,
            // or `graft apply` on a new machine would install it with the group.
            if inventory::DnfComps::load(Path::new(inventory::LIBDNF5_STATE)).brought_in(p) {
                then_record = Some(Spec::DnfRemoved(p.clone()));
            }
            if purge {
                let mut left = named;
                left.extend(pkg_leftovers("dnf", p));
                let left = top_level_existing(left);
                if !left.is_empty() {
                    println!("Its files in your home:");
                    for x in &left {
                        println!("  trash    {}", contract_home(x));
                    }
                    if confirm("Move them to the trash?", yes)? {
                        trash_paths(&left, &format!("graft remove dnf:{} --purge", p))?;
                    }
                }
            }
        }
        Spec::Vendor(name) => {
            let entry = ctx
                .world
                .vendor
                .get(name)
                .cloned()
                .or_else(|| presets::find(name).map(|p| p.entry()))
                .ok_or_else(|| {
                    format!(
                        "'{}' is neither installed by `graft install` nor a tool in the record",
                        name
                    )
                })?;
            let claimed: Vec<String> = ctx
                .world
                .files
                .iter()
                .filter(|(_, owner)| *owner == name)
                .map(|(p, _)| p.clone())
                .collect();
            remove_vendor(name, &entry, &claimed, yes, purge)?;
            if purge {
                for p in &claimed {
                    ctx.world.files.remove(p);
                }
            }
        }
    }
    if ctx.world.remove(&spec) {
        println!(
            "  removed {} from {}",
            spec.display(),
            contract_home(&ctx.path)
        );
    }
    if let Some(s) = then_record {
        if ctx.world.insert(&s) {
            println!(
                "  recorded {} in {} (a group brought it in; `graft apply` leaves it out)",
                s.display(),
                contract_home(&ctx.path)
            );
        }
    }
    ctx.save()?;
    Ok(ExitCode::SUCCESS)
}

/// Drops paths that do not exist or sit inside another listed path.
fn top_level_existing(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.retain(|p| p.symlink_metadata().is_ok());
    paths.sort();
    paths.dedup();
    let roots = paths.clone();
    paths.retain(|p| !roots.iter().any(|r| r != p && p.starts_with(r)));
    paths
}

/// Moves files to graft's trash (`graft home restore` brings them back).
pub(crate) fn trash_paths(paths: &[PathBuf], reason: &str) -> Result<(), String> {
    if paths.is_empty() {
        return Ok(());
    }
    let trash = graft_world::trash::Trash::open(&Store::default_root());
    let batch = trash.put(paths, reason)?;
    let bytes: u64 = batch.items.iter().map(|i| i.size).sum();
    let n = batch.items.len();
    println!(
        "  moved {} entr{} ({}) to the trash as {}: `graft home restore {}` puts {} back, `graft home empty-trash` frees the space",
        n,
        if n == 1 { "y" } else { "ies" },
        graft_world::dotfiles::human_size(bytes),
        batch.id,
        batch.id,
        if n == 1 { "it" } else { "them" }
    );
    Ok(())
}

fn remove_vendor(
    name: &str,
    entry: &VendorEntry,
    claimed: &[String],
    yes: bool,
    purge: bool,
) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if entry.uninstall.is_empty() {
        paths.extend(entry.owns.iter().map(|p| expand_home(p)));
    }
    if purge {
        paths.extend(entry.data.iter().map(|p| expand_home(p)));
        paths.extend(claimed.iter().map(|p| expand_home(p)));
    }
    let paths = top_level_existing(paths);
    for p in &paths {
        if is_protected(p) {
            return Err(format!(
                "refusing to remove {} for '{}' (outside $HOME or a shared directory); fix its `owns`/`data` in the record",
                p.display(),
                name
            ));
        }
    }
    if entry.uninstall.is_empty() && paths.is_empty() {
        println!("Nothing of '{}' is left on disk.", name);
        return Ok(());
    }
    println!("Removing {}:", name);
    if !entry.uninstall.is_empty() {
        println!("  run      {}", entry.uninstall);
    }
    for p in &paths {
        println!("  trash    {}", contract_home(p));
    }
    if !purge {
        let kept: Vec<String> = entry
            .data
            .iter()
            .chain(claimed)
            .filter(|p| expand_home(p).symlink_metadata().is_ok())
            .cloned()
            .collect();
        if !kept.is_empty() {
            println!(
                "  keep     {} (add --purge to remove settings too)",
                kept.join(", ")
            );
        }
    }
    if !confirm("Proceed?", yes)? {
        return Err("aborted".into());
    }
    if !entry.uninstall.is_empty() {
        sh(&entry.uninstall, &format!("uninstalling {}", name))?;
    }
    // The uninstaller may already have deleted some of them.
    let paths = top_level_existing(paths);
    trash_paths(
        &paths,
        &format!(
            "graft remove {}{}",
            name,
            if purge { " --purge" } else { "" }
        ),
    )?;
    println!("REMOVED {}", name);
    Ok(())
}

/// After `apt purge <pkg>` / `dnf remove <pkg>`: home entries that only that package explained.
/// `kind` is the claim prefix (`apt`, `dnf`).
fn pkg_leftovers(kind: &str, pkg: &str) -> Vec<PathBuf> {
    use graft_world::catalog;
    use graft_world::dotfiles::Owner;
    let Ok((_, entries)) = super::home_files::scan(false) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|e| e.orphan)
        .filter(|e| match &e.owner {
            Owner::Claimed(l) => {
                l.strip_prefix(kind).and_then(|r| r.strip_prefix(':')) == Some(pkg)
            }
            Owner::Group(g) => catalog::GROUPS
                .iter()
                .any(|gr| gr.label == g && gr.pkgs.contains(&pkg)),
            _ => false,
        })
        .map(|e| e.path)
        .collect()
}

// ---------------------------------------------------------------- apply

pub fn cmd_apply(dry_run: bool, yes: bool) -> Result<ExitCode, String> {
    let mut ctx = Ctx::open(!dry_run)?;
    let w = ctx.world.clone();
    let inv = Inventory::collect();
    let cargo = cargo_installed();

    let node_todo = w.node.clone().filter(|spec| match ctx.state.node {
        Some(ref n) => n.spec != *spec || !ctx.dirs.node_dir(&n.version).join("bin/node").is_file(),
        None => true,
    });
    let npm_todo: Vec<String> = w
        .npm
        .iter()
        .filter(|s| match ctx.state.npm.get(npm_name(s)) {
            Some(st) => st.spec != **s || !ctx.dirs.npm_prefix(npm_name(s)).exists(),
            None => true,
        })
        .cloned()
        .collect();
    let npm_extra: Vec<String> = ctx
        .state
        .npm
        .keys()
        .filter(|n| !w.npm.iter().any(|s| npm_name(s) == n.as_str()))
        .cloned()
        .collect();
    let node_extra = w.node.is_none() && ctx.state.node.is_some();
    let apt_todo: Vec<String> = w
        .apt
        .iter()
        .filter(|p| !inv.apt_installed.contains(*p))
        .cloned()
        .collect();
    let dnf_todo: Vec<String> = w
        .dnf
        .iter()
        .filter(|p| !dnf_entry_installed(&inv, p))
        .cloned()
        .collect();
    let dnf_remove_todo: Vec<String> = w
        .dnf_removed
        .iter()
        .filter(|p| inv.rpm_installed.contains(*p))
        .cloned()
        .collect();
    let origins = profile_origins(&ctx.profile);
    let install_todo: Vec<String> = w
        .install
        .iter()
        .filter(|o| !origins.contains_key(*o))
        .cloned()
        .collect();
    let cargo_todo: Vec<String> = w
        .cargo
        .iter()
        .filter(|c| !cargo.contains_key(cargo_name(c)))
        .cloned()
        .collect();
    let vendor_todo: Vec<(String, VendorEntry)> = w
        .vendor
        .iter()
        .filter(|(_, v)| {
            !v.owns.is_empty()
                && !v
                    .owns
                    .iter()
                    .any(|o| expand_home(o).symlink_metadata().is_ok())
        })
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();

    let mut plan = Vec::new();
    if let Some(ref s) = node_todo {
        plan.push(format!("install  node@{}", s));
    }
    if node_extra {
        plan.push("remove   default Node.js (not in the record)".into());
    }
    plan.extend(npm_todo.iter().map(|s| format!("install  npm:{}", s)));
    plan.extend(
        npm_extra
            .iter()
            .map(|s| format!("remove   npm:{} (not in the record)", s)),
    );
    if !apt_todo.is_empty() {
        plan.push(format!("install  apt: {}", apt_todo.join(" ")));
    }
    if !dnf_todo.is_empty() {
        plan.push(format!("install  dnf: {}", dnf_todo.join(" ")));
    }
    if !dnf_remove_todo.is_empty() {
        plan.push(format!(
            "remove   dnf: {} (left out of the base in the record)",
            dnf_remove_todo.join(" ")
        ));
    }
    plan.extend(cargo_todo.iter().map(|s| format!("install  cargo:{}", s)));
    plan.extend(
        install_todo
            .iter()
            .map(|o| format!("install  {} (graft install)", o)),
    );
    for (n, v) in &vendor_todo {
        if v.installer.is_empty() {
            plan.push(format!(
                "skip     {} (missing, but no installer recorded)",
                n
            ));
        } else {
            plan.push(format!("install  {}: {}", n, v.installer));
        }
    }

    // Tracked dotfiles: link what is not linked. A home copy older than the repository's (a
    // fresh machine's default ~/.bashrc) is replaced; a newer one (a program rewrote it) is kept
    // and left to `graft home sync`.
    use graft_world::track::{self, State};
    let mut link_todo: Vec<(PathBuf, bool)> = Vec::new(); // (path, replaces a home copy)
    let mut drift_kept: Vec<PathBuf> = Vec::new();
    for p in track::tracked_paths(&w.dotfiles) {
        match track::state(&p) {
            State::Unlinked => link_todo.push((p, false)),
            State::Drifted => {
                let repo = track::repo_path_for(&p)?;
                let is_link =
                    std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink());
                if !is_link && track::newest_mtime(&p) > track::newest_mtime(&repo) {
                    drift_kept.push(p);
                } else {
                    link_todo.push((p, true));
                }
            }
            State::Linked | State::Lost => {}
        }
    }
    for (p, replaces) in &link_todo {
        plan.push(if *replaces {
            format!(
                "link     {} (the current one goes to the trash)",
                contract_home(p)
            )
        } else {
            format!("link     {}", contract_home(p))
        });
    }
    for p in &drift_kept {
        plan.push(format!(
            "keep     {} (newer than the repository copy: `graft home sync` takes it in)",
            contract_home(p)
        ));
    }
    let only_kept = drift_kept.len() == plan.len();

    if plan.is_empty() || only_kept {
        for p in &plan {
            println!("  {}", p);
        }
        println!("This machine already matches {}.", contract_home(&ctx.path));
        return Ok(ExitCode::SUCCESS);
    }
    println!("Plan for {}:", contract_home(&ctx.path));
    for p in &plan {
        println!("  {}", p);
    }
    if dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    let replaces = link_todo.iter().any(|(_, r)| *r);
    let installers = !vendor_todo.iter().all(|(_, v)| v.installer.is_empty());
    let removes = !dnf_remove_todo.is_empty();
    if (installers || replaces || removes)
        && !confirm(
            if installers && removes {
                "Run the installers and removals above?"
            } else if installers {
                "Run the installers above?"
            } else if removes {
                "Remove the packages above?"
            } else {
                "Replace the files above with their tracked copies?"
            },
            yes,
        )?
    {
        return Err("aborted".into());
    }

    if let Some(spec) = node_todo {
        let v = node::install_node(&ctx.dirs, &ctx.profile, &mut ctx.state, &spec)?;
        println!("INSTALLED Node.js {} (node@{})", v, spec);
        ctx.save()?;
    }
    if node_extra {
        node::remove_node(&ctx.dirs, &ctx.profile, &mut ctx.state);
        println!("REMOVED the default Node.js");
    }
    for s in &npm_todo {
        add_npm(&mut ctx, s)?;
    }
    for n in &npm_extra {
        node::remove_npm(&ctx.dirs, &ctx.profile, &mut ctx.state, n);
        println!("REMOVED npm:{}", n);
    }
    if !apt_todo.is_empty() {
        apt("install", &apt_todo)?;
    }
    if !dnf_todo.is_empty() {
        dnf_install(&dnf_todo, &w.dnf_removed)?;
    }
    if !dnf_remove_todo.is_empty() {
        dnf("remove", &dnf_remove_todo)?;
    }
    for o in &install_todo {
        install_origin(&ctx, o)?;
    }
    for c in &cargo_todo {
        run(
            Command::new("cargo").arg("install").arg(c),
            &format!("cargo install {}", c),
        )?;
    }
    for (n, v) in &vendor_todo {
        if !v.installer.is_empty() {
            sh(&v.installer, &format!("installing {}", n))?;
        }
    }
    if !link_todo.is_empty() {
        let trash = graft_world::trash::Trash::open(&Store::default_root());
        for (p, _) in &link_todo {
            track::link_from_repo(p, &trash, "graft apply (replaced by a tracked dotfile)")?;
            println!("LINKED {}", contract_home(p));
        }
    }
    ctx.save()?;
    println!("Applied {}.", contract_home(&ctx.path));
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- upgrade

/// The newest version npm would install for `spec` (`npm view <spec> version --json`).
fn npm_latest(node_version: &str, dirs: &WorldDirs, spec: &str) -> Option<String> {
    let bin = dirs.node_dir(node_version).join("bin");
    let out = Command::new(bin.join("npm"))
        .args(["view", spec, "version", "--json"])
        .env("GRAFT_NPM_PASSTHROUGH", "1")
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    match serde_json::from_slice::<serde_json::Value>(&out.stdout).ok()? {
        serde_json::Value::String(v) => Some(v),
        serde_json::Value::Array(vs) => vs.last()?.as_str().map(str::to_string),
        _ => None,
    }
}

/// `graft upgrade` for what graft manages itself: the default Node.js (re-resolving `node@24` to
/// the newest 24.x) and global npm tools (newer versions, and moving onto the default Node.js).
/// `only` limits it to `node` or one `npm:<pkg>`.
pub fn cmd_upgrade_world(only: Option<&str>) -> Result<(), String> {
    let mut ctx = Ctx::open(true)?;
    let want_node = matches!(only, None | Some("node"));
    let only_npm = only.and_then(|o| o.strip_prefix("npm:")).map(npm_name);
    if let Some(name) = only_npm {
        if !ctx.world.npm.iter().any(|s| npm_name(s) == name) {
            return Err(format!("npm:{} is not in the world record", name));
        }
    }

    if want_node {
        if let Some(spec) = ctx.world.node.clone() {
            match node::resolve_node_version(&spec) {
                Ok(latest) => {
                    let current = ctx.state.node.as_ref().map(|n| n.version.clone());
                    if current.as_deref() == Some(latest.as_str()) {
                        println!("node@{}: {} is the newest", spec, latest);
                    } else {
                        let v = node::install_node(&ctx.dirs, &ctx.profile, &mut ctx.state, &spec)?;
                        println!(
                            "UPGRADED Node.js {} -> {} (node@{})",
                            current.unwrap_or_else(|| "-".into()),
                            v,
                            spec
                        );
                        ctx.save()?;
                    }
                }
                Err(e) if only.is_none() => eprintln!("warning: node@{}: {}", spec, e),
                Err(e) => return Err(e),
            }
        } else if only == Some("node") {
            return Err("no default Node.js in the world record (`graft add node@lts`)".into());
        }
    }

    if only.is_some() && only_npm.is_none() {
        return Ok(());
    }
    let default_node = ctx.state.node.as_ref().map(|n| n.version.clone());
    let specs: Vec<String> = ctx
        .world
        .npm
        .iter()
        .filter(|s| only_npm.is_none_or(|n| npm_name(s) == n))
        .cloned()
        .collect();
    for spec in specs {
        let name = npm_name(&spec).to_string();
        let st = ctx.state.npm.get(&name).cloned();
        let on_default = st
            .as_ref()
            .map(|s| Some(&s.node_version) == default_node.as_ref());
        let latest = default_node
            .as_deref()
            .and_then(|v| npm_latest(v, &ctx.dirs, &spec));
        let up_to_date = matches!(
            (&st, &latest, on_default),
            (Some(s), Some(l), Some(true)) if s.version == *l
        );
        if up_to_date {
            println!("npm:{}: {} is the newest", name, latest.unwrap_or_default());
            continue;
        }
        let before = st.map(|s| format!("{} on node {}", s.version, s.node_version));
        add_npm(&mut ctx, &spec)?;
        if let Some(b) = before {
            println!("  (was {})", b);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- npm shim

const NPM_INSTALL: &[&str] = &[
    "install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall",
    "add",
];
const NPM_UNINSTALL: &[&str] = &["uninstall", "un", "unlink", "remove", "rm", "r"];
const NPM_UPDATE: &[&str] = &["update", "up", "upgrade", "udpate"];
const NPM_LIST: &[&str] = &["ls", "list", "la", "ll"];

/// Splits npm arguments into (subcommand, package operands), skipping flags.
/// npm options that take a value as the next argument (`--registry URL`).
const NPM_VALUE_FLAGS: &[&str] = &[
    "registry",
    "prefix",
    "cache",
    "userconfig",
    "globalconfig",
    "tag",
    "loglevel",
    "otp",
    "workspace",
    "w",
    "scope",
    "before",
    "omit",
    "include",
    "install-strategy",
    "location",
    "cafile",
    "ca",
    "proxy",
    "https-proxy",
    "noproxy",
    "fetch-timeout",
    "fetch-retries",
    "node-options",
    "script-shell",
];

/// npm arguments split into the subcommand, the package operands, and the options as npm config
/// settings (`--registry X` -> `("registry", "X")`, `--save-exact` -> `("save-exact", "true")`).
/// `-g` / `--global` / `--location=global` are dropped: they are what brought npm here.
pub struct NpmArgs {
    pub sub: Option<String>,
    pub operands: Vec<String>,
    pub config: Vec<(String, String)>,
}

pub fn split_npm_args(args: &[String]) -> NpmArgs {
    let mut out = NpmArgs {
        sub: None,
        operands: Vec::new(),
        config: Vec::new(),
    };
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        if a == "--" {
            out.operands.extend(it.by_ref().cloned());
            break;
        }
        let Some(flag) = a.strip_prefix("--").or_else(|| a.strip_prefix('-')) else {
            if out.sub.is_none() {
                out.sub = Some(a.clone());
            } else {
                out.operands.push(a.clone());
            }
            continue;
        };
        if matches!(flag, "g" | "global" | "location=global") {
            continue;
        }
        let (key, value) = match flag.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None if NPM_VALUE_FLAGS.contains(&flag) => {
                (flag.to_string(), it.next().cloned().unwrap_or_default())
            }
            None => match flag.strip_prefix("no-") {
                Some(k) => (k.to_string(), "false".to_string()),
                None => (flag.to_string(), "true".to_string()),
            },
        };
        out.config.push((key, value));
    }
    out
}

/// Hands npm options to the npm graft runs, as `npm_config_<key>` environment variables.
fn export_npm_config(config: &[(String, String)]) {
    for (k, v) in config {
        if k.len() == 1 || matches!(k.as_str(), "prefix" | "location") {
            continue; // short flags are ambiguous; the prefix is graft's to choose
        }
        std::env::set_var(format!("npm_config_{}", k.replace('-', "_")), v);
    }
}

pub fn cmd_npm_global(args: &[String]) -> Result<ExitCode, String> {
    let parsed = split_npm_args(args);
    export_npm_config(&parsed.config);
    let pkgs = parsed.operands;
    let sub = parsed.sub.unwrap_or_default();
    let s = sub.as_str();
    if NPM_INSTALL.contains(&s) {
        if pkgs.is_empty() {
            return Err("graft: `npm install -g` without a package installs the current folder; run it with GRAFT_NPM_PASSTHROUGH=1 if you really mean that".into());
        }
        let specs: Vec<String> = pkgs.iter().map(|p| format!("npm:{}", p)).collect();
        println!(
            "graft: recording `npm {} -g` as `graft add {}`",
            s,
            specs.join(" ")
        );
        return cmd_add(&specs);
    }
    if NPM_UNINSTALL.contains(&s) {
        for p in &pkgs {
            println!(
                "graft: recording `npm {} -g {}` as `graft remove npm:{}`",
                s, p, p
            );
            let _ = cmd_remove(&format!("npm:{}", p), true, false)?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut ctx = Ctx::open(false)?;
    if NPM_UPDATE.contains(&s) {
        drop(ctx);
        ctx = Ctx::open(true)?;
        let targets: Vec<String> = if pkgs.is_empty() {
            ctx.world.npm.clone()
        } else {
            pkgs.clone()
        };
        for t in targets {
            let spec = ctx
                .world
                .npm
                .iter()
                .find(|s| npm_name(s) == npm_name(&t))
                .cloned()
                .unwrap_or(t);
            add_npm(&mut ctx, &spec)?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if NPM_LIST.contains(&s) {
        println!(
            "graft-managed global npm tools ({}):",
            contract_home(&ctx.path)
        );
        if ctx.state.npm.is_empty() {
            println!("  (none) - `npm install -g <pkg>` adds one");
        }
        for (name, st) in &ctx.state.npm {
            println!(
                "  {}@{}  (node {}; bins: {})",
                name,
                st.version,
                st.node_version,
                st.bins.join(", ")
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    // Anything else (`npm root -g`, `npm outdated -g`, ...) goes to the default npm unchanged.
    let version = ctx
        .state
        .node
        .as_ref()
        .map(|n| n.version.clone())
        .ok_or("graft: no default Node.js (run `graft add node@lts`)")?;
    let bin = ctx.dirs.node_dir(&version).join("bin");
    let status = Command::new(bin.join("npm"))
        .args(args)
        .env("GRAFT_NPM_PASSTHROUGH", "1")
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .status()
        .map_err(|e| format!("running npm: {}", e))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnf_group_installs_leave_out_recorded_removals() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let removed = v(&["kmahjongg", "kpat"]);
        assert_eq!(
            dnf_install_args(&v(&["@kde-apps", "kpat"]), &removed),
            v(&["--exclude=kmahjongg", "install", "@kde-apps", "kpat"]),
            "a package asked for by name is not excluded"
        );
        assert_eq!(
            dnf_install_args(&v(&["htop"]), &removed),
            v(&["install", "htop"]),
            "no group, nothing to exclude"
        );
        assert_eq!(
            dnf_install_args(&v(&["@kde-pim"]), &[]),
            v(&["install", "@kde-pim"])
        );
    }

    #[test]
    fn npm_args_split() {
        let args: Vec<String> = ["install", "-g", "pnpm", "--save-exact", "@scope/x@1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let a = split_npm_args(&args);
        assert_eq!(a.sub.as_deref(), Some("install"));
        assert_eq!(
            a.operands,
            vec!["pnpm".to_string(), "@scope/x@1".to_string()]
        );
        assert_eq!(
            a.config,
            vec![("save-exact".to_string(), "true".to_string())]
        );
        let a = split_npm_args(&["-g".to_string(), "ls".to_string()]);
        assert_eq!(a.sub.as_deref(), Some("ls"));
        assert!(a.operands.is_empty() && a.config.is_empty());

        let args: Vec<String> = [
            "i",
            "--registry",
            "https://registry.example.invalid",
            "--location=global",
            "typescript",
            "--no-audit",
            "--tag=next",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let a = split_npm_args(&args);
        assert_eq!(
            a.operands,
            vec!["typescript".to_string()],
            "the URL is not a package"
        );
        assert_eq!(
            a.config,
            vec![
                (
                    "registry".to_string(),
                    "https://registry.example.invalid".to_string()
                ),
                ("audit".to_string(), "false".to_string()),
                ("tag".to_string(), "next".to_string()),
            ]
        );
    }

    #[test]
    fn protected_paths() {
        let home = home_dir();
        assert!(is_protected(&home));
        assert!(is_protected(&home.join(".local/bin")));
        assert!(is_protected(&home.join(".config")));
        assert!(is_protected(Path::new("/usr/bin")));
        assert!(!is_protected(&home.join(".local/share/claude")));
    }
}
