//! `graft yolo`: graft looks over the whole machine, proposes everything it would tidy up, and you
//! answer y/n. Nothing is done without a yes (or `--yes`), deletions go through graft's trash, and
//! each phase runs right after its questions so later phases see the result (a tool recorded in
//! phase 1 explains its dotfiles in phase 2).

use super::{home_files, world as world_cmd};
use graft_core::profile::ProfileManager;
use graft_core::store::Store;
use graft_world::dotfiles::{human_size, Kind, Owner};
use graft_world::trash::Trash;
use graft_world::{self as world, track};
use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone)]
enum Action {
    Adopt(String),
    AddNpm(String),
    Claim(PathBuf, String),
    Trash(PathBuf),
    SyncDotfiles,
    Apply,
    Upgrade,
    EmptyOldTrash,
    Gc,
}

impl Action {
    /// A stable name for the proposal, so `--only` can pick it out of a later scan.
    fn key(&self) -> String {
        match self {
            Action::Adopt(s) => format!("record:{}", s),
            Action::AddNpm(p) => format!("npm:{}", p),
            Action::Claim(p, o) => format!("claim:{}={}", p.display(), o),
            Action::Trash(p) => format!("trash:{}", p.display()),
            Action::SyncDotfiles => "relink".into(),
            Action::Apply => "apply".into(),
            Action::Upgrade => "upgrade".into(),
            Action::EmptyOldTrash => "empty-trash".into(),
            Action::Gc => "gc".into(),
        }
    }
}

struct Proposal {
    text: String,
    why: String,
    default_yes: bool,
    action: Action,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ask,
    Yes,
    DryRun,
}

enum Answer {
    Yes,
    No,
    All,
    Quit,
}

struct Asker<'a> {
    mode: Mode,
    /// With `--only`: the keys to accept; every other proposal is skipped.
    only: Option<BTreeSet<String>>,
    input: Box<dyn BufRead + 'a>,
}

impl Asker<'_> {
    fn ask(&mut self, p: &Proposal, n: usize, total: usize) -> Answer {
        let prompt = if p.default_yes {
            "[Y/n/a/q]"
        } else {
            "[y/N/a/q]"
        };
        print!("  ({}/{}) {}", n, total, p.text);
        if !p.why.is_empty() {
            print!("  -- {}", p.why);
        }
        match self.mode {
            Mode::DryRun => {
                println!();
                return Answer::No;
            }
            Mode::Yes => {
                if let Some(only) = &self.only {
                    if !only.contains(&p.action.key()) {
                        println!("  skip");
                        return Answer::No;
                    }
                }
                println!("  yes");
                return Answer::Yes;
            }
            Mode::Ask => {}
        }
        loop {
            print!("  {} ", prompt);
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if self.input.read_line(&mut line).unwrap_or(0) == 0 {
                println!();
                return Answer::Quit;
            }
            match line.trim().to_ascii_lowercase().as_str() {
                "" if p.default_yes => return Answer::Yes,
                "" => return Answer::No,
                "y" | "yes" => return Answer::Yes,
                "n" | "no" => return Answer::No,
                "a" | "all" => return Answer::All,
                "q" | "quit" => return Answer::Quit,
                _ => print!("    y = do it, n = skip, a = yes to the rest of this step, q = stop"),
            }
        }
    }
}

/// What the user typed for an entry graft cannot place.
enum Named {
    Owner(String),
    Skip,
    SkipRest,
    Quit,
}

impl Asker<'_> {
    /// Asks who owns `display`: a name claims it, Enter skips it.
    fn ask_owner(&mut self, display: &str, n: usize, total: usize) -> Named {
        loop {
            print!("  ({}/{}) {}  owner? ", n, total, display);
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if self.input.read_line(&mut line).unwrap_or(0) == 0 {
                println!();
                return Named::Quit;
            }
            match line.trim() {
                "" => return Named::Skip,
                "." => return Named::SkipRest,
                "q" => return Named::Quit,
                "?" => println!(
                    "    a tool (agy), apt:<package>, dnf:<package>, or any label (keep, mine); \
                     Enter = skip, . = skip the rest, q = stop"
                ),
                name => return Named::Owner(name.to_string()),
            }
        }
    }
}

/// Asks the owner of each entry graft cannot place. Returns the claims to make and the entries
/// left unnamed, or `None` on quit.
fn name_owners(
    asker: &mut Asker,
    title: &str,
    unknown: &[Unknown],
) -> Option<(Vec<Action>, Vec<String>)> {
    if unknown.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    if asker.mode != Mode::Ask {
        // Nobody to ask: leave them for `graft home claim`.
        return Some((Vec::new(), unknown.iter().map(|(_, d)| d.clone()).collect()));
    }
    println!();
    println!("{}", title);
    println!("  Type who each belongs to (a tool, apt:<package>, dnf:<package>, or a label such as keep); Enter skips, ? helps.");
    let mut claims = Vec::new();
    let mut left = Vec::new();
    let mut rest = false;
    for (i, (path, display)) in unknown.iter().enumerate() {
        if rest {
            left.push(display.clone());
            continue;
        }
        match asker.ask_owner(display, i + 1, unknown.len()) {
            Named::Owner(o) => claims.push(Action::Claim(path.clone(), o)),
            Named::Skip => left.push(display.clone()),
            Named::SkipRest => {
                rest = true;
                left.push(display.clone());
            }
            Named::Quit => return None,
        }
    }
    Some((claims, left))
}

/// Asks about every proposal of a phase; returns the accepted actions, or `None` on quit.
fn ask_phase(asker: &mut Asker, title: &str, proposals: &[Proposal]) -> Option<Vec<Action>> {
    if proposals.is_empty() {
        return Some(Vec::new());
    }
    println!();
    println!("{}", title);
    let mut accepted = Vec::new();
    let mut all = false;
    for (i, p) in proposals.iter().enumerate() {
        if all {
            println!("  ({}/{}) {}  yes", i + 1, proposals.len(), p.text);
            accepted.push(p.action.clone());
            continue;
        }
        match asker.ask(p, i + 1, proposals.len()) {
            Answer::Yes => accepted.push(p.action.clone()),
            Answer::No => {}
            Answer::All => {
                all = true;
                accepted.push(p.action.clone());
            }
            Answer::Quit => return None,
        }
    }
    Some(accepted)
}

fn run_actions(actions: Vec<Action>) -> Result<(), String> {
    let mut adopt = Vec::new();
    let mut trash = Vec::new();
    for a in actions {
        match a {
            Action::Adopt(spec) => adopt.push(spec),
            Action::Trash(p) => trash.push(p),
            Action::AddNpm(p) => {
                let _ = world_cmd::cmd_add(&[format!("npm:{}", p)])?;
            }
            Action::Claim(path, owner) => {
                let _ = home_files::cmd_home_claim(&path, &owner)?;
            }
            Action::SyncDotfiles => {
                let _ = home_files::cmd_home_sync(false)?;
            }
            Action::Apply => {
                let _ = world_cmd::cmd_apply(false, true)?;
            }
            Action::Upgrade => {
                let store = Store::open(Store::default_root())?;
                let profile = ProfileManager::open(&store)?;
                super::install::run_upgrade(None, &store, &profile)?;
                world_cmd::cmd_upgrade_world(None)?;
            }
            Action::EmptyOldTrash => {
                let _ = home_files::cmd_home_empty_trash(Some(30), true)?;
            }
            Action::Gc => {
                let _ = super::install::cmd_gc(false, None)?;
            }
        }
    }
    if !adopt.is_empty() {
        let _ = world_cmd::cmd_adopt(&adopt, false, world_cmd::AdoptOpts::default())?;
    }
    if !trash.is_empty() {
        let _ = home_files::cmd_home_clean(&trash, false, false, true)?;
    }
    Ok(())
}

fn phase_record() -> Result<Vec<Proposal>, String> {
    let report = world_cmd::current_report()?;
    let mut out = Vec::new();
    for (kind, item, _) in &report.untracked {
        let (spec, why, default_yes) = match kind.as_str() {
            "apt" => (format!("apt:{}", item), "you installed it with apt", true),
            "dnf" => (
                format!("dnf:{}", item),
                if item.starts_with('@') {
                    "the dnf group this system is built from"
                } else if item.starts_with('-') {
                    "a group brought it in and you removed it: `graft apply` leaves it out"
                } else {
                    "you installed it with dnf"
                },
                true,
            ),
            "cargo" => (
                format!("cargo:{}", item),
                "installed with cargo install",
                true,
            ),
            "install" => (
                format!("install:{}", item),
                "installed with graft install",
                true,
            ),
            "tool" => (
                item.split(' ').next().unwrap_or(item).to_string(),
                "a tool graft knows: records its installer and files",
                true,
            ),
            "bin" => (
                item.rsplit('/').next().unwrap_or(item).to_string(),
                "an executable nobody claims: records it and the files it points into",
                true,
            ),
            _ => continue,
        };
        out.push(Proposal {
            text: format!("record {}", spec),
            why: why.to_string(),
            default_yes,
            action: Action::Adopt(spec),
        });
    }
    Ok(out)
}

/// An entry graft cannot place: its path and how it is shown (`~/.gemini (124M)`).
type Unknown = (PathBuf, String);

/// Proposals for `$HOME`, and the entries whose owner graft cannot tell.
fn phase_home() -> Result<(Vec<Proposal>, Vec<Unknown>), String> {
    let (ctx, entries) = home_files::scan(true)?;
    let mut out = Vec::new();
    // Guessing an owner from creation times named the wrong program too often (a KDE file
    // created an hour after claude was installed is not claude's): the user names them.
    let unknown = entries
        .iter()
        .filter(|e| e.owner == Owner::Unknown)
        .map(|e| {
            (
                e.path.clone(),
                format!("{} ({})", e.display, human_size(e.size)),
            )
        })
        .collect();
    for e in entries.iter().filter(|e| e.orphan) {
        out.push(Proposal {
            text: format!("move {} ({}) to the trash", e.display, human_size(e.size)),
            why: e.note.clone().unwrap_or_else(|| "orphan".into()),
            default_yes: false,
            action: Action::Trash(e.path.clone()),
        });
    }
    let home_dir = world::home_dir();
    for (path, of) in graft_world::inventory::leftover_bins() {
        if !path.starts_with(&home_dir) {
            continue;
        }
        out.push(Proposal {
            text: format!(
                "move {} ({}) to the trash",
                world::contract_home(&path),
                human_size(graft_world::dotfiles::disk_usage(&path))
            ),
            why: format!("an old copy left behind by {} (an update or a backup)", of),
            default_yes: false,
            action: Action::Trash(path),
        });
    }
    let drifted: Vec<String> = track::tracked_paths(&ctx.world.dotfiles)
        .iter()
        .filter(|p| track::state(p) != track::State::Linked)
        .map(|p| world::contract_home(p))
        .collect();
    if !drifted.is_empty() {
        out.push(Proposal {
            text: format!("relink tracked dotfiles: {}", drifted.join(", ")),
            why: "a program replaced the link; this machine's copy goes into the repository".into(),
            default_yes: true,
            action: Action::SyncDotfiles,
        });
    }
    // Caches big enough to matter; programs regenerate them and the trash can restore them.
    // Orphans are already proposed above: asking twice about one path is confusing.
    let caches: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == Kind::Cache && e.size >= CACHE_MIN && !e.orphan)
        .collect();
    for e in caches {
        out.push(Proposal {
            text: format!(
                "move cache {} ({}) to the trash",
                e.display,
                human_size(e.size)
            ),
            why: format!("{}; regenerated on demand", e.owner.label()),
            default_yes: true,
            action: Action::Trash(e.path.clone()),
        });
    }
    // Caches that tools keep inside their own directories, outside ~/.cache.
    for (path, what) in tool_caches() {
        let size = graft_world::dotfiles::disk_usage(&path);
        if size < CACHE_MIN {
            continue;
        }
        out.push(Proposal {
            text: format!(
                "move cache {} ({}) to the trash",
                world::contract_home(&path),
                human_size(size)
            ),
            why: format!("{}; downloaded again when needed", what),
            default_yes: true,
            action: Action::Trash(path),
        });
    }
    Ok((out, unknown))
}

/// Caches smaller than this are not worth asking about.
const CACHE_MIN: u64 = 50 << 20;

/// Download caches that tools keep under their own directories (`~/.cargo`, `~/.npm`, ...),
/// which the `~/.cache` scan does not see. Only paths that exist.
fn tool_caches() -> Vec<(PathBuf, &'static str)> {
    let home = world::home_dir();
    let env_or = |var: &str, default: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(default))
    };
    let cargo = graft_world::inventory::cargo_home();
    let rustup = env_or("RUSTUP_HOME", ".rustup");
    let gopath = env_or("GOPATH", "go");
    [
        (cargo.join("registry/cache"), "cargo's downloaded crates"),
        (cargo.join("registry/src"), "cargo's unpacked crate sources"),
        (
            cargo.join("git/checkouts"),
            "cargo's git dependency checkouts",
        ),
        (rustup.join("downloads"), "rustup's downloads"),
        (rustup.join("tmp"), "rustup's temporary files"),
        (home.join(".npm/_cacache"), "npm's package cache"),
        (gopath.join("pkg/mod/cache"), "Go's module download cache"),
        (home.join(".gradle/caches"), "Gradle's caches"),
    ]
    .into_iter()
    .filter(|(p, _)| p.symlink_metadata().is_ok())
    .collect()
}

fn phase_install() -> Result<Vec<Proposal>, String> {
    let report = world_cmd::current_report()?;
    let mut out = Vec::new();
    if !report.missing.is_empty() {
        let list: Vec<String> = report
            .missing
            .iter()
            .map(|(k, w)| format!("{} {}", k, w))
            .collect();
        out.push(Proposal {
            text: format!(
                "install what the record lists but this machine lacks: {}",
                list.join(", ")
            ),
            why: "graft apply".into(),
            default_yes: false,
            action: Action::Apply,
        });
    }
    for (kind, item, _) in &report.untracked {
        if kind == "npm -g" {
            let pkg = item.split(' ').next().unwrap_or(item).to_string();
            out.push(Proposal {
                text: format!(
                    "reinstall the host's global npm package {} under graft",
                    pkg
                ),
                why: "so it is recorded and pinned to its own Node.js".into(),
                default_yes: false,
                action: Action::AddNpm(pkg),
            });
        }
    }
    Ok(out)
}

fn phase_maintenance(online: bool) -> Vec<Proposal> {
    let mut out = Vec::new();
    if online {
        out.push(Proposal {
            text: "check for upgrades (graft install packages, Node.js, npm tools)".into(),
            why: "graft upgrade; downloads indices".into(),
            default_yes: false,
            action: Action::Upgrade,
        });
    }
    // graft's own store: what no profile, home generation or project uses any more.
    if let Ok(rep) = super::install::gc_preview() {
        let n = rep.removed_envs + rep.removed_builds + rep.removed_packages;
        if n > 0 {
            out.push(Proposal {
                text: format!(
                    "garbage-collect graft's store ({} envs, {} builds, {} packages unused)",
                    rep.removed_envs, rep.removed_builds, rep.removed_packages
                ),
                why: "graft gc; projects keep what they use under their current graft.lock".into(),
                default_yes: true,
                action: Action::Gc,
            });
        }
    }
    let trash = Trash::open(&Store::default_root());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let old: Vec<_> = trash
        .list()
        .into_iter()
        .filter(|b| now - b.created >= 30 * 86400)
        .collect();
    if !old.is_empty() {
        let bytes: u64 = old.iter().flat_map(|b| &b.items).map(|i| i.size).sum();
        out.push(Proposal {
            text: format!(
                "permanently delete {} trash batch(es) older than 30 days ({})",
                old.len(),
                human_size(bytes)
            ),
            why: "graft home empty-trash --older-than 30".into(),
            default_yes: true,
            action: Action::EmptyOldTrash,
        });
    }
    out
}

/// `graft yolo --json`: every proposal, without asking or changing anything.
fn print_json() -> Result<ExitCode, String> {
    let record = phase_record()?;
    let (home, unknown) = phase_home()?;
    let install = phase_install()?;
    let maint = phase_maintenance(!graft_core::registry::is_offline());
    let list = |ps: &[Proposal]| -> Vec<serde_json::Value> {
        ps.iter()
            .map(|p| {
                serde_json::json!({
                    "key": p.action.key(),
                    "text": p.text,
                    "why": p.why,
                    "default_yes": p.default_yes,
                })
            })
            .collect()
    };
    let v = serde_json::json!({
        "phases": [
            { "title": "Record what is installed", "proposals": list(&record) },
            { "title": "Tidy up $HOME", "proposals": list(&home) },
            { "title": "Install what is missing", "proposals": list(&install) },
            { "title": "Maintenance", "proposals": list(&maint) },
        ],
        "unknown": unknown
            .iter()
            .map(|(p, d)| serde_json::json!({ "path": p, "display": d }))
            .collect::<Vec<_>>(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
    );
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_yolo(
    yes: bool,
    dry_run: bool,
    json: bool,
    only: Vec<String>,
) -> Result<ExitCode, String> {
    if json {
        return print_json();
    }
    let only = (!only.is_empty()).then(|| only.into_iter().collect::<BTreeSet<_>>());
    let mode = if dry_run {
        Mode::DryRun
    } else if yes || only.is_some() {
        Mode::Yes
    } else if std::io::stdin().is_terminal() {
        Mode::Ask
    } else {
        return Err(
            "graft yolo asks questions: run it in a terminal, or pass --yes or --dry-run".into(),
        );
    };
    let stdin = std::io::stdin();
    let mut asker = Asker {
        mode,
        only,
        input: Box::new(stdin.lock()),
    };
    println!("graft yolo: I looked over this machine. Here is what I would tidy up.");
    if mode == Mode::Ask {
        println!("Answer y/n for each (Enter = the capital letter, a = yes to the rest of the step, q = stop).");
        println!("Nothing is deleted outright: files go to graft's trash (`graft home restore` undoes it).");
    }

    let record = phase_record()?;
    match ask_phase(
        &mut asker,
        "1. Record what is installed (edits only the world record)",
        &record,
    ) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    let (home, unknown) = phase_home()?;
    match ask_phase(&mut asker, "2. Tidy up $HOME", &home) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    let left = match name_owners(&mut asker, "3. Name the owners graft cannot tell", &unknown) {
        Some((claims, left)) => {
            run_actions(claims)?;
            left
        }
        None => return Ok(ExitCode::SUCCESS),
    };

    let install = phase_install()?;
    match ask_phase(&mut asker, "4. Install what is missing", &install) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    let maint = phase_maintenance(!graft_core::registry::is_offline());
    match ask_phase(&mut asker, "5. Maintenance", &maint) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    println!();
    if record.is_empty()
        && home.is_empty()
        && unknown.is_empty()
        && install.is_empty()
        && maint.is_empty()
        && left.is_empty()
    {
        println!("All tidy.");
    }
    if !left.is_empty() {
        println!(
            "Owner not named yet: {}  -> graft home claim <path> <owner>",
            left.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners_are_typed_not_guessed() {
        let unknown: Vec<(PathBuf, String)> = ["a", "b", "c", "d"]
            .iter()
            .map(|n| (PathBuf::from(format!("/h/.{}", n)), format!("~/.{}", n)))
            .collect();
        // a name, Enter, help then a name, skip the rest
        let mut asker = Asker {
            mode: Mode::Ask,
            only: None,
            input: Box::new(&b"freehand\n\n?\napt:konqueror\n.\n"[..]),
        };
        let (claims, left) = name_owners(&mut asker, "t", &unknown).unwrap();
        let got: Vec<_> = claims
            .iter()
            .map(|a| match a {
                Action::Claim(p, o) => (p.display().to_string(), o.clone()),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            got,
            [
                ("/h/.a".to_string(), "freehand".to_string()),
                ("/h/.c".to_string(), "apt:konqueror".to_string())
            ]
        );
        assert_eq!(left, ["~/.b", "~/.d"]);

        let mut asker = Asker {
            mode: Mode::Ask,
            only: None,
            input: Box::new(&b"q\n"[..]),
        };
        assert!(name_owners(&mut asker, "t", &unknown).is_none(), "q stops");

        // --yes and --dry-run cannot ask: everything is left for `graft home claim`.
        let mut asker = Asker {
            mode: Mode::Yes,
            only: None,
            input: Box::new(&b""[..]),
        };
        let (claims, left) = name_owners(&mut asker, "t", &unknown).unwrap();
        assert!(claims.is_empty() && left.len() == 4);
    }

    #[test]
    fn answers_follow_defaults_and_shortcuts() {
        let p = |d| Proposal {
            text: "x".into(),
            why: String::new(),
            default_yes: d,
            action: Action::SyncDotfiles,
        };
        let props = vec![p(true), p(false), p(true), p(false)];
        // Enter (default yes), Enter (default no), garbage then n, a
        let input = b"\n\nwhat\nn\na\n";
        let mut asker = Asker {
            mode: Mode::Ask,
            only: None,
            input: Box::new(&input[..]),
        };
        let got = ask_phase(&mut asker, "t", &props).unwrap();
        assert_eq!(got.len(), 2, "first (default yes) and last (a)");

        let mut asker = Asker {
            mode: Mode::Ask,
            only: None,
            input: Box::new(&b"y\nq\n"[..]),
        };
        assert!(ask_phase(&mut asker, "t", &props).is_none(), "q stops");

        let mut asker = Asker {
            mode: Mode::DryRun,
            only: None,
            input: Box::new(&b""[..]),
        };
        assert!(ask_phase(&mut asker, "t", &props).unwrap().is_empty());
    }

    #[test]
    fn only_accepts_the_named_keys() {
        let p = |a: Action| Proposal {
            text: "x".into(),
            why: String::new(),
            default_yes: true,
            action: a,
        };
        let props = vec![
            p(Action::Trash(PathBuf::from("/h/.cache/a"))),
            p(Action::Gc),
            p(Action::Adopt("dnf:htop".into())),
        ];
        let mut asker = Asker {
            mode: Mode::Yes,
            only: Some(["gc".to_string(), "record:dnf:htop".to_string()].into()),
            input: Box::new(&b""[..]),
        };
        let got: Vec<_> = ask_phase(&mut asker, "t", &props)
            .unwrap()
            .iter()
            .map(Action::key)
            .collect();
        assert_eq!(got, ["gc", "record:dnf:htop"]);
    }
}
