//! `graft yolo`: graft looks over the whole machine, proposes everything it would tidy up, and you
//! answer y/n. Nothing is done without a yes (or `--yes`), deletions go through graft's trash, and
//! each phase runs right after its questions so later phases see the result (a tool recorded in
//! phase 1 explains its dotfiles in phase 2).

use super::{home_files, world as world_cmd};
use graft::profile::ProfileManager;
use graft::store::Store;
use graft::world::dotfiles::{human_size, Kind, Owner};
use graft::world::trash::Trash;
use graft::world::{self, track};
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

/// `maybe agy (tool): created ...` -> `agy`; `maybe gh (apt): ...` -> `apt:gh`.
fn owner_from_guess(note: &str) -> Option<String> {
    let rest = note.strip_prefix("maybe ")?;
    let label = rest.split(':').next()?.trim();
    let (name, kind) = label.rsplit_once(" (")?;
    match kind.trim_end_matches(')') {
        "tool" => Some(name.to_string()),
        "apt" => Some(format!("apt:{}", name)),
        _ => None,
    }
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
                false,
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

fn phase_home() -> Result<(Vec<Proposal>, Vec<String>), String> {
    let (ctx, entries) = home_files::scan(true)?;
    let mut out = Vec::new();
    let mut left = Vec::new();
    for e in &entries {
        if e.owner == Owner::Unknown {
            match e.note.as_deref().and_then(owner_from_guess) {
                Some(owner) => out.push(Proposal {
                    text: format!("claim {} as {}", e.display, owner),
                    why: e.note.clone().unwrap_or_default(),
                    default_yes: true,
                    action: Action::Claim(e.path.clone(), owner),
                }),
                None => left.push(e.display.clone()),
            }
        }
    }
    for e in entries.iter().filter(|e| e.orphan) {
        out.push(Proposal {
            text: format!("move {} ({}) to the trash", e.display, human_size(e.size)),
            why: e.note.clone().unwrap_or_else(|| "orphan".into()),
            default_yes: false,
            action: Action::Trash(e.path.clone()),
        });
    }
    let home_dir = world::home_dir();
    for (path, of) in graft::world::inventory::leftover_bins() {
        if !path.starts_with(&home_dir) {
            continue;
        }
        out.push(Proposal {
            text: format!(
                "move {} ({}) to the trash",
                world::contract_home(&path),
                human_size(graft::world::dotfiles::disk_usage(&path))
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
    // Big caches only: small ones are not worth the churn.
    let caches: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == Kind::Cache && e.size >= 100 << 20)
        .collect();
    for e in caches {
        out.push(Proposal {
            text: format!(
                "move cache {} ({}) to the trash",
                e.display,
                human_size(e.size)
            ),
            why: format!("{}; regenerated on demand", e.owner.label()),
            default_yes: false,
            action: Action::Trash(e.path.clone()),
        });
    }
    Ok((out, left))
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

pub fn cmd_yolo(yes: bool, dry_run: bool) -> Result<ExitCode, String> {
    let mode = if dry_run {
        Mode::DryRun
    } else if yes {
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

    let (home, left) = phase_home()?;
    match ask_phase(&mut asker, "2. Tidy up $HOME", &home) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    let install = phase_install()?;
    match ask_phase(&mut asker, "3. Install what is missing", &install) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    let maint = phase_maintenance(!graft::registry::is_offline());
    match ask_phase(&mut asker, "4. Maintenance", &maint) {
        Some(actions) if mode != Mode::DryRun => run_actions(actions)?,
        Some(_) => {}
        None => return Ok(ExitCode::SUCCESS),
    }

    println!();
    if record.is_empty()
        && home.is_empty()
        && install.is_empty()
        && maint.is_empty()
        && left.is_empty()
    {
        println!("All tidy.");
    }
    if !left.is_empty() {
        println!(
            "Left for you (graft cannot guess their owner): {}  -> graft home claim <path> <owner>",
            left.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guesses_become_claim_owners() {
        assert_eq!(
            owner_from_guess("maybe agy (tool): created less than a minute after it was installed")
                .as_deref(),
            Some("agy")
        );
        assert_eq!(
            owner_from_guess("maybe fcitx5-hangul (apt): created 3 min after it was installed")
                .as_deref(),
            Some("apt:fcitx5-hangul")
        );
        assert_eq!(owner_from_guess("Docker is not installed"), None);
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
            input: Box::new(&input[..]),
        };
        let got = ask_phase(&mut asker, "t", &props).unwrap();
        assert_eq!(got.len(), 2, "first (default yes) and last (a)");

        let mut asker = Asker {
            mode: Mode::Ask,
            input: Box::new(&b"y\nq\n"[..]),
        };
        assert!(ask_phase(&mut asker, "t", &props).is_none(), "q stops");

        let mut asker = Asker {
            mode: Mode::DryRun,
            input: Box::new(&b""[..]),
        };
        assert!(ask_phase(&mut asker, "t", &props).unwrap().is_empty());
    }
}
