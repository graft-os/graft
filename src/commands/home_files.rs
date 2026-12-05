//! `graft home status`: who owns the dotfiles and XDG directories in `$HOME`.

use super::world as world_cmd;
use graft_core::home::HomeManager;
use graft_core::store::Store;
use graft_core::store::StoreLock;
use graft_world::dotfiles::{self, human_size, Context, DotEntry, Kind, Owner};
use graft_world::node::WorldDirs;
use graft_world::presets;
use graft_world::track;
use graft_world::trash::Trash;
use graft_world::{self as world, home_dir};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

/// Files written by the active `graft home switch` generation.
fn home_managed() -> BTreeSet<PathBuf> {
    let Ok(store) = Store::open(Store::default_root()) else {
        return BTreeSet::new();
    };
    let Ok(hm) = HomeManager::open(&store) else {
        return BTreeSet::new();
    };
    let Some(gen) = hm.current_generation() else {
        return BTreeSet::new();
    };
    let home = home_dir();
    hm.load_manifest(gen)
        .map(|m| m.managed_files.keys().map(|rel| home.join(rel)).collect())
        .unwrap_or_default()
}

pub fn scan(sizes: bool) -> Result<(Context, Vec<DotEntry>), String> {
    let record = world::load(&world::world_path())?;
    let ctx = Context::collect(record, home_managed());
    let entries = dotfiles::scan(&ctx, sizes);
    Ok((ctx, entries))
}

pub fn cmd_home_status(all: bool, json: bool, sizes: bool) -> Result<ExitCode, String> {
    let (ctx, entries) = scan(sizes)?;
    if json {
        let out = serde_json::json!({ "entries": entries });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(ExitCode::SUCCESS);
    }
    let offset = dotfiles::local_utc_offset();
    let total: u64 = entries.iter().map(|e| e.size).sum();
    let size = |n: u64| if sizes { human_size(n) } else { "-".into() };
    println!(
        "Home: {} entries, {}  (~/.*, ~/.config, ~/.local/share, ~/.local/state, ~/.cache)",
        entries.len(),
        size(total)
    );

    // Known owners, biggest first.
    let mut groups: BTreeMap<String, Vec<&DotEntry>> = BTreeMap::new();
    for e in entries
        .iter()
        .filter(|e| e.owner != Owner::Unknown && !e.orphan)
    {
        groups.entry(e.owner.label()).or_default().push(e);
    }
    let mut groups: Vec<(String, Vec<&DotEntry>)> = groups.into_iter().collect();
    groups.sort_by_key(|(label, es)| {
        (
            std::cmp::Reverse(es.iter().map(|e| e.size).sum::<u64>()),
            label.clone(),
        )
    });
    println!();
    println!("Known");
    let width = groups
        .iter()
        .map(|(l, _)| l.len())
        .max()
        .unwrap_or(0)
        .min(32);
    for (label, es) in &groups {
        let bytes: u64 = es.iter().map(|e| e.size).sum();
        let shown = if all { es.len() } else { 3 };
        let mut names: Vec<String> = es.iter().take(shown).map(|e| e.display.clone()).collect();
        if es.len() > shown {
            names.push(format!("+{} more", es.len() - shown));
        }
        println!(
            "  {:<width$} {:>4} {:>6}  {}",
            label,
            es.len(),
            size(bytes),
            names.join(", "),
            width = width
        );
    }

    print_tracked_section(&ctx.world);

    let orphans: Vec<&DotEntry> = entries.iter().filter(|e| e.orphan).collect();
    if !orphans.is_empty() {
        let bytes: u64 = orphans.iter().map(|e| e.size).sum();
        println!();
        println!(
            "Orphans: their program is gone ({})  -> graft home clean",
            size(bytes)
        );
        for e in &orphans {
            println!(
                "  {:<40} {:>6}  {}",
                e.display,
                size(e.size),
                e.note.as_deref().unwrap_or("")
            );
        }
    }

    let unknown: Vec<&DotEntry> = entries
        .iter()
        .filter(|e| e.owner == Owner::Unknown)
        .collect();
    println!();
    if unknown.is_empty() {
        println!("Unknown: none; graft knows who owns every entry.");
    } else {
        println!("Unknown: graft cannot tell who made these  -> graft home claim <path> <owner>");
        for e in &unknown {
            let created = e
                .created
                .map(|t| format!("created {}", dotfiles::format_date(t, offset)))
                .unwrap_or_default();
            let note = e
                .note
                .as_deref()
                .map(|n| format!("; {}", n))
                .unwrap_or_default();
            println!(
                "  {:<40} {:>6}  {}{}",
                e.display,
                size(e.size),
                created,
                note
            );
        }
    }

    let caches: Vec<&DotEntry> = entries.iter().filter(|e| e.kind == Kind::Cache).collect();
    if sizes && !caches.is_empty() {
        let bytes: u64 = caches.iter().map(|e| e.size).sum();
        println!();
        println!(
            "Caches: {} in {} entries, regenerated on demand  -> graft home clean --cache",
            human_size(bytes),
            caches.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- claim / clean / trash

/// Makes `p` absolute (relative to the current directory, `~/` expanded) and lexically clean.
pub fn absolutize(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let p = if s == "~" || s.starts_with("~/") {
        world::expand_home(&s)
    } else if p.is_relative() {
        std::env::current_dir().unwrap_or_default().join(p)
    } else {
        p.to_path_buf()
    };
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn world_lock() -> Result<StoreLock, String> {
    let store = Store::open(Store::default_root())?;
    let dirs = WorldDirs::open(&store)?;
    StoreLock::acquire(dirs.lock_path())
}

pub fn cmd_home_claim(path: &Path, owner: &str) -> Result<ExitCode, String> {
    let owner = owner.trim();
    if owner.is_empty() {
        return Err("owner must not be empty (a tool such as `agy`, `apt:<pkg>`, `dnf:<pkg>`, or a label such as `keep`)".into());
    }
    let abs = absolutize(path);
    if !abs.starts_with(home_dir()) || abs == home_dir() {
        return Err(format!("{} is not inside $HOME", abs.display()));
    }
    let _lock = world_lock()?;
    let wpath = world::world_path();
    let mut record = world::load(&wpath)?;
    let key = world::contract_home(&abs);
    if abs.symlink_metadata().is_err() {
        println!("note: {} does not exist (claimed anyway)", key);
    }
    let kind = if record.vendor.contains_key(owner) || presets::find(owner).is_some() {
        "tool: an orphan once it is uninstalled; `graft remove <tool> --purge` takes it too"
    } else if owner.starts_with("apt:") {
        "Debian package: an orphan once it is uninstalled"
    } else if owner.starts_with("dnf:") {
        "Fedora package: an orphan once it is uninstalled"
    } else {
        "label: never reported as an orphan"
    };
    record.files.insert(key.clone(), owner.to_string());
    world::save(&wpath, &record)?;
    println!("CLAIMED {} -> {} ({})", key, owner, kind);
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_unclaim(paths: &[PathBuf]) -> Result<ExitCode, String> {
    let _lock = world_lock()?;
    let wpath = world::world_path();
    let mut record = world::load(&wpath)?;
    for p in paths {
        let key = world::contract_home(&absolutize(p));
        if record.files.remove(&key).is_some() {
            println!("UNCLAIMED {}", key);
        } else {
            println!("{} is not claimed", key);
        }
    }
    world::save(&wpath, &record)?;
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_clean(
    paths: &[PathBuf],
    cache: bool,
    dry_run: bool,
    yes: bool,
) -> Result<ExitCode, String> {
    let store_root = Store::default_root();
    let mut targets: Vec<(PathBuf, u64, String)> = Vec::new();
    if paths.is_empty() || cache {
        let (_, entries) = scan(true)?;
        for e in entries {
            let pick_orphan = paths.is_empty() && e.orphan;
            let pick_cache = cache && e.kind == Kind::Cache;
            if pick_orphan || pick_cache {
                let why = if pick_orphan {
                    e.note.clone().unwrap_or_else(|| "orphan".into())
                } else {
                    format!("cache ({})", e.owner.label())
                };
                targets.push((e.path, e.size, why));
            }
        }
    }
    for p in paths {
        let abs = absolutize(p);
        if abs.symlink_metadata().is_err() {
            return Err(format!("{} does not exist", abs.display()));
        }
        targets.push((abs.clone(), dotfiles::disk_usage(&abs), "requested".into()));
    }
    targets.sort_by(|a, b| a.0.cmp(&b.0));
    targets.dedup_by(|a, b| a.0 == b.0);
    let roots: Vec<PathBuf> = targets.iter().map(|t| t.0.clone()).collect();
    targets.retain(|t| !roots.iter().any(|r| *r != t.0 && t.0.starts_with(r)));
    for (p, _, _) in &targets {
        if world_cmd::is_protected(p) || p.starts_with(&store_root) || store_root.starts_with(p) {
            return Err(format!(
                "refusing to clean {} (outside $HOME, a shared directory, or graft's own store)",
                p.display()
            ));
        }
    }

    if targets.is_empty() {
        println!(
            "Nothing to clean: no orphans{}.",
            if cache { " or caches" } else { "" }
        );
        return Ok(ExitCode::SUCCESS);
    }
    let total: u64 = targets.iter().map(|t| t.1).sum();
    println!("To the trash ({}):", human_size(total));
    for (p, size, why) in &targets {
        println!(
            "  {:<40} {:>6}  {}",
            world::contract_home(p),
            human_size(*size),
            why
        );
    }
    if cache {
        println!("Programs recreate caches as needed; close the ones you are using first.");
    }
    if dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    if !world_cmd::confirm("Move these to the trash?", yes)? {
        return Err("aborted".into());
    }
    let list: Vec<PathBuf> = targets.into_iter().map(|t| t.0).collect();
    let reason = if paths.is_empty() {
        format!("graft home clean{}", if cache { " --cache" } else { "" })
    } else {
        "graft home clean <paths>".to_string()
    };
    world_cmd::trash_paths(&list, &reason)?;
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_trash(json: bool) -> Result<ExitCode, String> {
    let trash = Trash::open(&Store::default_root());
    let batches = trash.list();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&batches).unwrap_or_default()
        );
        return Ok(ExitCode::SUCCESS);
    }
    if batches.is_empty() {
        println!("The trash is empty.");
        return Ok(ExitCode::SUCCESS);
    }
    let offset = dotfiles::local_utc_offset();
    let mut total = 0;
    for b in &batches {
        let bytes: u64 = b.items.iter().map(|i| i.size).sum();
        total += bytes;
        println!(
            "{}  {}  {:>6}  {}",
            b.id,
            dotfiles::format_datetime(b.created, offset),
            human_size(bytes),
            b.reason
        );
        for it in &b.items {
            println!(
                "    {:<40} {:>6}",
                world::contract_home(&it.original),
                human_size(it.size)
            );
        }
    }
    println!(
        "{} batch(es), {}: `graft home restore [<id>]` puts one back, `graft home empty-trash` deletes them",
        batches.len(),
        human_size(total)
    );
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_restore(id: Option<&str>) -> Result<ExitCode, String> {
    let trash = Trash::open(&Store::default_root());
    let id = id.unwrap_or("latest");
    let batch = trash.find(id)?;
    let report = trash.restore(&batch.id)?;
    for p in &report.restored {
        println!("RESTORED {}", world::contract_home(p));
    }
    for p in &report.skipped {
        println!(
            "kept in the trash: {} exists again (move it away and run `graft home restore {}`)",
            world::contract_home(p),
            batch.id
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_empty_trash(older_than_days: Option<u64>, yes: bool) -> Result<ExitCode, String> {
    let trash = Trash::open(&Store::default_root());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let age = older_than_days.map(|d| d as i64 * 86400);
    let doomed: Vec<_> = trash
        .list()
        .into_iter()
        .filter(|b| age.is_none_or(|a| now - b.created >= a))
        .collect();
    if doomed.is_empty() {
        println!("Nothing to delete.");
        return Ok(ExitCode::SUCCESS);
    }
    let bytes: u64 = doomed.iter().flat_map(|b| &b.items).map(|i| i.size).sum();
    if !world_cmd::confirm(
        &format!(
            "Permanently delete {} trash batch(es) ({})?",
            doomed.len(),
            human_size(bytes)
        ),
        yes,
    )? {
        return Err("aborted".into());
    }
    let (n, freed) = trash.empty(age)?;
    println!("Deleted {} batch(es), freed {}.", n, human_size(freed));
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- tracked dotfiles

fn git_hint() {
    let Some(dir) = world::world_path().parent().map(Path::to_path_buf) else {
        return;
    };
    if !dir.join(".git").exists() {
        println!(
            "tip: `git -C {} init` puts world.graft and dotfiles/ under version control",
            world::contract_home(&dir)
        );
    }
}

pub fn cmd_home_track(paths: &[PathBuf], allow_secrets: bool) -> Result<ExitCode, String> {
    let _lock = world_lock()?;
    let wpath = world::world_path();
    let mut record = world::load(&wpath)?;
    let trash = Trash::open(&Store::default_root());
    for p in paths {
        let abs = absolutize(p);
        track::check_trackable(&abs, world_cmd::is_protected)?;
        let key = world::contract_home(&abs);
        let is_new =
            track::state(&abs) == track::State::Lost || track::state(&abs) == track::State::Drifted;
        if is_new && !allow_secrets {
            let secrets = track::find_secrets(&abs, 5);
            if !secrets.is_empty() {
                return Err(format!(
                    "{} looks like it holds credentials, which should not go into a git repository:\n  {}\n(pass --allow-secrets if the repository stays private)",
                    key,
                    secrets
                        .iter()
                        .map(|s| world::contract_home(s))
                        .collect::<Vec<_>>()
                        .join("\n  ")
                ));
            }
        }
        if is_new {
            let size = dotfiles::disk_usage(&abs);
            if size > 50 << 20 {
                println!(
                    "warning: {} is {}; caches and application data do not belong in a dotfiles repository",
                    key,
                    human_size(size)
                );
            }
        }
        let repo = track::repo_path_for(&abs)?;
        match track::track(&abs, &trash)? {
            track::Tracked::New => println!("TRACKED {} -> {}", key, world::contract_home(&repo)),
            track::Tracked::AlreadyLinked => println!("{} is already tracked", key),
            track::Tracked::Relinked => {
                println!("LINKED {} -> {}", key, world::contract_home(&repo))
            }
            track::Tracked::Absorbed { old_batch } => println!(
                "TRACKED {}: this copy replaced the repository's (old one in trash batch {})",
                key, old_batch
            ),
        }
        if !record.dotfiles.contains(&key) {
            record.dotfiles.push(key);
            record.dotfiles.sort();
        }
        world::save(&wpath, &record)?;
    }
    git_hint();
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_untrack(paths: &[PathBuf]) -> Result<ExitCode, String> {
    let _lock = world_lock()?;
    let wpath = world::world_path();
    let mut record = world::load(&wpath)?;
    for p in paths {
        let abs = absolutize(p);
        let key = world::contract_home(&abs);
        let st = track::state(&abs);
        if !record.dotfiles.contains(&key) && st == track::State::Lost {
            println!("{} is not tracked", key);
            continue;
        }
        track::untrack(&abs)?;
        if st == track::State::Drifted {
            // The home copy is the live one; the stale repository copy goes to the trash.
            let repo = track::repo_path_for(&abs)?;
            if repo.symlink_metadata().is_ok() {
                world_cmd::trash_paths(&[repo], &format!("graft home untrack {}", key))?;
            }
        }
        record.dotfiles.retain(|d| *d != key);
        world::save(&wpath, &record)?;
        println!("UNTRACKED {} (no longer a link)", key);
    }
    Ok(ExitCode::SUCCESS)
}

pub fn cmd_home_sync(dry_run: bool) -> Result<ExitCode, String> {
    let _lock = world_lock()?;
    let record = world::load(&world::world_path())?;
    let trash = Trash::open(&Store::default_root());
    let mut changed = 0;
    for p in track::tracked_paths(&record.dotfiles) {
        let key = world::contract_home(&p);
        match track::state(&p) {
            track::State::Linked => {}
            track::State::Drifted if dry_run => println!("would take back  {} (drifted)", key),
            track::State::Unlinked if dry_run => println!("would link       {}", key),
            track::State::Drifted | track::State::Unlinked => {
                match track::track(&p, &trash)? {
                    track::Tracked::Absorbed { old_batch } => println!(
                        "SYNCED {}: took this machine's copy back into the repository (old one in trash batch {})",
                        key, old_batch
                    ),
                    _ => println!("LINKED {}", key),
                }
                changed += 1;
            }
            track::State::Lost => println!(
                "{}: missing from the repository and from $HOME (`graft home untrack {}` drops it)",
                key, key
            ),
        }
    }
    if changed == 0 && !dry_run {
        println!("Every tracked dotfile is linked.");
    }
    Ok(ExitCode::SUCCESS)
}

/// Lines for `graft home status`.
pub fn print_tracked_section(record: &world::WorldRecord) {
    if record.dotfiles.is_empty() {
        return;
    }
    println!();
    println!(
        "Tracked dotfiles ({})",
        world::contract_home(&track::repo_dir())
    );
    let mut drift = false;
    for p in track::tracked_paths(&record.dotfiles) {
        let st = track::state(&p);
        drift |= st != track::State::Linked;
        println!("  {:<40} {}", world::contract_home(&p), st.as_str());
    }
    if drift {
        println!("  -> graft home sync");
    }
}
