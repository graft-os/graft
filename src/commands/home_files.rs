//! `graft home status`: who owns the dotfiles and XDG directories in `$HOME`.

use graft::home::HomeManager;
use graft::store::Store;
use graft::world::dotfiles::{self, human_size, Context, DotEntry, Kind, Owner};
use graft::world::{self, home_dir};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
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
    let (_, entries) = scan(sizes)?;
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
