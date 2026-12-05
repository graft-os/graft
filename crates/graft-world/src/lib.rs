//! The *world record*: what the user installed on this machine outside of project devshells.
//!
//! Nix makes you write a declaration by hand; apt keeps no record at all. The world record sits
//! in between, like `cargo add` editing `Cargo.toml` or Gentoo's `world` file: imperative
//! commands (`graft add`, `graft adopt`, `graft remove`, `graft forget`) install things the usual
//! way and graft writes down what was asked for in `~/.config/graft/world.graft`. The file is
//! plain graft (`let world = { ... }`), so it can be read, edited by hand, kept in git, and
//! replayed on another machine with `graft apply`.

pub mod catalog;
pub mod doctor;
pub mod dotfiles;
pub mod inventory;
pub mod minitoml;
pub mod node;
pub mod presets;
pub mod track;
pub mod trash;

use graft_core::lang;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Everything the user explicitly asked for on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldRecord {
    /// Default Node.js release (`"24"`, `"26"`, `"24.11.1"`, `"lts"`, `"latest"`), managed by graft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Global npm CLI tools (`npm install -g`), each installed in its own prefix by graft.
    #[serde(default)]
    pub npm: Vec<String>,
    /// `cargo install` crates.
    #[serde(default)]
    pub cargo: Vec<String>,
    /// Debian packages installed with apt.
    #[serde(default)]
    pub apt: Vec<String>,
    /// Fedora (RPM) packages installed with dnf, and the comps environments and groups the
    /// system is built from (`@kde-desktop-environment`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnf: Vec<String>,
    /// Packages those groups bring in that were removed by hand: `graft apply` leaves them out
    /// when it installs a group, and removes them where they are installed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnf_removed: Vec<String>,
    /// Packages and builds installed with `graft install`, by origin (`debian:trixie:x86_64#jq`,
    /// `/path/app.graft#default`), so `graft apply` can install them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub install: Vec<String>,
    /// Tools with their own installer and self-updater (rustup, claude, codex, ...): graft records
    /// how to install them and which paths they own, and leaves their updates to them.
    #[serde(default)]
    pub vendor: BTreeMap<String, VendorEntry>,
    /// Owners of files in `$HOME` that graft cannot work out by itself (`graft home claim`):
    /// path (`~/` allowed) -> owner label. A label naming a tool (`claude`), `apt:<pkg>` or `dnf:<pkg>` makes
    /// the file an orphan once that is uninstalled; any other label (`keep`, `me`) never does.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    /// Dotfiles kept in the `dotfiles/` directory next to this file and symlinked into `$HOME`
    /// (`graft home track`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dotfiles: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorEntry {
    /// Shell command that installs the tool (`graft apply` runs it when the tool is missing).
    #[serde(default)]
    pub installer: String,
    /// Shell command that uninstalls the tool; when empty, `graft remove` deletes `owns`.
    #[serde(default)]
    pub uninstall: String,
    /// Paths holding the program itself (`~/` allowed), removed by `graft remove`.
    #[serde(default)]
    pub owns: Vec<String>,
    /// Paths holding settings and state, kept unless `graft remove --purge`.
    #[serde(default)]
    pub data: Vec<String>,
}

/// The kinds of entries a world spec can name (`npm:pnpm`, `apt:htop`, `node@24`, `claude`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    Node(String),
    Npm(String),
    Cargo(String),
    Apt(String),
    /// A dnf package, or a comps group or environment (`@kde-apps`).
    Dnf(String),
    /// A package a recorded group brings in, removed on purpose (`dnf:-kmahjongg`).
    DnfRemoved(String),
    /// A `graft install` origin.
    Install(String),
    Vendor(String),
}

impl Spec {
    /// Parses `node[@ver]`, `npm:<pkg>`, `cargo:<crate>`, `apt:<pkg>`, `dnf:<pkg>`,
    /// `dnf:@<group>`, `dnf:-<pkg>` (removed from the base), or a bare vendor name.
    pub fn parse(raw: &str) -> Result<Spec, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("empty spec".into());
        }
        if raw == "node" {
            return Ok(Spec::Node("lts".into()));
        }
        if let Some(v) = raw
            .strip_prefix("node@")
            .or_else(|| raw.strip_prefix("node:"))
        {
            if v.is_empty() {
                return Err("missing Node.js version after `node@` (e.g. `node@24`)".into());
            }
            return Ok(Spec::Node(v.into()));
        }
        if let Some((kind, rest)) = raw.split_once(':') {
            if rest.is_empty() {
                return Err(format!("missing name after `{}:`", kind));
            }
            return match kind {
                "npm" => Ok(Spec::Npm(rest.into())),
                "cargo" => Ok(Spec::Cargo(rest.into())),
                "apt" | "debian" => Ok(Spec::Apt(rest.into())),
                "dnf" | "fedora" | "rpm" => match rest.strip_prefix('-') {
                    Some(p) if p.is_empty() || p.starts_with(['-', '@']) => {
                        Err(format!("invalid package name in '{}'", raw))
                    }
                    Some(p) => Ok(Spec::DnfRemoved(p.into())),
                    None if rest == "@" => Err(format!("missing group name in '{}'", raw)),
                    None => Ok(Spec::Dnf(rest.into())),
                },
                "install" => Ok(Spec::Install(rest.into())),
                other => Err(format!(
                    "unknown kind `{}:` in '{}' (expected npm:, cargo:, apt:, dnf:, node@<ver>, or a tool name)",
                    other, raw
                )),
            };
        }
        if !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!("invalid tool name '{}'", raw));
        }
        Ok(Spec::Vendor(raw.into()))
    }

    pub fn display(&self) -> String {
        match self {
            Spec::Node(v) => format!("node@{}", v),
            Spec::Npm(p) => format!("npm:{}", p),
            Spec::Cargo(c) => format!("cargo:{}", c),
            Spec::Apt(p) => format!("apt:{}", p),
            Spec::Dnf(p) => format!("dnf:{}", p),
            Spec::DnfRemoved(p) => format!("dnf:-{}", p),
            Spec::Install(o) => format!("install:{}", o),
            Spec::Vendor(n) => n.clone(),
        }
    }
}

/// Splits an npm spec into its package name: `pnpm@9` -> `pnpm`, `@scope/x@1` -> `@scope/x`.
pub fn npm_name(spec: &str) -> &str {
    let search_from = if spec.starts_with('@') { 1 } else { 0 };
    match spec[search_from..].find('@') {
        Some(i) => &spec[..search_from + i],
        None => spec,
    }
}

/// Splits a cargo spec into its crate name: `ripgrep@14` -> `ripgrep`.
pub fn cargo_name(spec: &str) -> &str {
    spec.split('@').next().unwrap_or(spec)
}

impl WorldRecord {
    /// Adds or replaces an entry, keyed by package name. Returns true if the record changed.
    pub fn insert(&mut self, spec: &Spec) -> bool {
        let before = self.clone();
        match spec {
            Spec::Node(v) => self.node = Some(v.clone()),
            Spec::Npm(s) => upsert(&mut self.npm, s, npm_name),
            Spec::Cargo(s) => upsert(&mut self.cargo, s, cargo_name),
            Spec::Apt(s) => upsert(&mut self.apt, s, |x| x),
            Spec::Dnf(s) => {
                upsert(&mut self.dnf, s, |x| x);
                remove_by(&mut self.dnf_removed, s, |x| x);
            }
            Spec::DnfRemoved(s) => {
                upsert(&mut self.dnf_removed, s, |x| x);
                remove_by(&mut self.dnf, s, |x| x);
            }
            Spec::Install(o) => upsert(&mut self.install, o, |x| x),
            Spec::Vendor(n) => {
                self.vendor.entry(n.clone()).or_default();
            }
        }
        *self != before
    }

    /// Removes an entry by name. Returns true if something was removed.
    pub fn remove(&mut self, spec: &Spec) -> bool {
        match spec {
            Spec::Node(_) => self.node.take().is_some(),
            Spec::Npm(s) => remove_by(&mut self.npm, npm_name(s), npm_name),
            Spec::Cargo(s) => remove_by(&mut self.cargo, cargo_name(s), cargo_name),
            Spec::Apt(s) => remove_by(&mut self.apt, s, |x| x),
            Spec::Dnf(s) => remove_by(&mut self.dnf, s, |x| x),
            Spec::DnfRemoved(s) => remove_by(&mut self.dnf_removed, s, |x| x),
            Spec::Install(o) => remove_by(&mut self.install, o, |x| x),
            Spec::Vendor(n) => self.vendor.remove(n).is_some(),
        }
    }

    pub fn contains(&self, spec: &Spec) -> bool {
        match spec {
            Spec::Node(_) => self.node.is_some(),
            Spec::Npm(s) => self.npm.iter().any(|e| npm_name(e) == npm_name(s)),
            Spec::Cargo(s) => self.cargo.iter().any(|e| cargo_name(e) == cargo_name(s)),
            Spec::Apt(s) => self.apt.iter().any(|e| e == s),
            Spec::Dnf(s) => self.dnf.iter().any(|e| e == s),
            Spec::DnfRemoved(s) => self.dnf_removed.iter().any(|e| e == s),
            Spec::Install(o) => self.install.contains(o),
            Spec::Vendor(n) => self.vendor.contains_key(n),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == WorldRecord::default()
    }

    /// Renders the record as a graft source file (`let world = { ... }`).
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "-- graft world: what you installed on this machine, outside project devshells.\n",
        );
        out.push_str("-- `graft add`, `graft adopt`, `graft remove` and `graft forget` keep this file up to date.\n");
        out.push_str("-- You can edit it by hand (comments are not kept on rewrite); `graft apply` replays it.\n");
        out.push_str("let world = {\n");
        if let Some(ref node) = self.node {
            out.push_str(&format!("  node = {},\n", quote(node)));
        }
        render_list(&mut out, "npm", &self.npm, 1);
        render_list(&mut out, "cargo", &self.cargo, 1);
        render_list(&mut out, "apt", &self.apt, 1);
        if !self.dnf.is_empty() {
            render_list(&mut out, "dnf", &self.dnf, 1);
        }
        if !self.dnf_removed.is_empty() {
            render_list(&mut out, "dnf_removed", &self.dnf_removed, 1);
        }
        if !self.install.is_empty() {
            render_list(&mut out, "install", &self.install, 1);
        }
        if self.vendor.is_empty() {
            out.push_str("  vendor = {},\n");
        } else {
            out.push_str("  vendor = {\n");
            for (name, v) in &self.vendor {
                out.push_str(&format!("    {} = {{\n", quote(name)));
                out.push_str(&format!("      installer = {},\n", quote(&v.installer)));
                out.push_str(&format!("      uninstall = {},\n", quote(&v.uninstall)));
                render_list(&mut out, "owns", &v.owns, 3);
                render_list(&mut out, "data", &v.data, 3);
                out.push_str("    },\n");
            }
            out.push_str("  },\n");
        }
        if !self.dotfiles.is_empty() {
            render_list(&mut out, "dotfiles", &self.dotfiles, 1);
        }
        if !self.files.is_empty() {
            out.push_str("  files = {\n");
            for (path, owner) in &self.files {
                out.push_str(&format!("    {} = {},\n", quote(path), quote(owner)));
            }
            out.push_str("  },\n");
        }
        out.push_str("}\n");
        // Keep the file canonical for `graft fmt --check`, when the formatter accepts it.
        lang::fmt::format_source(&out).unwrap_or(out)
    }

    /// Parses a world file's source.
    pub fn parse(src: &str, file: &Path) -> Result<WorldRecord, String> {
        let (_, eval) = lang::check_and_eval_file(src, file)
            .map_err(|d| d.render(&file.display().to_string(), src))?;
        let Some(value) = eval.bindings.get("world") else {
            return Err(format!(
                "{}: missing `let world = {{ ... }}` binding",
                file.display()
            ));
        };
        let json = value
            .to_json()
            .map_err(|d| d.render(&file.display().to_string(), src))?;
        serde_json::from_value(json).map_err(|e| {
            format!(
                "{}: `world` must be a record of node/npm/cargo/apt/dnf/vendor fields: {}",
                file.display(),
                e
            )
        })
    }
}

fn upsert(list: &mut Vec<String>, spec: &str, key: fn(&str) -> &str) {
    if let Some(slot) = list.iter_mut().find(|e| key(e) == key(spec)) {
        *slot = spec.to_string();
    } else {
        list.push(spec.to_string());
        list.sort();
    }
}

fn remove_by(list: &mut Vec<String>, name: &str, key: fn(&str) -> &str) -> bool {
    let before = list.len();
    list.retain(|e| key(e) != name);
    list.len() != before
}

fn render_list(out: &mut String, field: &str, items: &[String], depth: usize) {
    let pad = "  ".repeat(depth);
    if items.is_empty() {
        out.push_str(&format!("{}{} = [],\n", pad, field));
        return;
    }
    out.push_str(&format!("{}{} = [\n", pad, field));
    for it in items {
        out.push_str(&format!("{}  {},\n", pad, quote(it)));
    }
    out.push_str(&format!("{}],\n", pad));
}

/// Quotes a string as a graft string literal (escaping `\`, `"`, `$` and control characters).
pub fn quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    for c in s.chars() {
        match c {
            '\\' => q.push_str("\\\\"),
            '"' => q.push_str("\\\""),
            '$' => q.push_str("\\$"),
            '\n' => q.push_str("\\n"),
            '\r' => q.push_str("\\r"),
            '\t' => q.push_str("\\t"),
            other => q.push(other),
        }
    }
    q.push('"');
    q
}

/// `$HOME` (falls back to `/`).
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Expands a leading `~/` to `$HOME/`.
pub fn expand_home(p: &str) -> PathBuf {
    if p == "~" {
        home_dir()
    } else if let Some(rest) = p.strip_prefix("~/") {
        home_dir().join(rest)
    } else {
        PathBuf::from(p)
    }
}

/// Rewrites a path under `$HOME` as `~/...` for display and for the record.
pub fn contract_home(p: &Path) -> String {
    let home = home_dir();
    match p.strip_prefix(&home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => p.display().to_string(),
    }
}

/// Location of the world file: `$GRAFT_WORLD`; else `<store>/world.graft` when `$GRAFT_STORE`
/// names a separate store (its profile is what the record's `install` entries describe, and tests
/// and sandboxes must not touch the user's record); else `$XDG_CONFIG_HOME/graft/world.graft`,
/// else `~/.config/graft/world.graft`.
pub fn world_path() -> PathBuf {
    if let Some(p) = std::env::var_os("GRAFT_WORLD").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(store) = std::env::var_os("GRAFT_STORE").filter(|p| !p.is_empty()) {
        return PathBuf::from(store).join("world.graft");
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"));
    config.join("graft").join("world.graft")
}

/// Loads the world record (an absent file is an empty record).
pub fn load(path: &Path) -> Result<WorldRecord, String> {
    match fs::read_to_string(path) {
        Ok(src) => WorldRecord::parse(&src, path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(WorldRecord::default()),
        Err(e) => Err(format!("failed reading {}: {}", path.display(), e)),
    }
}

/// Atomically writes the world record.
pub fn save(path: &Path, record: &WorldRecord) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    }
    let tmp = path.with_extension("graft.tmp");
    fs::write(&tmp, record.render()).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {}", path.display(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_parsing() {
        assert_eq!(Spec::parse("node").unwrap(), Spec::Node("lts".into()));
        assert_eq!(Spec::parse("node@24").unwrap(), Spec::Node("24".into()));
        assert_eq!(
            Spec::parse("npm:@biomejs/biome@1.9").unwrap(),
            Spec::Npm("@biomejs/biome@1.9".into())
        );
        assert_eq!(Spec::parse("apt:htop").unwrap(), Spec::Apt("htop".into()));
        assert_eq!(Spec::parse("dnf:htop").unwrap(), Spec::Dnf("htop".into()));
        assert_eq!(Spec::parse("fedora:gh").unwrap(), Spec::Dnf("gh".into()));
        assert_eq!(
            Spec::parse("dnf:@kde-apps").unwrap(),
            Spec::Dnf("@kde-apps".into())
        );
        assert_eq!(
            Spec::parse("dnf:-kmahjongg").unwrap(),
            Spec::DnfRemoved("kmahjongg".into())
        );
        assert!(Spec::parse("dnf:-").is_err());
        assert!(Spec::parse("dnf:--purge").is_err());
        assert!(Spec::parse("dnf:-@kde-apps").is_err());
        assert!(Spec::parse("dnf:@").is_err());
        assert_eq!(
            Spec::parse("install:debian:trixie:x86_64#jq").unwrap(),
            Spec::Install("debian:trixie:x86_64#jq".into())
        );
        assert_eq!(
            Spec::parse("claude").unwrap(),
            Spec::Vendor("claude".into())
        );
        assert!(Spec::parse("pip:requests").is_err());
        assert!(Spec::parse("npm:").is_err());
        assert!(Spec::parse("node@").is_err());
        assert!(Spec::parse("rm -rf").is_err());
    }

    #[test]
    fn npm_and_cargo_names() {
        assert_eq!(npm_name("pnpm"), "pnpm");
        assert_eq!(npm_name("pnpm@9.1.0"), "pnpm");
        assert_eq!(npm_name("@scope/pkg"), "@scope/pkg");
        assert_eq!(npm_name("@scope/pkg@^2"), "@scope/pkg");
        assert_eq!(cargo_name("ripgrep@14.1.0"), "ripgrep");
    }

    #[test]
    fn insert_replaces_by_name_and_remove() {
        let mut w = WorldRecord::default();
        assert!(w.insert(&Spec::Npm("pnpm".into())));
        assert!(w.insert(&Spec::Npm("pnpm@9".into())));
        assert_eq!(w.npm, vec!["pnpm@9".to_string()]);
        assert!(!w.insert(&Spec::Npm("pnpm@9".into())));
        assert!(w.contains(&Spec::Npm("pnpm".into())));
        assert!(w.remove(&Spec::Npm("pnpm@10".into())));
        assert!(w.npm.is_empty());
        assert!(!w.remove(&Spec::Apt("htop".into())));
    }

    #[test]
    fn dnf_package_and_its_removal_exclude_each_other() {
        let mut w = WorldRecord::default();
        w.insert(&Spec::Dnf("kmahjongg".into()));
        assert!(w.insert(&Spec::DnfRemoved("kmahjongg".into())));
        assert!(w.dnf.is_empty());
        assert_eq!(w.dnf_removed, vec!["kmahjongg".to_string()]);
        assert!(w.insert(&Spec::Dnf("kmahjongg".into())));
        assert!(w.dnf_removed.is_empty());
        assert_eq!(Spec::DnfRemoved("x".into()).display(), "dnf:-x");
    }

    #[test]
    fn render_round_trips_through_the_graft_evaluator() {
        let mut w = WorldRecord {
            node: Some("24".into()),
            npm: vec!["@biomejs/biome".into(), "pnpm@9".into()],
            cargo: vec![],
            apt: vec!["gh".into(), "curl".into()],
            dnf: vec!["@kde-desktop-environment".into(), "fcitx5".into()],
            dnf_removed: vec!["kmahjongg".into()],
            install: vec!["debian:trixie:x86_64#jq".into()],
            vendor: BTreeMap::new(),
            dotfiles: vec!["~/.config/nvim".into(), "~/.gitconfig".into()],
            files: [
                ("~/.xinputrc".to_string(), "keep".to_string()),
                ("~/.config/some dir".to_string(), "apt:foo".to_string()),
                ("~/.config/bar".to_string(), "dnf:bar".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        w.vendor.insert(
            "claude".into(),
            VendorEntry {
                installer: "curl -fsSL https://example.invalid/install.sh | bash -s -- \"${X}\""
                    .into(),
                uninstall: String::new(),
                owns: vec!["~/.local/bin/claude".into()],
                data: vec![],
            },
        );
        w.vendor.insert("agy".into(), VendorEntry::default());
        w.vendor.insert("my-tool.v2".into(), VendorEntry::default());
        w.vendor.insert("if".into(), VendorEntry::default());
        let src = w.render();
        let back = WorldRecord::parse(&src, Path::new("world.graft")).expect(&src);
        assert_eq!(back, w);
        assert_eq!(
            lang::fmt::format_source(&src).unwrap(),
            src,
            "rendered world should already be formatted"
        );

        let empty = WorldRecord::default();
        let back = WorldRecord::parse(&empty.render(), Path::new("world.graft")).unwrap();
        assert_eq!(back, empty);
    }

    #[test]
    fn parse_rejects_missing_binding() {
        let err = WorldRecord::parse("let x = 1\n", Path::new("w.graft")).unwrap_err();
        assert!(err.contains("missing `let world"), "{}", err);
    }
}
