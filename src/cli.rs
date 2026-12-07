use clap::{Parser as ClapParser, Subcommand, ValueEnum};
use graft_core::lang::types::{default_arch, default_release_for_provider, AbiDomain};
use graft_core::runtime::IsolationBackend;
use std::path::{Path, PathBuf};

/// Output style of `graft check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CheckFormat {
    /// Rich diagnostics with source excerpts and carets
    Human,
    /// One JSON document: `{ files: [{ file, ok, types, diagnostics }], errors }`
    Json,
    /// GitHub Actions `::error file=...` annotations (inline on PR diffs)
    Github,
}

/// Output format for `graft env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnvShellFormat {
    /// POSIX sh / bash / zsh `export` statements (use with `eval "$(graft env)"` or `.envrc`)
    Bash,
    /// Alias for `bash`
    Zsh,
    /// Alias for `bash`
    Sh,
    /// Fish shell `set -gx` statements (use with `graft env --shell fish | source`)
    Fish,
    /// Machine-readable JSON (`path`, `vars`, `scripts`, `hook`, `rootfs`, `lockfile`)
    Json,
}

#[derive(ClapParser)]
#[command(
    name = "graft",
    version,
    about = "Next-gen functional package manager: typed functional DSL + Debian-first siphoning + read-only CAS + zero-patch FHS"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum StoreAction {
    /// Re-hash every CAS object and report blobs whose content no longer matches its hash
    Verify {
        /// Delete corrupted blobs and every package/env that uses them (re-fetched on next use)
        #[arg(long)]
        repair: bool,
    },
    /// Clear cached upstream distro index files under `<store>/indices` (keeps CAS packages/envs)
    CleanCache,
}

#[derive(Subcommand)]
pub enum PkgbuildAction {
    /// Vendor a PKGBUILD recipe from the AUR (`aur:<name>`) or Arch's packaging repos (`arch:<name>`)
    Fetch {
        /// `aur:<name>` or `arch:<name>`
        source: String,
        /// Destination directory (default: `./pkgbuilds/<name>`)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Pin a specific git commit of the recipe repository
        #[arg(long)]
        rev: Option<String>,
        /// Replace an existing vendored recipe
        #[arg(long)]
        force: bool,
    },
    /// List vendored recipes under a directory (default: `./pkgbuilds`) with their dependencies
    List { dir: Option<PathBuf> },
}

#[derive(Subcommand)]
pub enum Commands {
    /// Type-check one or more .graft files (defaults to `./graft.graft`; catches ABI domain mismatches statically!)
    Check {
        /// File(s) to type-check (defaults to `./graft.graft`)
        files: Vec<PathBuf>,
        /// Output format: human (default), json, or github (Actions annotations)
        #[arg(long, value_enum, default_value = "human")]
        format: CheckFormat,
    },
    /// Type-check and evaluate a .graft file (defaults to `./graft.graft`), printing bindings and AST hashes
    Eval {
        /// Target `.graft` file (defaults to `./graft.graft`)
        #[arg(default_value = "graft.graft")]
        file: PathBuf,
        /// Show canonical AST content hashes (insensitive to comments/formatting/local names)
        #[arg(long)]
        hashes: bool,
        /// Emit evaluated bindings as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Resolve upstream distro dependencies, fetch into CAS, and write graft.lock
    Lock {
        /// Target `.graft` file (defaults to `./graft.graft`)
        #[arg(default_value = "graft.graft")]
        file: PathBuf,
        /// Target binding to lock (repeatable; defaults to `default` and every Shell, Build, App
        /// and Home binding)
        #[arg(short, long)]
        target: Vec<String>,
        /// Architecture to resolve for (repeatable: `--arch x86_64 --arch aarch64`; defaults to
        /// the host's). Entries for architectures not named are kept
        #[arg(long, value_name = "ARCH")]
        arch: Vec<String>,
        /// Output lockfile path (defaults to `graft.lock` in the recipe's directory)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Include Debian `Recommends` soft dependencies during resolution
        #[arg(long)]
        recommends: bool,
        /// Verify that the existing lockfile matches the `.graft` file without modifying it
        #[arg(long)]
        check: bool,
    },
    /// Enter an interactive development shell (like `nix develop`) for a Shell, Build, Env, or registry package
    Develop {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target`, `.#dev`, or `debian#jq,curl`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first Shell/Build/Env)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices and update graft.lock
        #[arg(long)]
        refresh: bool,
        /// Strict hermetic sandbox (`HOME=/tmp`, `/work`, `--clearenv`, no host `$HOME` or SSH agent)
        #[arg(long, conflicts_with = "host")]
        pure: bool,
        /// Stay in your own host shell (host `$PATH`, editor and other host programs) with the env's
        /// root binaries, vars, hook and scripts layered on top, like `eval "$(graft env)"`.
        /// Without it, a recipe with an `env` enters the FHS sandbox, where `/usr/bin` is the
        /// composed env, not the host's
        #[arg(long)]
        host: bool,
        /// Suppress the interactive welcome banner
        #[arg(short = 'q', long)]
        quiet: bool,
        /// Override interactive shell binary inside the environment (e.g. bash, zsh, sh)
        #[arg(long)]
        shell: Option<String>,
        /// Set or override environment variable(s) inside the shell (`KEY=VAL`, repeatable)
        #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
        env_vars: Vec<String>,
        /// Execute a command inside the development shell instead of starting an interactive shell (like `nix develop -c`)
        #[arg(
            short = 'c',
            long = "command",
            num_args = 1..,
            allow_hyphen_values = true
        )]
        command: Vec<String>,
    },
    /// Export devshell `PATH`, `vars`, `scripts`, and `hook` directly into your host shell (`eval "$(graft env)"` / `direnv`)
    Env {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target`, `.#dev`, or `debian#jq,curl`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first Shell/Build/Env)
        #[arg(short, long)]
        target: Option<String>,
        /// Output syntax: bash (default), zsh, sh, fish, or json
        #[arg(long, value_enum, default_value = "bash")]
        shell: EnvShellFormat,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices and update graft.lock
        #[arg(long)]
        refresh: bool,
        /// Expose all root package binaries including base shells/coreutils (by default base shells/coreutils are skipped so your host shell stays untouched)
        #[arg(long)]
        all_bins: bool,
        /// Print a ready-to-use `.envrc` snippet for `direnv` and exit
        #[arg(long)]
        direnv: bool,
        /// Set or override environment variable(s) (`KEY=VAL`, repeatable)
        #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
        env_vars: Vec<String>,
    },
    /// List or run project tasks declared in `shell { scripts = { ... } }`
    Task {
        /// Task name from `shell.scripts` (omit to list all available tasks)
        name: Option<String>,
        /// Target `.graft` file or installable (defaults to `./graft.graft`)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// Target Shell binding name (defaults to `default` or `dev`)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices and update graft.lock
        #[arg(long)]
        refresh: bool,
        /// Run the task in a strict hermetic `--pure` sandbox
        #[arg(long)]
        pure: bool,
        /// Run the task directly on the host with Graft's host-overlay shims on `PATH` (ideal alongside host `rustup`/IDE)
        #[arg(long)]
        host: bool,
        /// Emit task list as machine-readable JSON (when no task name is given)
        #[arg(long)]
        json: bool,
        /// Arguments forwarded to the task script
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Run a Build/App/Pkg directly (like `nix run`), or run a command inside a Shell/Env (`-- <cmd>`)
    Run {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target`, `.#app`, or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first runnable binding)
        #[arg(short, long)]
        target: Option<String>,
        /// Explicit binary/program name to execute from a Build, App, or Pkg
        #[arg(short = 'p', long)]
        program: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Set or override environment variable(s) for the run (`KEY=VAL`, repeatable)
        #[arg(short = 'e', long = "env", value_name = "KEY=VAL")]
        env_vars: Vec<String>,
        /// Arguments forwarded to the target program (or command + args when running inside a Shell/Env)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Enter an interactive shell inside the zero-patch FHS environment (alias for `graft develop`)
    Shell {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default` or first Shell/Build/Env)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Strict hermetic sandbox (`HOME=/tmp`, `/work`, `--clearenv`)
        #[arg(long)]
        pure: bool,
    },
    /// Execute a declarative `build { ... }` recipe with siphoned toolchain and CA output hashing
    Build {
        /// Target `.graft` file (defaults to `./graft.graft`)
        #[arg(default_value = "graft.graft")]
        file: PathBuf,
        /// Target Build binding name (defaults to `default` or first Build)
        #[arg(short, long)]
        target: Option<String>,
        /// Force isolation backend (bwrap, unshare, loader)
        #[arg(long)]
        backend: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Force a fresh rebuild bypassing the top-level build cache
        #[arg(long)]
        rebuild: bool,
        /// Create or atomically update a symlink pointing to the build output directory (like `nix build -o result`)
        #[arg(short = 'o', long = "out-link")]
        out_link: Option<PathBuf>,
    },
    /// Install a Build, App, Pkg, or registry package (e.g. `debian#jq`, `file.graft#target`) into `~/.graft/profile/bin`
    Install {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name (defaults to `default`)
        #[arg(short, long)]
        target: Option<String>,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
    },
    /// Upgrade installed packages (re-fetches upstream indices / rebuilds from origin), the default
    /// Node.js (`node@24` -> newest 24.x) and global npm tools
    Upgrade {
        /// A profile package, `node`, `npm:<pkg>`, `apt:<pkg>`, `apt` (apt update + upgrade),
        /// `dnf:<pkg>`, or `dnf` (dnf upgrade --refresh);
        /// everything graft manages if omitted
        name: Option<String>,
    },
    /// Open the graft dashboard in your browser: see what is installed, and upgrade, remove,
    /// adopt or install with a click (a local web page served by graft itself)
    Ui {
        /// Port on 127.0.0.1 to serve on (0 picks a free one)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print the address instead of opening a browser
        #[arg(long)]
        no_open: bool,
    },
    /// Remove a `graft install` package, or a world entry (`npm:pnpm`, `node`, `apt:htop`, `dnf:htop`,
    /// `cargo:foo`, or a tool such as `claude`) and drop it from the world record
    Remove {
        /// Package name (as shown by `graft profile list`) or world spec (as shown by `graft status`)
        name: String,
        /// Do not ask before running a tool's uninstaller or deleting its files
        #[arg(short, long)]
        yes: bool,
        /// Also delete a tool's settings and state (`data`), or `apt purge` a Debian package (a dnf package is
        /// removed, then its files in your home are offered for the trash)
        #[arg(long)]
        purge: bool,
    },
    /// Show what is installed on this machine: tracked in the world record, untracked, or missing
    Status {
        /// Emit the report as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Install and record in the world file: `node@24`, `npm:pnpm`, `apt:htop`, `dnf:htop`, `dnf:@<group>`, `cargo:<crate>`, or a known tool (`claude`)
    Add {
        /// World specs to install and record
        #[arg(required = true)]
        specs: Vec<String>,
    },
    /// Record something already installed in the world file (`claude`, `apt:gh`, `dnf:gh`, `dnf:@<group>`, `dnf:-<removed pkg>`, `cargo:<crate>`), without reinstalling it
    Adopt {
        /// World specs to record (a bare name is a tool: its executable and the paths it owns)
        specs: Vec<String>,
        /// Record every untracked apt/dnf package, dnf group and removal, cargo crate, and known tool that `graft status` shows
        #[arg(long)]
        all: bool,
        /// Shell command that installs the tool (run by `graft apply` when it is missing)
        #[arg(long)]
        installer: Option<String>,
        /// Shell command that uninstalls the tool (run by `graft remove`)
        #[arg(long)]
        uninstall: Option<String>,
        /// Path(s) holding the program, deleted by `graft remove` (repeatable)
        #[arg(long, value_name = "PATH")]
        owns: Vec<String>,
        /// Path(s) holding settings and state, deleted only by `graft remove --purge` (repeatable)
        #[arg(long, value_name = "PATH")]
        data: Vec<String>,
    },
    /// Drop entries from the world record without uninstalling anything
    Forget {
        #[arg(required = true)]
        specs: Vec<String>,
    },
    /// Make this machine match the world record (install what is missing; on a new machine, everything)
    Apply {
        /// Show the plan without changing anything
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before running recorded tool installers
        #[arg(short, long)]
        yes: bool,
    },
    /// Let graft look over the whole machine and propose everything it would tidy up; answer y/n
    Yolo {
        /// Accept every proposal without asking
        #[arg(short, long)]
        yes: bool,
        /// Only list the proposals
        #[arg(long)]
        dry_run: bool,
        /// List the proposals as JSON (for `graft ui`); changes nothing
        #[arg(long, conflicts_with_all = ["yes", "only"])]
        json: bool,
        /// Accept only the proposal with this key (as `--json` lists it); repeatable
        #[arg(long, value_name = "KEY")]
        only: Vec<String>,
    },
    /// Internal entrypoint of the graft-managed `npm` shim for `npm install -g` and friends
    #[command(name = "__npm-global", hide = true)]
    NpmGlobal {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Search upstream distro registries (defaults to Debian Trixie)
    Search {
        /// Substring query matched against package names and descriptions
        query: String,
        /// Registry specifier (`debian`, `debian:sid`, `arch`, `alpine`, `fedora`, `opensuse`, `void`, or `provider:release:arch`)
        #[arg(short, long, default_value = "debian")]
        registry: String,
        /// Maximum number of results to display
        #[arg(short = 'n', long, default_value_t = 25)]
        limit: usize,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Emit search results as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show detailed metadata and transitive closure size for a registry package (e.g. `debian#jq`)
    Info {
        /// Registry package reference (e.g. `debian#jq`, `debian:sid#ripgrep`, `arch#fd`)
        installable: String,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Emit package metadata as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Check local Graft environment health (isolation backend, keyring/gpgv, CAS store, PATH)
    Doctor {
        /// Emit diagnostics as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a Debian Trixie `graft.graft` file in the current directory (auto-detects Rust/Python/Node)
    Init {
        /// Overwrite an existing `graft.graft`
        #[arg(long)]
        force: bool,
    },
    /// Resolve and inspect the transitive dependency closure without downloading packages
    Tree {
        /// Target file or installable (defaults to `./graft.graft`; supports `file.graft#target` or `debian#jq`)
        installable: Option<String>,
        /// Target binding name
        #[arg(short, long)]
        target: Option<String>,
        /// Force refresh of cached upstream registry indices
        #[arg(long)]
        refresh: bool,
        /// Include Debian `Recommends` soft dependencies
        #[arg(long)]
        recommends: bool,
        /// Explain why a specific package is pulled into the closure (like `nix why-depends`)
        #[arg(long, value_name = "PKG")]
        why: Option<String>,
        /// Emit dependency closure as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Report known vulnerabilities (CVEs) in a lockfile, a .graft file's environments, or
    /// `provider#pkg` (Debian/Ubuntu/Alpine via OSV, Arch/CachyOS via the Arch security tracker)
    Audit {
        /// `graft.lock`, a .graft file (`file.graft#target`), or `debian#openssl`
        /// (defaults to `graft.lock` in the recipe's directory if present, else resolves the `.graft` file)
        installable: Option<String>,
        /// Target binding name
        #[arg(short, long)]
        target: Option<String>,
        /// Audit this lockfile instead of resolving
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Hide findings below this severity (unknown, negligible, low, medium, high, critical)
        #[arg(long, default_value = "low")]
        min_severity: String,
        /// Exit with status 1 when a *fixable* finding at or above this severity exists, i.e. an
        /// upgrade would remove it (`none` never fails)
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Let `--fail-on` also count vulnerabilities that have no fix yet
        #[arg(long)]
        strict: bool,
        /// Only report vulnerabilities that already have a fixed version
        #[arg(long)]
        fixable: bool,
        /// Force refresh of cached registry indices and tracker data
        #[arg(long)]
        refresh: bool,
        /// Emit findings as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Self-host: install `graft` itself into CAS and `~/.graft/profile/bin/graft`.
    /// Run from an installed copy inside a graft checkout, it builds and installs that checkout;
    /// an unchanged binary creates no new generation
    SelfInstall {
        /// Build a fresh optimized release binary of the enclosing graft checkout with
        /// `cargo build --release` before installing
        #[arg(long)]
        release: bool,
    },
    /// Manage atomic user profile generations (`~/.graft/profile`)
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Your home directory: who owns each dotfile (`status`, `claim`, `clean`, `restore`), and the
    /// declarative Home Manager (`home { username, packages, builds, files, vars }`)
    Home {
        #[command(subcommand)]
        action: HomeAction,
    },
    /// Garbage-collect unreferenced packages, envs, builds, and CAS objects
    Gc {
        /// Preview what would be deleted without removing anything
        #[arg(long)]
        dry_run: bool,
        /// Prune old profile & home generations before GC, keeping the active generation plus the newest N
        #[arg(long = "keep-generations")]
        keep_generations: Option<usize>,
    },
    /// Vendor and inspect Arch PKGBUILD recipes for `pkgbuild { src = ..., registry = arch }`
    Pkgbuild {
        #[command(subcommand)]
        action: PkgbuildAction,
    },
    /// Inspect the local Content-Addressed Store
    Store {
        /// Emit store statistics as machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<StoreAction>,
    },
    /// Format .graft files in place (defaults to `./graft.graft`); comments are preserved
    Fmt {
        /// Files to format; `-` reads stdin and writes the result to stdout (for editors)
        files: Vec<PathBuf>,
        /// Do not write; exit non-zero if any file is not formatted (for CI)
        #[arg(long)]
        check: bool,
        /// Print the formatted source to stdout instead of writing it
        #[arg(long)]
        stdout: bool,
        /// Show a unified diff of what would change (implies --check)
        #[arg(long)]
        diff: bool,
    },
    /// Interactive REPL: evaluate expressions and build up `let` bindings (`:help` for commands)
    Repl {
        /// Optional .graft file to load into the session first
        file: Option<PathBuf>,
    },
    /// Generate shell completion scripts for bash, zsh, or fish
    Completions {
        /// Target shell (`bash`, `zsh`, or `fish`)
        shell: String,
    },
    /// Internal entrypoint used by devshell host-command wrappers
    #[command(name = "__host-exec", hide = true)]
    HostExec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        argv: Vec<String>,
    },
    /// Internal entrypoint used by `isolate(...)` shim wrappers
    #[command(name = "__exec-rootfs", hide = true)]
    ExecRootfs {
        rootfs: PathBuf,
        program: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum ProfileAction {
    /// Show installed packages and profile generations
    List {
        /// Emit profile generations and installed packages as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Upgrade one or all installed packages in the active profile
    Upgrade { name: Option<String> },
    /// Remove an installed package from the active profile
    Remove { name: String },
    /// Show package differences between two profile generations
    Diff { from: u64, to: u64 },
    /// Prune old profile generations (always keeps the active generation plus the newest `--keep`)
    Prune {
        #[arg(long, default_value_t = 1)]
        keep: usize,
    },
    /// Atomically roll back to a previous profile generation
    Rollback { id: Option<u64> },
}

#[derive(Subcommand)]
pub enum HomeAction {
    /// Show who owns each dotfile and XDG directory in `$HOME` (known, orphaned, unknown, caches)
    Status {
        /// List every entry of every owner instead of the first few
        #[arg(long)]
        all: bool,
        /// Emit every entry as machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Skip measuring disk usage (faster)
        #[arg(long)]
        no_size: bool,
    },
    /// Record who owns a file in `$HOME` (a tool such as `agy`, `apt:<pkg>`, `dnf:<pkg>`, or any label such as `keep`)
    Claim {
        /// The file or directory (e.g. `~/.gemini`)
        path: PathBuf,
        /// Its owner: a tool name, `apt:<pkg>`, `dnf:<pkg>`, or a free label
        owner: String,
    },
    /// Keep dotfiles in `dotfiles/` next to world.graft (git-friendly) and symlink them back into `$HOME`
    Track {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Track even if it looks like it holds credentials (keys, tokens, `hosts.yml`, ...)
        #[arg(long)]
        allow_secrets: bool,
    },
    /// Stop tracking dotfiles: put the files back in `$HOME` as regular files
    Untrack {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Relink tracked dotfiles, taking back copies that programs replaced with regular files
    Sync {
        /// Show what would change
        #[arg(long)]
        dry_run: bool,
    },
    /// Drop claims from the world record
    Unclaim {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Move orphaned entries (or `--cache`, or the given paths) to graft's trash
    Clean {
        /// Specific entries to move to the trash instead of the orphans
        paths: Vec<PathBuf>,
        /// Also move every cache (`~/.cache/*`, shader caches) to the trash
        #[arg(long)]
        cache: bool,
        /// Show what would move without moving anything
        #[arg(long)]
        dry_run: bool,
        /// Do not ask first
        #[arg(short, long)]
        yes: bool,
    },
    /// List what `graft home clean` and `graft remove` moved to the trash
    Trash {
        /// Emit the trash as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Put a trash batch back where it was (default: the latest)
    Restore { id: Option<String> },
    /// Permanently delete trash batches
    EmptyTrash {
        /// Only batches older than this many days
        #[arg(long, value_name = "DAYS")]
        older_than: Option<u64>,
        /// Do not ask first
        #[arg(short, long)]
        yes: bool,
    },
    /// Build and atomically switch to a declarative `home { ... }` generation
    Switch {
        file: PathBuf,
        /// Target Home binding name (defaults to `default` or first Home)
        #[arg(short, long)]
        target: Option<String>,
        /// Evaluate and build without modifying `$HOME` symlinks
        #[arg(long)]
        dry_run: bool,
        /// Replay strictly from graft.lock without contacting upstream indices
        #[arg(long)]
        locked: bool,
    },
    /// List declarative home generations
    Generations {
        /// Emit home generations as machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Atomically roll back to a previous home generation
    Rollback { id: Option<u64> },
    /// Show binary, dotfile, and env var diffs between two home generations
    Diff { from: u64, to: u64 },
    /// Prune old home generations (always keeps the active generation plus the newest `--keep`)
    Prune {
        #[arg(long, default_value_t = 1)]
        keep: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallableRef {
    File {
        path: PathBuf,
        target: Option<String>,
    },
    Registry {
        domain: AbiDomain,
        packages: Vec<String>,
    },
}

pub fn default_release_for(provider: &str) -> &'static str {
    default_release_for_provider(provider)
}

pub fn default_shell_pkg_for(provider: &str) -> &'static str {
    match provider {
        "debian" => "bash",
        "arch" => "bash",
        "alpine" => "busybox",
        _ => "bash",
    }
}

pub fn parse_env_overrides(entries: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(format!(
                "invalid `--env` entry '{}' (expected `KEY=VALUE`)",
                raw
            ));
        };
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "invalid environment variable name '{}' in `--env {}`",
                k, raw
            ));
        }
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

pub fn parse_backend(backend: Option<&str>) -> Result<Option<IsolationBackend>, String> {
    match backend {
        Some("bwrap") => Ok(Some(IsolationBackend::Bubblewrap)),
        Some("unshare") => Ok(Some(IsolationBackend::UnshareChroot)),
        Some("loader") => Ok(Some(IsolationBackend::DirectLoader)),
        Some(other) => Err(format!("unknown backend '{}'", other)),
        None => Ok(None),
    }
}

pub fn parse_registry_spec(spec: &str) -> Result<AbiDomain, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(format!(
            "invalid registry specifier '{}' (expected `provider[:release[:arch]]`, e.g. `debian`, `debian:sid`, `arch`)",
            spec
        ));
    }
    let provider = parts[0];
    if !graft_core::lang::types::SUPPORTED_PROVIDERS.contains(&provider) {
        return Err(format!(
            "unsupported registry provider '{}' (supported: {})",
            provider,
            graft_core::lang::types::SUPPORTED_PROVIDERS.join(", ")
        ));
    }
    let release = parts
        .get(1)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_release_for(provider))
        .to_string();
    let arch = parts
        .get(2)
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or(default_arch())
        .to_string();
    Ok(AbiDomain {
        provider: provider.to_string(),
        release,
        arch,
        repos: Default::default(),
    })
}

/// Parse Nix-style installable references:
/// - omitted / `.`            -> `./graft.graft`
/// - `.#dev`                  -> `./graft.graft` binding `dev`
/// - `path/to/file.graft#foo` -> `path/to/file.graft` binding `foo`
/// - `debian#jq`              -> live Debian Trixie package `jq`
/// - `debian:sid#jq,curl`     -> live Debian Sid packages `jq`, `curl`
/// - `arch#jq`                -> live Arch package `jq`
/// - `alpine#jq`              -> live Alpine 3.21 package `jq`
pub fn parse_installable(
    raw: Option<&str>,
    target_flag: Option<&str>,
) -> Result<InstallableRef, String> {
    let raw_str = raw.unwrap_or(".");
    let (lhs, attr_opt) = match raw_str.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (raw_str, None),
    };

    if let Some(attr) = attr_opt {
        let looks_like_registry = !lhs.is_empty()
            && !lhs.contains('/')
            && !lhs.starts_with('.')
            && !lhs.ends_with(".graft")
            && !Path::new(lhs).exists();

        if looks_like_registry {
            let parts: Vec<&str> = lhs.split(':').collect();
            let provider = parts[0];
            if graft_core::lang::types::SUPPORTED_PROVIDERS.contains(&provider) {
                if target_flag.is_some() {
                    return Err(
                        "`--target` cannot be combined with a registry installable like `debian#jq`"
                            .to_string(),
                    );
                }
                if parts.len() > 3 {
                    return Err(format!(
                        "invalid registry specifier '{}' (expected `provider[:release[:arch]]#pkg`)",
                        lhs
                    ));
                }
                let release = parts
                    .get(1)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| default_release_for(provider))
                    .to_string();
                let arch = parts
                    .get(2)
                    .copied()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_arch())
                    .to_string();
                let packages: Vec<String> = attr
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if packages.is_empty() {
                    return Err(format!(
                        "missing package name after '#' in '{}' (e.g. `{}#jq`)",
                        raw_str, provider
                    ));
                }
                return Ok(InstallableRef::Registry {
                    domain: AbiDomain {
                        provider: provider.to_string(),
                        release,
                        arch,
                        repos: Default::default(),
                    },
                    packages,
                });
            }
        }
    }

    let attr_target = attr_opt.filter(|s| !s.is_empty()).map(str::to_string);
    if attr_target.is_some() && target_flag.is_some() {
        return Err("cannot specify both `#<target>` and `--target <target>`".to_string());
    }
    let target = target_flag.map(str::to_string).or(attr_target);

    let base_path = PathBuf::from(if lhs.is_empty() { "." } else { lhs });
    let path = if base_path.is_dir() {
        base_path.join("graft.graft")
    } else {
        base_path
    };

    Ok(InstallableRef::File { path, target })
}
