pub mod hostexec;
pub mod launch;
pub mod passthrough;
pub mod sandbox;

pub use passthrough::HOST_ROOT_MOUNT;

use crate::lang::eval::ShellScript;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus};

/// Configuration controlling how `graft develop` sets up the FHS environment.
#[derive(Debug, Clone, Default)]
pub struct DevShellOptions {
    /// Strict hermetic sandbox (`HOME=/tmp`, `/work`, `--clearenv`, no host `$HOME` or SSH agent).
    /// When `false` (default for `graft develop`), preserves real `$HOME`, real `$PWD`,
    /// whitelisted `/etc` files, `SSH_AUTH_SOCK`, and safe interactive host env vars.
    pub pure: bool,
    /// Optional directory containing materialized `shell.scripts` executables.
    pub scripts_dir: Option<PathBuf>,
}

/// Interactive/coreutils base packages skipped by default in host-overlay `graft env`
/// so `eval "$(graft env)"` does not hijack the user's host shell or basic coreutils
/// unless `--all-bins` is requested or no other root packages exist.
pub const HOST_ENV_SKIP_PACKAGES: &[&str] = &[
    "bash",
    "dash",
    "zsh",
    "fish",
    "ash",
    "sh",
    "busybox",
    "coreutils",
    "coreutils-full",
];

fn next_runtime_tmp_tag() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}", std::process::id(), seq)
}

fn list_ready_dir_entries(dir: &Path) -> Vec<String> {
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if !n.starts_with('.') {
                entries.push(n);
            }
        }
    }
    entries.sort();
    entries
}

/// Materializes `shell.scripts` as executable `/bin/sh` wrappers in a content-addressed
/// directory under `<store_root>/envs/.scripts/<hash>/`.
pub fn materialize_shell_scripts(
    store_root: &Path,
    scripts: &BTreeMap<String, ShellScript>,
) -> Result<Option<PathBuf>, String> {
    if scripts.is_empty() {
        return Ok(None);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"graft-shell-scripts-v2\0");
    for (name, script) in scripts {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(script.exec.as_bytes());
        hasher.update(b"\0");
    }
    let digest = hex::encode(hasher.finalize());
    let dir = store_root.join("envs").join(".scripts").join(&digest[..16]);
    let sentinel = dir.join(".ready-v1");
    if sentinel.is_file() {
        return Ok(Some(dir));
    }

    let parent = dir.parent().unwrap_or(store_root);
    fs::create_dir_all(parent).map_err(|e| format!("mkdir scripts parent: {}", e))?;
    let tmp_dir = parent.join(format!(".tmp-scripts-{}", next_runtime_tmp_tag()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp scripts dir: {}", e))?;

    for (name, script) in scripts {
        let body = render_shell_script_wrapper(&script.exec);
        let path = tmp_dir.join(name);
        fs::write(&path, body).map_err(|e| format!("write script {}: {}", name, e))?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o755));
    }
    fs::write(tmp_dir.join(".ready-v1"), b"ok")
        .map_err(|e| format!("write scripts sentinel: {}", e))?;

    if sentinel.is_file() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(Some(dir));
    }
    match fs::rename(&tmp_dir, &dir) {
        Ok(()) => Ok(Some(dir)),
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            if sentinel.is_file() {
                Ok(Some(dir))
            } else {
                Err(format!("commit scripts dir {}: {}", dir.display(), e))
            }
        }
    }
}

/// Checks whether `name` is a valid POSIX shell variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_valid_shell_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Splits a shell command line into leading whitespace-separated tokens while respecting
/// single quotes, double quotes, and backslash escapes. Returns `(tokens, has_comment)`.
fn split_shell_words_basic(cmd: &str) -> (Vec<String>, bool) {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_comment = false;

    for ch in cmd.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => cur.push(ch),
            }
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            '#' if cur.is_empty() => {
                has_comment = true;
                break;
            }
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    (words, has_comment)
}

fn is_env_assignment_word(word: &str) -> bool {
    word.split_once('=')
        .map(|(k, _)| is_valid_shell_ident(k))
        .unwrap_or(false)
}

/// Renders a POSIX `/bin/sh` wrapper for a `shell.scripts` command.
/// - Plain single external commands use `exec <cmd> "$@"` for clean signal forwarding.
/// - Commands with leading `VAR=val` assignments or argument-taking builtins (`echo`, `printf`,
///   etc.) run `<cmd> "$@"` under `set -e` (since POSIX `exec VAR=val cmd` is invalid).
/// - Compound, multiline, commented, or positional-arg-referencing scripts run verbatim under `set -e`.
pub fn render_shell_script_wrapper(exec_cmd: &str) -> String {
    let trimmed = exec_cmd.trim();
    let is_compound = trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains(';')
        || trimmed.contains('|')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains("$@")
        || trimmed.contains("$*")
        || trimmed.contains("$1")
        || trimmed.ends_with('&')
        || trimmed.starts_with('(')
        || trimmed.starts_with('{');
    if is_compound {
        return format!("#!/bin/sh\nset -e\n{}\n", trimmed);
    }

    let (words, has_comment) = split_shell_words_basic(trimmed);
    if has_comment || words.is_empty() {
        return format!("#!/bin/sh\nset -e\n{}\n", trimmed);
    }

    // Count leading `VAR=val` assignments (e.g. `RUSTDOCFLAGS='-D warnings' cargo doc`).
    let first_cmd_idx = words.iter().position(|w| !is_env_assignment_word(w));
    let Some(cmd_idx) = first_cmd_idx else {
        // Assignment-only statement
        return format!("#!/bin/sh\nset -e\n{}\n", trimmed);
    };
    let cmd_word = words[cmd_idx].as_str();

    // Shell control/state keywords and builtins that must not have `exec` or `"$@"` forced onto them.
    const VERBATIM_SHELL_HEADS: &[&str] = &[
        "!", ".", ":", "cd", "eval", "exit", "export", "for", "if", "local", "read", "readonly",
        "return", "set", "shift", "source", "trap", "ulimit", "umask", "unset", "until", "wait",
        "while", "case",
    ];
    if VERBATIM_SHELL_HEADS.contains(&cmd_word) {
        return format!("#!/bin/sh\nset -e\n{}\n", trimmed);
    }

    // Builtins that accept arguments (or already-present `exec` / leading `VAR=val` assignments)
    // cannot be prefixed with `exec ` in POSIX `/bin/sh`, but can still forward `"$@"`.
    const FORWARD_NO_EXEC_HEADS: &[&str] = &[
        "exec", "echo", "printf", "test", "[", "true", "false", "pwd", "command", "type",
    ];
    if cmd_idx > 0 || FORWARD_NO_EXEC_HEADS.contains(&cmd_word) {
        format!("#!/bin/sh\nset -e\n{} \"$@\"\n", trimmed)
    } else {
        format!("#!/bin/sh\nset -e\nexec {} \"$@\"\n", trimmed)
    }
}

/// Materializes zero-patch host-runnable shims for an environment's root packages so
/// `graft env` / `direnv` can expose distro binaries directly on the host `PATH`
/// without entering a container or running `patchelf`.
pub fn materialize_host_dev_bins(
    env_dir: &Path,
    rootfs: &Path,
    allow_bins: &[String],
    all_bins: bool,
) -> Result<(PathBuf, Vec<String>), String> {
    let mut sorted = allow_bins.to_vec();
    sorted.sort();
    sorted.dedup();

    let mut hasher = Sha256::new();
    hasher.update(b"graft-host-dev-bins-v2\0");
    hasher.update(rootfs.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(if all_bins { b"all\0" } else { b"flt\0" });
    for b in &sorted {
        hasher.update(b.as_bytes());
        hasher.update(b"\0");
    }
    let key = &hex::encode(hasher.finalize())[..12];
    let dir_name = if all_bins {
        format!("host-dev-bin-all-{}", key)
    } else {
        format!("host-dev-bin-{}", key)
    };
    let out_dir = env_dir.join(dir_name);
    let sentinel = out_dir.join(".ready-v1");
    if sentinel.is_file() {
        return Ok((out_dir.clone(), list_ready_dir_entries(&out_dir)));
    }

    let tmp_dir = env_dir.join(format!(".tmp-host-dev-bin-{}", next_runtime_tmp_tag()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp host-dev-bin: {}", e))?;

    let candidates = vec![rootfs.display().to_string()];
    let allow_opt = if sorted.is_empty() {
        None
    } else {
        Some(sorted.as_slice())
    };
    let mut exposed = Vec::new();
    for (name, spec) in launch::build_app_launch_specs(rootfs, &candidates, allow_opt, !all_bins) {
        let script = launch::render_sh_shim(&spec);
        let p = tmp_dir.join(&name);
        fs::write(&p, script).map_err(|e| format!("write host dev shim {}: {}", name, e))?;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
        exposed.push(name);
    }
    fs::write(tmp_dir.join(".ready-v1"), b"ok")
        .map_err(|e| format!("write host-dev-bin sentinel: {}", e))?;

    if sentinel.is_file() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok((out_dir.clone(), list_ready_dir_entries(&out_dir)));
    }
    match fs::rename(&tmp_dir, &out_dir) {
        Ok(()) => {
            exposed.sort();
            Ok((out_dir, exposed))
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            if sentinel.is_file() {
                Ok((out_dir.clone(), list_ready_dir_entries(&out_dir)))
            } else {
                Err(format!("commit host-dev-bin {}: {}", out_dir.display(), e))
            }
        }
    }
}

/// Discovers `lib/` and `lib64/` directories inside prefix-mounted remote archives
/// (`<rootfs>/graft/pkg/<slug>/{lib,lib64}`) as rootfs-relative paths.
pub fn collect_archive_lib_dirs(rootfs: &Path) -> Vec<String> {
    let pkg_root = rootfs.join("graft/pkg");
    let Ok(rd) = fs::read_dir(&pkg_root) else {
        return Vec::new();
    };
    let mut slugs: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    slugs.sort();
    let mut out = Vec::new();
    for slug in slugs {
        for sub in ["lib", "lib64"] {
            let rel = format!("graft/pkg/{}/{}", slug, sub);
            if rootfs.join(&rel).is_dir() {
                out.push(rel);
            }
        }
    }
    out
}

/// Computes the `LD_LIBRARY_PATH` value inside a chroot/bwrap namespace for any prefix-mounted
/// remote archives in `rootfs`, preserving any user-supplied `LD_LIBRARY_PATH` ahead of it.
pub fn archive_ld_library_path(
    rootfs: &Path,
    extra_vars: &BTreeMap<String, String>,
) -> Option<String> {
    let dirs = collect_archive_lib_dirs(rootfs);
    if dirs.is_empty() {
        return None;
    }
    let appended = dirs
        .iter()
        .map(|r| format!("/{}", r))
        .collect::<Vec<_>>()
        .join(":");
    match extra_vars.get("LD_LIBRARY_PATH") {
        Some(existing) if !existing.is_empty() => Some(format!("{}:{}", existing, appended)),
        _ => Some(appended),
    }
}

/// Rewrites virtual `/graft/pkg/<slug>` prefixes in `value` to their real host paths under
/// `<rootfs>/graft/pkg/<slug>` for non-chroot execution modes (`DirectLoader`, `graft env`).
pub fn rewrite_graft_pkg_path_str(value: &str, rootfs: &Path) -> String {
    if !value.contains("/graft/pkg/") {
        return value.to_string();
    }
    let pkg_root = rootfs.join("graft/pkg");
    let Ok(rd) = fs::read_dir(&pkg_root) else {
        return value.to_string();
    };
    let mut slugs: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    // Longest first so a shorter slug cannot partially match a longer one.
    slugs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let mut out = value.to_string();
    for slug in slugs {
        let needle = format!("/graft/pkg/{}", slug);
        if out.contains(&needle) {
            let host_path = pkg_root.join(&slug).display().to_string();
            out = out.replace(&needle, &host_path);
        }
    }
    out
}

/// Rewrites `/graft/pkg/<slug>` prefixes across an entire environment variable map for host /
/// `DirectLoader` execution.
pub fn rewrite_graft_pkg_vars(vars: &mut BTreeMap<String, String>, rootfs: &Path) {
    for val in vars.values_mut() {
        if val.contains("/graft/pkg/") {
            *val = rewrite_graft_pkg_path_str(val, rootfs);
        }
    }
}

/// Rewrites sandbox `/inputs/<name>` prefixes to the host build output directories for `graft env`
/// and `DirectLoader` execution.
pub fn rewrite_input_path_str(value: &str, mounted_inputs: &[(String, PathBuf)]) -> String {
    if mounted_inputs.is_empty() || !value.contains("/inputs/") {
        return value.to_string();
    }
    let mut ordered: Vec<(&str, &Path)> = mounted_inputs
        .iter()
        .map(|(dir, path)| (dir.as_str(), path.as_path()))
        .collect();
    ordered.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
    let mut out = value.to_string();
    for (dir, host_path) in ordered {
        let needle = format!("/inputs/{}", dir);
        if out.contains(&needle) {
            out = out.replace(&needle, &host_path.display().to_string());
        }
    }
    out
}

/// Rewrites `/inputs/<name>` prefixes across an entire environment variable map.
pub fn rewrite_input_vars(
    vars: &mut BTreeMap<String, String>,
    mounted_inputs: &[(String, PathBuf)],
) {
    if mounted_inputs.is_empty() {
        return;
    }
    for val in vars.values_mut() {
        if val.contains("/inputs/") {
            *val = rewrite_input_path_str(val, mounted_inputs);
        }
    }
}

/// Discovers existing `pkgconfig` directories inside a materialized FHS rootfs so
/// host-overlay `graft env` automatically wires `PKG_CONFIG_PATH` for `-dev` libraries.
pub fn collect_pkg_config_dirs(rootfs: &Path) -> Vec<PathBuf> {
    let mut candidates: Vec<String> = [
        "usr/lib/x86_64-linux-gnu/pkgconfig",
        "usr/lib/aarch64-linux-gnu/pkgconfig",
        "usr/lib64/pkgconfig",
        "usr/lib/pkgconfig",
        "usr/share/pkgconfig",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    if let Ok(rd) = fs::read_dir(rootfs.join("graft/pkg")) {
        let mut slugs: Vec<String> = rd
            .flatten()
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        slugs.sort();
        for slug in slugs {
            for sub in ["lib/pkgconfig", "lib64/pkgconfig", "share/pkgconfig"] {
                candidates.push(format!("graft/pkg/{}/{}", slug, sub));
            }
        }
    }
    let mut out = Vec::new();
    for rel in candidates {
        let p = rootfs.join(&rel);
        if p.is_dir() {
            if let Ok(mut rd) = fs::read_dir(&p) {
                if rd.any(|e| {
                    e.ok()
                        .and_then(|e| e.file_name().to_str().map(|s| s.ends_with(".pc")))
                        .unwrap_or(false)
                }) {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationBackend {
    /// Bubblewrap (unprivileged user + mount namespace with clean virtual FHS)
    Bubblewrap,
    /// Native util-linux `unshare --user --map-root-user --mount` + read-only bind rootfs
    UnshareChroot,
    /// Zero-privilege direct dynamic loader fallback (`ld-linux` / `ld-musl` --library-path)
    /// Used automatically when kernel/AppArmor disables unprivileged user namespaces.
    DirectLoader,
}

impl IsolationBackend {
    pub fn label(&self) -> &'static str {
        match self {
            IsolationBackend::Bubblewrap => "bwrap (Linux user+mount namespace)",
            IsolationBackend::UnshareChroot => "unshare (Linux user+mount namespace)",
            IsolationBackend::DirectLoader => "direct ld-loader (zero-patch fallback)",
        }
    }
}

/// Probe which zero-patch FHS isolation backend is available on this host kernel.
pub fn detect_backend() -> IsolationBackend {
    if command_succeeds(
        "bwrap",
        &["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"],
    ) {
        return IsolationBackend::Bubblewrap;
    }
    let unshare = find_host_binary("unshare");
    let mount = find_host_binary("mount");
    if unshare.is_absolute()
        && mount.is_absolute()
        && command_succeeds(
            unshare.to_str().unwrap_or("unshare"),
            &[
                "--user",
                "--map-root-user",
                "--mount",
                "--",
                "/bin/sh",
                "-c",
                "true",
            ],
        )
    {
        return IsolationBackend::UnshareChroot;
    }
    IsolationBackend::DirectLoader
}

/// `bin` on the host: the first match on `$PATH`, else in the standard system directories.
/// Debian leaves `/usr/sbin` off ordinary users' `$PATH`, but tools graft needs live there
/// (`pivot_root` for host passthrough).
pub fn find_host_binary(bin: &str) -> PathBuf {
    let path_dirs = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default();
    let system_dirs = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from);
    path_dirs
        .iter()
        .chain(system_dirs.iter())
        .map(|dir| dir.join(bin))
        .find(|cand| cand.is_file())
        .unwrap_or_else(|| PathBuf::from(bin))
}

fn command_succeeds(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Locates the env's dynamic loader, preferring a regular file: distro symlinks such as Debian's
/// `/usr/lib64/ld-linux-x86-64.so.2 -> /lib/x86_64-linux-gnu/...` are absolute and would resolve
/// against whatever root the shim runs in.
pub fn find_loader_rel(rootfs: &Path) -> Option<String> {
    for dir in [
        "usr/lib/x86_64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "lib",
        "usr/lib",
        "usr/lib64",
        "lib64",
    ] {
        if let Ok(rd) = fs::read_dir(rootfs.join(dir)) {
            let mut names: Vec<String> = rd
                .flatten()
                .filter(|e| {
                    e.path()
                        .symlink_metadata()
                        .map(|m| m.is_file())
                        .unwrap_or(false)
                })
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("ld-linux") || n.starts_with("ld-musl-"))
                .collect();
            names.sort();
            if let Some(n) = names.into_iter().next() {
                return Some(format!("{}/{}", dir, n));
            }
        }
    }
    None
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// File in a shim directory listing host paths of Nix store paths (`<env>/rootfs/nix/store/<p>`)
/// that sandboxes using those shims must expose at `/nix/store/<p>`.
pub const NIX_STORE_MANIFEST: &str = ".graft-nix-store";

/// Generate executable shim wrappers for `isolate(...)` tools so cross-distro CLI binaries
/// can sit side-by-side in a single `$PATH` while each executes via its own FHS libraries.
pub fn materialize_shims(
    shim_dir: &Path,
    isolated_apps: &[(String, PathBuf)],
) -> Result<Vec<String>, String> {
    let items: Vec<(String, PathBuf, Option<Vec<String>>)> = isolated_apps
        .iter()
        .map(|(h, p)| (h.clone(), p.clone(), None))
        .collect();
    materialize_shims_filtered(shim_dir, &items)
}

/// Like `materialize_shims`, but restricts exposed executables per app to `allow_bins` when
/// provided (preventing dependency binaries such as `ldd`, `iconv`, `getent` from polluting PATH).
/// Handles dynamic ELFs, static ELFs, symlinks inside rootfs, and `#!` scripts cleanly via
/// `runtime::launch`.
pub fn materialize_shims_filtered(
    shim_dir: &Path,
    isolated_apps: &[(String, PathBuf, Option<Vec<String>>)],
) -> Result<Vec<String>, String> {
    let parent = shim_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir shim parent: {}", e))?;
    let tmp_dir = parent.join(format!(
        ".tmp-{}-{}",
        shim_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "shims".to_string()),
        std::process::id()
    ));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp shim_dir: {}", e))?;

    let mut exposed = Vec::new();
    let mut seen_names = std::collections::BTreeSet::new();
    let mut nix_paths: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();

    for (env_hash, rootfs, allow_bins) in isolated_apps {
        if let Ok(rd) = fs::read_dir(rootfs.join("nix/store")) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                nix_paths.entry(name).or_insert_with(|| e.path());
            }
        }
        let env_dir_name = rootfs
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| env_hash.clone());
        let candidates = vec![
            format!("/graft-envs/{}/rootfs", env_dir_name),
            rootfs.display().to_string(),
        ];

        for (name, spec) in
            launch::build_app_launch_specs(rootfs, &candidates, allow_bins.as_deref(), false)
        {
            if seen_names.contains(&name) {
                continue;
            }
            let script = launch::render_sh_shim(&spec);
            let shim_path = tmp_dir.join(&name);
            fs::write(&shim_path, script).map_err(|e| format!("write shim {}: {}", name, e))?;
            let _ = fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755));
            seen_names.insert(name.clone());
            exposed.push(format!(
                "{} (isolated:{})",
                name,
                &env_hash[..8.min(env_hash.len())]
            ));
        }
    }

    if !nix_paths.is_empty() {
        let manifest: String = nix_paths
            .values()
            .map(|p| format!("{}\n", p.display()))
            .collect();
        fs::write(tmp_dir.join(NIX_STORE_MANIFEST), manifest)
            .map_err(|e| format!("write {}: {}", NIX_STORE_MANIFEST, e))?;
    }

    if shim_dir.exists() {
        let _ = fs::remove_dir_all(shim_dir);
    }
    fs::rename(&tmp_dir, shim_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&tmp_dir);
        format!("commit shim dir {}: {}", shim_dir.display(), e)
    })?;

    Ok(exposed)
}

/// bwrap arguments exposing the Nix store paths a shim directory needs at `/nix/store`
/// (a tmpfs holding the primary rootfs' own store paths plus every isolated Nix closure).
pub fn nix_store_bwrap_args(rootfs: &Path, shim_dir: Option<&Path>) -> Vec<std::ffi::OsString> {
    nix_store_bwrap_args_ex(rootfs, shim_dir, false)
}

pub fn nix_store_bwrap_args_ex(
    rootfs: &Path,
    shim_dir: Option<&Path>,
    tmpfs_root: bool,
) -> Vec<std::ffi::OsString> {
    let Some(manifest) = shim_dir.and_then(|d| fs::read_to_string(d.join(NIX_STORE_MANIFEST)).ok())
    else {
        return Vec::new();
    };
    if !tmpfs_root && !rootfs.join("nix/store").is_dir() {
        eprintln!("  [warn] rootfs has no /nix/store mount point; isolated Nix tools fall back to nested bwrap");
        return Vec::new();
    }
    let mut paths: std::collections::BTreeMap<String, PathBuf> = std::collections::BTreeMap::new();
    if let Ok(rd) = fs::read_dir(rootfs.join("nix/store")) {
        for e in rd.flatten() {
            paths.insert(e.file_name().to_string_lossy().to_string(), e.path());
        }
    }
    for line in manifest.lines().filter(|l| !l.is_empty()) {
        let p = PathBuf::from(line);
        if let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) {
            paths.entry(name).or_insert(p);
        }
    }
    let mut args: Vec<std::ffi::OsString> = vec!["--tmpfs".into(), "/nix/store".into()];
    for (name, host) in paths {
        args.push("--ro-bind".into());
        args.push(host.into_os_string());
        args.push(format!("/nix/store/{}", name).into());
    }
    args
}

/// Materializes runnable host wrappers for all executables in a custom build's `$OUT/bin`:
/// - Dynamic ELFs are wrapped with their toolchain's dynamic loader + library path (so builds
///   compiled against a Debian/Arch/Alpine toolchain work seamlessly on any Linux host, e.g. NixOS).
/// - Static ELFs and scripts are symlinked directly to `$OUT/bin/<name>`.
pub fn materialize_build_shims(
    shim_dir: &Path,
    tc_rootfs: &Path,
    output_dir: &Path,
) -> Result<Vec<String>, String> {
    let src_bin_dir = output_dir.join("bin");
    if !src_bin_dir.is_dir() {
        return Ok(Vec::new());
    }
    let parent = shim_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir build shim parent: {}", e))?;
    let tmp_dir = parent.join(format!(".tmp-build-shims-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir tmp build shim dir: {}", e))?;

    let loader = find_dynamic_loader(tc_rootfs);
    let mut lib_parts = Vec::new();
    let out_lib = output_dir.join("lib");
    if out_lib.is_dir() {
        lib_parts.push(out_lib.display().to_string());
    }
    let tc_libs = build_library_path(tc_rootfs);
    if !tc_libs.is_empty() {
        lib_parts.push(tc_libs);
    }
    let lib_path = lib_parts.join(":");

    let mut exposed = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(&src_bin_dir)
        .map_err(|e| format!("read_dir {}: {}", src_bin_dir.display(), e))?
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let abs = fs::canonicalize(&p).unwrap_or(p);
        let bytes = fs::read(&abs).unwrap_or_default();
        let is_dyn_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" && elf_has_interp(&bytes);

        let dst = tmp_dir.join(&name);
        if is_dyn_elf {
            if let Some(ref ld) = loader {
                let script = format!(
                    "#!/bin/sh\nexec {} --argv0 {} --library-path {} {} \"$@\"\n",
                    sh_quote(&ld.display().to_string()),
                    sh_quote(&name),
                    sh_quote(&lib_path),
                    sh_quote(&abs.display().to_string()),
                );
                fs::write(&dst, script).map_err(|e| format!("write build shim {}: {}", name, e))?;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
            } else {
                std::os::unix::fs::symlink(&abs, &dst)
                    .map_err(|e| format!("symlink build bin {}: {}", name, e))?;
            }
        } else if bytes.starts_with(b"#!") {
            if let Some(wrapper) =
                build_host_script_wrapper(tc_rootfs, &abs, &bytes, loader.as_deref(), &lib_path)
            {
                fs::write(&dst, wrapper)
                    .map_err(|e| format!("write build script shim {}: {}", name, e))?;
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
            } else {
                std::os::unix::fs::symlink(&abs, &dst)
                    .map_err(|e| format!("symlink build bin {}: {}", name, e))?;
            }
        } else {
            std::os::unix::fs::symlink(&abs, &dst)
                .map_err(|e| format!("symlink build bin {}: {}", name, e))?;
        }
        exposed.push(name);
    }

    if shim_dir.exists() {
        let _ = fs::remove_dir_all(shim_dir);
    }
    fs::rename(&tmp_dir, shim_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&tmp_dir);
        format!("commit build shim dir {}: {}", shim_dir.display(), e)
    })?;
    Ok(exposed)
}

/// Emits targeted, non-polluting environment variable defaults for host/isolated shims
/// so multi-file ecosystems (CA bundles, git-core helpers, Python stdlib, terminfo) work
/// seamlessly on any Linux host without mutating ELF binaries.
fn build_shim_env_setup(rootfs: &Path, bin_name: &str) -> String {
    let mut out = String::new();
    for (k, v) in launch::collect_loader_env_defaults(rootfs, bin_name) {
        if k == "SSL_CERT_FILE" {
            out.push_str(&format!(
                "[ -n \"${{{k}:-}}\" ] || [ ! -f \"{v}\" ] || export {k}=\"{v}\"\n",
                k = k,
                v = v
            ));
        } else {
            out.push_str(&format!(
                "[ -n \"${{{k}:-}}\" ] || export {k}=\"{v}\"\n",
                k = k,
                v = v
            ));
        }
    }
    out
}

fn has_python_stdlib(rootfs: &Path) -> bool {
    let Ok(rd) = fs::read_dir(rootfs.join("usr/lib")) else {
        return false;
    };
    rd.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        name.starts_with("python3.") && e.path().is_dir()
    })
}

fn build_host_script_wrapper(
    tc_rootfs: &Path,
    script_abs: &Path,
    bytes: &[u8],
    loader: Option<&Path>,
    lib_path: &str,
) -> Option<String> {
    let (interp_raw, interp_arg) = parse_shebang(bytes)?;
    let interp_name = Path::new(&interp_raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sh");
    // POSIX `/bin/sh` is universally available on Linux hosts; keep plain symlink for simple sh scripts.
    if interp_raw == "/bin/sh" {
        return None;
    }
    let interp_path = resolve_bin_in_rootfs(tc_rootfs, &interp_raw)?;
    let interp_bytes = fs::read(&interp_path).ok()?;
    let interp_is_dyn = interp_bytes.len() >= 4
        && &interp_bytes[..4] == b"\x7fELF"
        && elf_has_interp(&interp_bytes);
    let extra_arg = interp_arg
        .map(|a| format!(" {}", sh_quote(&a)))
        .unwrap_or_default();
    let root_quoted = sh_quote(&tc_rootfs.display().to_string());
    let env_setup = build_shim_env_setup(tc_rootfs, interp_name);

    if interp_is_dyn {
        let ld = loader?;
        Some(format!(
            "#!/bin/sh\nR={root}\n{env_setup}exec {ld} --argv0 {argv0} --library-path {libs} {interp}{earg} {script} \"$@\"\n",
            root = root_quoted,
            env_setup = env_setup,
            ld = sh_quote(&ld.display().to_string()),
            argv0 = sh_quote(interp_name),
            libs = sh_quote(lib_path),
            interp = sh_quote(&interp_path.display().to_string()),
            earg = extra_arg,
            script = sh_quote(&script_abs.display().to_string()),
        ))
    } else {
        Some(format!(
            "#!/bin/sh\nR={root}\n{env_setup}exec {interp}{earg} {script} \"$@\"\n",
            root = root_quoted,
            env_setup = env_setup,
            interp = sh_quote(&interp_path.display().to_string()),
            earg = extra_arg,
            script = sh_quote(&script_abs.display().to_string()),
        ))
    }
}

fn parse_shebang(bytes: &[u8]) -> Option<(String, Option<String>)> {
    let first_line = bytes.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(first_line)
        .ok()?
        .strip_prefix("#!")?
        .trim();
    let mut parts = line.split_whitespace();
    let interp = parts.next()?.to_string();
    let mut arg = parts.next().map(str::to_string);
    if interp.ends_with("/env") {
        // Skip env options like `-S` (`#!/usr/bin/env -S python3 -u`)
        while arg.as_deref().map(|a| a.starts_with('-')).unwrap_or(false) {
            arg = parts.next().map(str::to_string);
        }
        let real_interp = arg?;
        Some((real_interp, parts.next().map(str::to_string)))
    } else {
        Some((interp, arg))
    }
}

/// Detect the best available interactive shell inside a materialized FHS rootfs.
pub fn detect_shell_in_rootfs(rootfs: &Path, preferred: Option<&str>) -> Result<String, String> {
    if let Some(sh) = preferred {
        if resolve_bin_in_rootfs(rootfs, sh).is_some() {
            return Ok(sh.to_string());
        }
        return Err(format!(
            "requested shell '{}' not found inside FHS environment {}",
            sh,
            rootfs.display()
        ));
    }
    for candidate in ["bash", "zsh", "dash", "ash", "sh"] {
        if resolve_bin_in_rootfs(rootfs, candidate).is_some() {
            return Ok(candidate.to_string());
        }
    }
    Err(format!(
        "no POSIX shell (bash/zsh/dash/sh) found inside FHS environment {}; add e.g. `bash` to your env",
        rootfs.display()
    ))
}

/// Execute a program inside an FHS rootfs, optionally running a `shellHook` first in the same
/// environment so exported variables and setup commands take effect before `exec "$@"`.
pub fn exec_in_rootfs_with_hook(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    hook: Option<&str>,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    exec_in_rootfs_with_inputs(
        rootfs,
        program,
        args,
        extra_vars,
        shim_dir,
        &[],
        hook,
        force_backend,
    )
}

/// Like `exec_in_rootfs_with_hook`, while additionally mounting upstream `build.inputs` outputs
/// read-only at `/inputs/<safe_name>` (and adding `/inputs/<safe_name>/bin` to `$PATH`).
#[allow(clippy::too_many_arguments)]
pub fn exec_in_rootfs_with_inputs(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
    hook: Option<&str>,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    let opts = DevShellOptions {
        pure: true,
        scripts_dir: None,
    };
    exec_dev_shell(
        rootfs,
        program,
        args,
        extra_vars,
        shim_dir,
        mounted_inputs,
        hook,
        &opts,
        force_backend,
    )
}

/// Execute an interactive or single-command development shell with configurable isolation
/// (`opts.pure = false` preserves real `$HOME`, `$PWD`, safe `/etc`, and `SSH_AUTH_SOCK`;
/// `opts.pure = true` enters a strict hermetic `/work` + `HOME=/tmp` sandbox) and optional
/// materialized `shell.scripts` executables on `$PATH`.
#[allow(clippy::too_many_arguments)]
pub fn exec_dev_shell(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
    hook: Option<&str>,
    opts: &DevShellOptions,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    if let Some(h) = hook.map(str::trim).filter(|s| !s.is_empty()) {
        let script = format!("{}\nexec \"$@\"", h);
        let mut sh_args = Vec::with_capacity(args.len() + 4);
        sh_args.push("-c".to_string());
        sh_args.push(script);
        sh_args.push("graft-develop".to_string());
        sh_args.push(program.to_string());
        sh_args.extend(args.iter().cloned());
        return exec_in_rootfs_internal(
            rootfs,
            "sh",
            &sh_args,
            extra_vars,
            shim_dir,
            mounted_inputs,
            opts,
            force_backend,
        );
    }
    exec_in_rootfs_internal(
        rootfs,
        program,
        args,
        extra_vars,
        shim_dir,
        mounted_inputs,
        opts,
        force_backend,
    )
}

/// Execute a built artifact binary (`<output_dir>/bin/<bin_name>`) inside its build toolchain's
/// zero-patch FHS rootfs so dynamic glibc/musl executables, static binaries, and scripts all run cleanly.
pub fn exec_build_output(
    tc_rootfs: &Path,
    output_dir: &Path,
    bin_name: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    let host_bin = output_dir.join("bin").join(bin_name);
    if !host_bin.exists() {
        return Err(format!(
            "built binary '{}' not found at {}",
            bin_name,
            host_bin.display()
        ));
    }

    let backend = force_backend.unwrap_or_else(detect_backend);
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd error: {}", e))?;

    match backend {
        IsolationBackend::Bubblewrap => {
            let mut cmd = Command::new("bwrap");
            cmd.arg("--ro-bind")
                .arg(tc_rootfs)
                .arg("/")
                .arg("--ro-bind")
                .arg(output_dir)
                .arg("/graft-out")
                .arg("--dev")
                .arg("/dev")
                .arg("--proc")
                .arg("/proc")
                .arg("--tmpfs")
                .arg("/tmp")
                .arg("--tmpfs")
                .arg("/var/tmp")
                .arg("--bind")
                .arg(&cwd)
                .arg("/work")
                .arg("--chdir")
                .arg("/work");

            if Path::new("/etc/resolv.conf").exists() {
                cmd.arg("--ro-bind")
                    .arg("/etc/resolv.conf")
                    .arg("/etc/resolv.conf");
            }

            cmd.arg("--clearenv")
                .arg("--setenv")
                .arg("PATH")
                .arg("/graft-out/bin:/usr/local/bin:/usr/bin:/bin")
                .arg("--setenv")
                .arg("HOME")
                .arg("/tmp")
                .arg("--setenv")
                .arg("GRAFT_ENV")
                .arg("1");

            if let Ok(term) = std::env::var("TERM") {
                cmd.arg("--setenv").arg("TERM").arg(term);
            }
            if let Ok(ct) = std::env::var("COLORTERM") {
                cmd.arg("--setenv").arg("COLORTERM").arg(ct);
            }
            for passthrough in ["TZ", "NO_COLOR"] {
                if !extra_vars.contains_key(passthrough) {
                    if let Ok(val) = std::env::var(passthrough) {
                        cmd.arg("--setenv").arg(passthrough).arg(val);
                    }
                }
            }
            if !extra_vars.contains_key("LANG") {
                cmd.arg("--setenv").arg("LANG").arg("C.UTF-8");
            }
            if !extra_vars.contains_key("SSL_CERT_FILE")
                && tc_rootfs
                    .join("etc/ssl/certs/ca-certificates.crt")
                    .is_file()
            {
                cmd.arg("--setenv")
                    .arg("SSL_CERT_FILE")
                    .arg("/etc/ssl/certs/ca-certificates.crt");
            }
            // Shared libraries the build installed next to its binaries (`$OUT/lib`, e.g. the
            // `libjq.so` of a `pkgbuild` jq) are not on the toolchain's default search path.
            if !extra_vars.contains_key("LD_LIBRARY_PATH") && output_dir.join("lib").is_dir() {
                cmd.arg("--setenv")
                    .arg("LD_LIBRARY_PATH")
                    .arg("/graft-out/lib");
            }
            for (k, v) in extra_vars {
                cmd.arg("--setenv").arg(k).arg(v);
            }

            cmd.arg("--")
                .arg(format!("/graft-out/bin/{}", bin_name))
                .args(args);
            cmd.status()
                .map_err(|e| format!("failed spawning bwrap for build output: {}", e))
        }
        IsolationBackend::UnshareChroot => exec_via_unshare(
            tc_rootfs,
            &format!("/graft-out/bin/{}", bin_name),
            args,
            extra_vars,
            None,
            Some(output_dir),
            None,
            &[],
            &cwd,
            None,
        ),
        IsolationBackend::DirectLoader => {
            let bytes = fs::read(&host_bin).unwrap_or_default();
            let is_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7fELF";
            let is_dynamic_elf = is_elf && elf_has_interp(&bytes);

            let mut lib_dirs = Vec::new();
            let out_lib = output_dir.join("lib");
            if out_lib.exists() {
                lib_dirs.push(out_lib.display().to_string());
            }
            let tc_lib = build_library_path(tc_rootfs);
            if !tc_lib.is_empty() {
                lib_dirs.push(tc_lib);
            }
            let lib_path = lib_dirs.join(":");

            let loader = find_dynamic_loader(tc_rootfs);
            let loader_bin_dir = if let Some(ref ld) = loader {
                ensure_direct_loader_shims(tc_rootfs, ld, &lib_path).ok()
            } else {
                None
            };

            let mut path_dirs = vec![output_dir.join("bin").display().to_string()];
            if let Some(ref ldir) = loader_bin_dir {
                path_dirs.push(ldir.display().to_string());
            }
            path_dirs.push(tc_rootfs.join("usr/bin").display().to_string());
            path_dirs.push(tc_rootfs.join("bin").display().to_string());
            let path_env = path_dirs.join(":");

            let mut cmd = if is_dynamic_elf {
                if let Some(ref ld) = loader {
                    let mut c = Command::new(ld);
                    c.arg("--argv0")
                        .arg(bin_name)
                        .arg("--library-path")
                        .arg(&lib_path)
                        .arg(&host_bin)
                        .args(args);
                    c
                } else {
                    let mut c = Command::new(&host_bin);
                    c.args(args);
                    c
                }
            } else if !is_elf && bytes.starts_with(b"#!") {
                spawn_script_via_direct_loader(
                    tc_rootfs,
                    &host_bin,
                    &bytes,
                    loader.as_deref(),
                    &lib_path,
                    args,
                )
            } else {
                let mut c = Command::new(&host_bin);
                c.args(args);
                c
            };

            cmd.env("PATH", path_env).env("GRAFT_ENV", "1");
            for (k, v) in extra_vars {
                cmd.env(k, v);
            }
            cmd.status()
                .map_err(|e| format!("failed executing built binary '{}': {}", bin_name, e))
        }
    }
}

/// Returns true if the given ELF64 little-endian binary has a `PT_INTERP` program header
/// (i.e. it is dynamically linked and requires a dynamic loader).
pub fn elf_has_interp(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    if e_phentsize < 4 {
        return false;
    }
    for i in 0..e_phnum {
        let Some(off) = e_phoff.checked_add(i.saturating_mul(e_phentsize)) else {
            return false;
        };
        if off + 4 > bytes.len() {
            return false;
        }
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if p_type == 3 {
            // PT_INTERP
            return true;
        }
    }
    false
}

/// Execute a command inside a zero-patch virtual FHS rootfs without modifying any ELF binaries.
pub fn exec_in_rootfs(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    let opts = DevShellOptions {
        pure: true,
        scripts_dir: None,
    };
    exec_in_rootfs_internal(
        rootfs,
        program,
        args,
        extra_vars,
        shim_dir,
        &[],
        &opts,
        force_backend,
    )
}

/// Safe host `/etc` identity & networking entries overlaid in ergonomic `graft develop` mode.
const ERGONOMIC_ETC_HOST_FILES: &[&str] = &[
    "passwd",
    "group",
    "hosts",
    "resolv.conf",
    "localtime",
    "machine-id",
    "nsswitch.conf",
];

/// Interactive host environment variables forwarded in ergonomic `graft develop` mode
/// (unless explicitly overridden by `shell.vars` or `-e`).
const ERGONOMIC_HOST_ENV_PASSTHROUGH: &[&str] = &[
    "USER",
    "LOGNAME",
    "TERM",
    "COLORTERM",
    "TZ",
    "NO_COLOR",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "CARGO_TERM_COLOR",
    "RUST_LOG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

fn mirror_dir_avoiding(
    src_dir: &Path,
    dst_prefix: &str,
    avoid_prefixes: &[&Path],
    args: &mut Vec<OsString>,
) {
    let Ok(rd) = fs::read_dir(src_dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        let src_path = entry.path();
        let dst_path = if dst_prefix == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", dst_prefix, name)
        };
        let dst_as_path = Path::new(&dst_path);
        // Never emit a file, dir, or symlink at an exact target path that will be overlaid.
        if avoid_prefixes.contains(&dst_as_path) {
            continue;
        }
        let Ok(meta) = src_path.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&src_path) {
                args.push("--symlink".into());
                args.push(target.into_os_string());
                args.push(dst_path.into());
            }
            continue;
        }
        let collides = avoid_prefixes.iter().any(|ap| ap.starts_with(dst_as_path));
        if collides {
            if meta.is_dir() {
                args.push("--dir".into());
                args.push(dst_path.clone().into());
                mirror_dir_avoiding(&src_path, &dst_path, avoid_prefixes, args);
            }
            continue;
        }
        args.push("--ro-bind".into());
        args.push(src_path.into_os_string());
        args.push(dst_path.into());
    }
}

/// Builds `bwrap` arguments for ergonomic `graft develop` mode:
/// mirrors the immutable FHS rootfs onto bwrap's tmpfs root so real `$HOME`, real `$PWD`,
/// whitelisted `/etc` identity/DNS files, and `SSH_AUTH_SOCK` mount at their exact host paths.
#[allow(clippy::too_many_arguments)]
pub fn build_ergonomic_bwrap_args(
    rootfs: &Path,
    cwd: &Path,
    home: Option<&Path>,
    ssh_auth_sock: Option<&Path>,
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    scripts_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
    envs_root: Option<&Path>,
    host_bin_dir: Option<&Path>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    args.extend([
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);

    let valid_home = home.filter(|h| *h != Path::new("/") && h.is_dir());
    let valid_sock =
        ssh_auth_sock.filter(|s| s.is_absolute() && *s != Path::new("/") && s.exists());
    let canonical_sock = valid_sock
        .and_then(|s| fs::canonicalize(s).ok())
        .filter(|cs| valid_sock.is_none_or(|s| cs.as_path() != s));
    let has_nix_manifest = shim_dir.is_some_and(|d| d.join(NIX_STORE_MANIFEST).is_file());

    let mut avoid: Vec<&Path> = vec![cwd];
    if let Some(h) = valid_home {
        avoid.push(h);
    }
    if let Some(s) = valid_sock {
        avoid.push(s);
    }
    if let Some(ref cs) = canonical_sock {
        avoid.push(cs.as_path());
    }
    if has_nix_manifest {
        avoid.push(Path::new("/nix/store"));
    }

    // Mirror top-level rootfs entries onto bwrap's writable tmpfs root, skipping special
    // mount points and splitting any top-level dir colliding with $HOME/$PWD/$SSH_AUTH_SOCK.
    let skip_top = [
        "dev",
        "proc",
        "tmp",
        "etc",
        "home",
        "work",
        "inputs",
        "graft-shims",
        "graft-envs",
        "graft-scripts",
        "graft-out",
        "graft-host",
    ];
    if let Ok(rd) = fs::read_dir(rootfs) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            if skip_top.contains(&name.as_str()) {
                continue;
            }
            let src_path = entry.path();
            let dst_path = format!("/{}", name);
            let dst_as_path = Path::new(&dst_path);
            if avoid.contains(&dst_as_path) {
                continue;
            }
            let Ok(meta) = src_path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&src_path) {
                    args.push("--symlink".into());
                    args.push(target.into_os_string());
                    args.push(dst_path.into());
                }
                continue;
            }
            let collides = avoid.iter().any(|ap| ap.starts_with(dst_as_path));
            if collides {
                if meta.is_dir() {
                    args.push("--dir".into());
                    args.push(dst_path.clone().into());
                    mirror_dir_avoiding(&src_path, &dst_path, &avoid, &mut args);
                }
                continue;
            }
            args.push("--ro-bind".into());
            args.push(src_path.into_os_string());
            args.push(dst_path.into());
        }
    }
    // FHS scratch space over the read-only `/var` (QEMU, for one, always uses `/var/tmp`), and
    // the host's KVM device when it has one.
    if rootfs.join("var/tmp").is_dir() {
        args.extend(["--tmpfs".into(), "/var/tmp".into()]);
    }
    args.extend([
        "--dev-bind-try".into(),
        "/dev/kvm".into(),
        "/dev/kvm".into(),
    ]);

    // Mirror rootfs `/etc` and overlay safe host identity/network files (never wholesale `/etc`).
    // Use `mirror_dir_avoiding` so directories along `/etc/ssl/certs/ca-certificates.crt` become
    // writable tmpfs `--dir`s if we need to overlay the host CA bundle onto a rootfs that has `/etc/ssl`.
    let rootfs_has_ca = rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file();
    let host_ca = Path::new("/etc/ssl/certs/ca-certificates.crt");
    let need_host_ca = !rootfs_has_ca && host_ca.is_file();

    let mut etc_avoid_owned: Vec<PathBuf> = ERGONOMIC_ETC_HOST_FILES
        .iter()
        .filter(|rel| Path::new("/etc").join(rel).exists())
        .map(|rel| PathBuf::from(format!("/etc/{}", rel)))
        .collect();
    if need_host_ca {
        etc_avoid_owned.push(PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));
    }
    let etc_avoid_refs: Vec<&Path> = etc_avoid_owned.iter().map(PathBuf::as_path).collect();

    args.extend(["--dir".into(), "/etc".into()]);
    let rootfs_etc = rootfs.join("etc");
    mirror_dir_avoiding(&rootfs_etc, "/etc", &etc_avoid_refs, &mut args);
    for rel in ERGONOMIC_ETC_HOST_FILES {
        let host_etc = Path::new("/etc").join(rel);
        if host_etc.exists() {
            args.push("--ro-bind".into());
            args.push(host_etc.into_os_string());
            args.push(format!("/etc/{}", rel).into());
        }
    }
    let has_ca = if rootfs_has_ca {
        true
    } else if need_host_ca {
        args.push("--ro-bind".into());
        args.push(host_ca.as_os_str().to_os_string());
        args.push("/etc/ssl/certs/ca-certificates.crt".into());
        true
    } else {
        false
    };

    let mut path_parts: Vec<String> = Vec::new();
    if let Some(scdir) = scripts_dir {
        args.push("--ro-bind".into());
        args.push(scdir.as_os_str().to_os_string());
        args.push("/graft-scripts".into());
        path_parts.push("/graft-scripts".to_string());
    }
    for (safe_dir, host_out) in mounted_inputs {
        args.push("--ro-bind".into());
        args.push(host_out.as_os_str().to_os_string());
        args.push(format!("/inputs/{}", safe_dir).into());
        path_parts.push(format!("/inputs/{}/bin", safe_dir));
    }
    if let Some(sdir) = shim_dir {
        args.push("--ro-bind".into());
        args.push(sdir.as_os_str().to_os_string());
        args.push("/graft-shims".into());
        if let Some(envs) = envs_root.filter(|p| p.is_dir()) {
            args.push("--ro-bind".into());
            args.push(envs.as_os_str().to_os_string());
            args.push("/graft-envs".into());
        }
        args.extend(nix_store_bwrap_args_ex(rootfs, shim_dir, true));
        path_parts.push("/graft-shims".to_string());
    }
    path_parts.extend([
        "/usr/local/bin".to_string(),
        "/usr/bin".to_string(),
        "/bin".to_string(),
    ]);
    if let Some(hb) = host_bin_dir {
        // Host root at /graft-host; commands the env lacks (an editor in the host's /usr/bin,
        // `~/.local/bin` tools, ...) run there through the wrappers, last on `$PATH`.
        args.extend(["--bind".into(), "/".into(), HOST_ROOT_MOUNT.into()]);
        path_parts.push(passthrough::inside(hb));
    } else if let Some(host_path) = std::env::var_os("PATH") {
        // Keep user directories the caller exported on `$PATH` (e.g. `~/.local/bin`) after the
        // Graft-managed and FHS entries: they live under the real `$HOME`/`$PWD` bound below.
        let inherited = inherited_user_path_entries(&host_path, valid_home, Some(cwd), &path_parts);
        path_parts.extend(inherited);
    }

    // Bind real $HOME and $PWD at their exact host paths.
    // Bind outer path first when one is nested under the other, and always bind $PWD even when
    // under $HOME so separate submounts (e.g. ZFS/btrfs subvolumes, NFS) are never hidden by
    // bwrap's non-recursive `--bind`.
    match valid_home {
        Some(h) if h == cwd => {
            args.push("--bind".into());
            args.push(h.as_os_str().to_os_string());
            args.push(h.as_os_str().to_os_string());
        }
        Some(h) if h.starts_with(cwd) => {
            args.push("--bind".into());
            args.push(cwd.as_os_str().to_os_string());
            args.push(cwd.as_os_str().to_os_string());
            args.push("--bind".into());
            args.push(h.as_os_str().to_os_string());
            args.push(h.as_os_str().to_os_string());
        }
        Some(h) => {
            args.push("--bind".into());
            args.push(h.as_os_str().to_os_string());
            args.push(h.as_os_str().to_os_string());
            args.push("--bind".into());
            args.push(cwd.as_os_str().to_os_string());
            args.push(cwd.as_os_str().to_os_string());
        }
        None => {
            args.push("--bind".into());
            args.push(cwd.as_os_str().to_os_string());
            args.push(cwd.as_os_str().to_os_string());
        }
    }
    args.push("--chdir".into());
    args.push(cwd.as_os_str().to_os_string());

    // Bind SSH agent socket if outside already-bound $HOME / $PWD.
    let mut ssh_sock_bound = false;
    if let Some(sock) = valid_sock {
        let covered = valid_home.is_some_and(|h| sock.starts_with(h)) || sock.starts_with(cwd);
        if !covered {
            args.push("--bind".into());
            args.push(sock.as_os_str().to_os_string());
            args.push(sock.as_os_str().to_os_string());
        }
        ssh_sock_bound = true;
    }

    let home_val = valid_home
        .map(|h| h.display().to_string())
        .unwrap_or_else(|| "/tmp".to_string());

    args.extend([
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        path_parts.join(":").into(),
        "--setenv".into(),
        "HOME".into(),
        home_val.into(),
        "--setenv".into(),
        "GRAFT_ENV".into(),
        "1".into(),
        "--setenv".into(),
        "GRAFT_MODE".into(),
        "ergonomic".into(),
    ]);
    if host_bin_dir.is_some() {
        host_passthrough_env(
            &mut |k, v| args.extend(["--setenv".into(), k.into(), v]),
            cwd,
        );
    }

    for key in ERGONOMIC_HOST_ENV_PASSTHROUGH {
        if !extra_vars.contains_key(*key) {
            if let Ok(val) = std::env::var(key) {
                args.push("--setenv".into());
                args.push((*key).into());
                args.push(val.into());
            }
        }
    }
    if !extra_vars.contains_key("LANG") {
        let lang = std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_string());
        args.extend(["--setenv".into(), "LANG".into(), lang.into()]);
    }
    for (k, v) in std::env::vars() {
        if k.starts_with("LC_") && !extra_vars.contains_key(&k) {
            args.extend(["--setenv".into(), k.into(), v.into()]);
        }
    }
    if ssh_sock_bound && !extra_vars.contains_key("SSH_AUTH_SOCK") {
        if let Some(sock) = valid_sock {
            args.extend([
                "--setenv".into(),
                "SSH_AUTH_SOCK".into(),
                sock.as_os_str().to_os_string(),
            ]);
        }
    }
    if !extra_vars.contains_key("SSL_CERT_FILE") && has_ca {
        args.extend([
            "--setenv".into(),
            "SSL_CERT_FILE".into(),
            "/etc/ssl/certs/ca-certificates.crt".into(),
        ]);
    }
    let archive_ld = archive_ld_library_path(rootfs, extra_vars);
    for (k, v) in extra_vars {
        if k == "LD_LIBRARY_PATH" && archive_ld.is_some() {
            continue;
        }
        args.extend(["--setenv".into(), k.into(), v.into()]);
    }
    if let Some(ld) = archive_ld {
        args.extend(["--setenv".into(), "LD_LIBRARY_PATH".into(), ld.into()]);
    }

    args
}

/// Entries of the caller's `$PATH` that ergonomic `graft develop` keeps: absolute directories
/// under the real `$HOME` or `$PWD` (both bound at their host paths), in their original order,
/// skipping duplicates and anything already in `existing`. Other host entries (`/usr/bin`,
/// `/snap/bin`, ...) are left out, since inside the sandbox they name the composed rootfs, not
/// the host.
pub fn inherited_user_path_entries(
    host_path: &std::ffi::OsStr,
    home: Option<&Path>,
    cwd: Option<&Path>,
    existing: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for dir in std::env::split_paths(host_path) {
        if !dir.is_absolute()
            || dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            continue;
        }
        let under_bound =
            home.is_some_and(|h| dir.starts_with(h)) || cwd.is_some_and(|c| dir.starts_with(c));
        if !under_bound {
            continue;
        }
        let Some(s) = dir.to_str().map(|s| s.trim_end_matches('/').to_string()) else {
            continue;
        };
        if s.is_empty() || existing.contains(&s) || out.contains(&s) {
            continue;
        }
        out.push(s);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn exec_in_rootfs_internal(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
    opts: &DevShellOptions,
    force_backend: Option<IsolationBackend>,
) -> Result<ExitStatus, String> {
    let backend = force_backend.unwrap_or_else(detect_backend);
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd error: {}", e))?;
    let scripts_dir = opts.scripts_dir.as_deref();

    match backend {
        IsolationBackend::Bubblewrap => {
            let mut cmd = Command::new("bwrap");
            // Host-command broker (kept alive until bwrap exits) and its socket inside.
            let mut bwrap_broker: Option<hostexec::Broker> = None;
            let mut host_sock_arg: Option<String> = None;
            if !opts.pure {
                let host_home = std::env::var_os("HOME").map(PathBuf::from);
                let ssh_sock = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
                let store_root = crate::store::Store::default_root();
                let envs_root = store_root.join("envs");
                let broker = bwrap_host_passthrough_available()
                    .then(|| hostexec::Broker::start(&hostexec::Broker::default_parent()))
                    .flatten();
                let host_bin_dir = broker
                    .as_ref()
                    .and_then(|_| passthrough::prepare_host_bin_dir(&store_root));
                if let (Some(b), Some(_)) = (&broker, &host_bin_dir) {
                    host_sock_arg = Some(passthrough::inside(b.socket()));
                }
                bwrap_broker = broker;
                let bwrap_args = build_ergonomic_bwrap_args(
                    rootfs,
                    &cwd,
                    host_home.as_deref(),
                    ssh_sock.as_deref(),
                    extra_vars,
                    shim_dir,
                    scripts_dir,
                    mounted_inputs,
                    Some(&envs_root),
                    host_bin_dir.as_deref(),
                );
                cmd.args(bwrap_args);
            } else {
                cmd.arg("--ro-bind")
                    .arg(rootfs)
                    .arg("/")
                    .arg("--dev")
                    .arg("/dev")
                    .arg("--proc")
                    .arg("/proc")
                    .arg("--tmpfs")
                    .arg("/tmp")
                    .arg("--tmpfs")
                    .arg("/var/tmp")
                    .arg("--bind")
                    .arg(&cwd)
                    .arg("/work")
                    .arg("--chdir")
                    .arg("/work");

                if Path::new("/etc/resolv.conf").exists() {
                    cmd.arg("--ro-bind")
                        .arg("/etc/resolv.conf")
                        .arg("/etc/resolv.conf");
                }
                let mut path_parts: Vec<String> = Vec::new();
                if let Some(scdir) = scripts_dir {
                    let mount_target = scripts_mount_target(rootfs);
                    cmd.arg("--ro-bind").arg(scdir).arg(mount_target);
                    path_parts.push(mount_target.to_string());
                }
                if let Some(sdir) = shim_dir {
                    cmd.arg("--ro-bind").arg(sdir).arg("/graft-shims");
                    let envs = crate::store::Store::default_root().join("envs");
                    if envs.is_dir() {
                        cmd.arg("--ro-bind").arg(envs).arg("/graft-envs");
                    }
                    cmd.args(nix_store_bwrap_args(rootfs, shim_dir));
                }
                // A read-only rootfs cannot hold new mount points: `/inputs` gets a tmpfs.
                if !mounted_inputs.is_empty() {
                    cmd.arg("--tmpfs").arg("/inputs");
                }
                for (safe_dir, host_out) in mounted_inputs {
                    cmd.arg("--ro-bind")
                        .arg(host_out)
                        .arg(format!("/inputs/{}", safe_dir));
                    path_parts.push(format!("/inputs/{}/bin", safe_dir));
                }
                if shim_dir.is_some() {
                    path_parts.push("/graft-shims".to_string());
                }
                path_parts.extend([
                    "/usr/local/bin".to_string(),
                    "/usr/bin".to_string(),
                    "/bin".to_string(),
                ]);
                let path_val = path_parts.join(":");
                cmd.arg("--clearenv")
                    .arg("--setenv")
                    .arg("PATH")
                    .arg(path_val)
                    .arg("--setenv")
                    .arg("HOME")
                    .arg("/tmp")
                    .arg("--setenv")
                    .arg("GRAFT_ENV")
                    .arg("1")
                    .arg("--setenv")
                    .arg("GRAFT_MODE")
                    .arg("pure");

                if let Ok(term) = std::env::var("TERM") {
                    cmd.arg("--setenv").arg("TERM").arg(term);
                }
                if let Ok(ct) = std::env::var("COLORTERM") {
                    cmd.arg("--setenv").arg("COLORTERM").arg(ct);
                }
                for passthrough in ["TZ", "NO_COLOR"] {
                    if !extra_vars.contains_key(passthrough) {
                        if let Ok(val) = std::env::var(passthrough) {
                            cmd.arg("--setenv").arg(passthrough).arg(val);
                        }
                    }
                }
                if !extra_vars.contains_key("LANG") {
                    cmd.arg("--setenv").arg("LANG").arg("C.UTF-8");
                }
                if !extra_vars.contains_key("SSL_CERT_FILE")
                    && rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file()
                {
                    cmd.arg("--setenv")
                        .arg("SSL_CERT_FILE")
                        .arg("/etc/ssl/certs/ca-certificates.crt");
                }
                let archive_ld = archive_ld_library_path(rootfs, extra_vars);
                for (k, v) in extra_vars {
                    if k == "LD_LIBRARY_PATH" && archive_ld.is_some() {
                        continue;
                    }
                    cmd.arg("--setenv").arg(k).arg(v);
                }
                if let Some(ld) = archive_ld {
                    cmd.arg("--setenv").arg("LD_LIBRARY_PATH").arg(ld);
                }
            }

            if let Some(sock) = host_sock_arg {
                cmd.arg("--setenv").arg("GRAFT_HOST_SOCK").arg(sock);
            }
            cmd.arg("--").arg(program).args(args);
            let _keep_broker = bwrap_broker;
            cmd.status()
                .map_err(|e| format!("failed spawning bwrap: {}", e))
        }
        IsolationBackend::UnshareChroot => {
            let dev = if opts.pure {
                None
            } else {
                let mut dev = plan_unshare_dev(rootfs, &cwd);
                if dev.host_root.is_some() {
                    dev.host_bin_dir =
                        passthrough::prepare_host_bin_dir(&crate::store::Store::default_root());
                }
                Some(dev)
            };
            // Runs host commands for the wrappers while the shell is alive (dropped after).
            let broker = dev
                .as_ref()
                .filter(|d| d.host_bin_dir.is_some())
                .and_then(|_| hostexec::Broker::start(&hostexec::Broker::default_parent()));
            let dev = dev.map(|mut d| {
                d.host_sock = broker.as_ref().map(|b| b.socket().to_path_buf());
                if d.host_sock.is_none() {
                    d.host_bin_dir = None;
                }
                d
            });
            let chroot_bin = resolve_unshare_program(rootfs, program, scripts_dir, shim_dir)?;
            exec_via_unshare(
                rootfs,
                &chroot_bin,
                args,
                extra_vars,
                shim_dir,
                None,
                scripts_dir,
                mounted_inputs,
                &cwd,
                dev.as_ref(),
            )
        }
        IsolationBackend::DirectLoader => {
            if opts.pure {
                eprintln!(
                    "  [warn] --pure isolation is not enforced on the direct-loader fallback backend (install `bwrap` or enable unprivileged user namespaces)"
                );
            }
            exec_via_direct_loader(
                rootfs,
                program,
                args,
                extra_vars,
                shim_dir,
                scripts_dir,
                mounted_inputs,
            )
        }
    }
}

/// Mount point for `shell.scripts` inside a read-only rootfs (`unshare` or `--pure` `bwrap`).
/// Uses `/graft-scripts` when the rootfs has that mount point, falling back to `/tmp/.graft-scripts`
/// inside the writable `/tmp` tmpfs for older cached rootfses.
pub fn scripts_mount_target(rootfs: &Path) -> &'static str {
    if rootfs.join("graft-scripts").is_dir() {
        "/graft-scripts"
    } else {
        "/tmp/.graft-scripts"
    }
}

fn resolve_program_in_host_dir(
    dir: &Path,
    program: &str,
    virtual_prefixes: &[&str],
) -> Option<(String, PathBuf)> {
    let name = if !program.contains('/') {
        Some(program)
    } else if let Ok(rel) = Path::new(program).strip_prefix(dir) {
        let s = rel.to_str()?;
        (!s.is_empty() && !s.contains('/')).then_some(s)
    } else {
        virtual_prefixes.iter().find_map(|pref| {
            let rest = program.strip_prefix(pref)?;
            (!rest.is_empty() && !rest.contains('/')).then_some(rest)
        })
    }?;
    if name == "." || name == ".." {
        return None;
    }
    let cand = dir.join(name);
    cand.is_file().then(|| (name.to_string(), cand))
}

fn resolve_unshare_program(
    rootfs: &Path,
    program: &str,
    scripts_dir: Option<&Path>,
    shim_dir: Option<&Path>,
) -> Result<String, String> {
    if let Some(scdir) = scripts_dir {
        if let Some((name, _)) = resolve_program_in_host_dir(
            scdir,
            program,
            &["/graft-scripts/", "/tmp/.graft-scripts/"],
        ) {
            return Ok(format!("{}/{}", scripts_mount_target(rootfs), name));
        }
    }
    if let Some(sdir) = shim_dir {
        if let Some((name, _)) = resolve_program_in_host_dir(sdir, program, &["/graft-shims/"]) {
            return Ok(format!("/graft-shims/{}", name));
        }
    }
    resolve_chroot_program(rootfs, program)
}

fn resolve_chroot_program(rootfs: &Path, program: &str) -> Result<String, String> {
    let bin_in_rootfs = resolve_bin_in_rootfs(rootfs, program).ok_or_else(|| {
        format!(
            "binary '{}' not found inside rootfs {}",
            program,
            rootfs.display()
        )
    })?;
    Ok(format!(
        "/{}",
        bin_in_rootfs
            .strip_prefix(rootfs)
            .unwrap_or(&bin_in_rootfs)
            .display()
    ))
}

/// The calling user's host uid/gid, which an `unshare` devshell maps back to instead of
/// leaving the shell as namespace root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerIdentity {
    pub uid: u32,
    pub gid: u32,
}

/// The effective uid/gid of this process (owner of `/proc/self`); `None` when already root,
/// where the outer namespace's root mapping is the caller's real identity.
pub fn caller_identity() -> Option<CallerIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata("/proc/self").ok()?;
    (meta.uid() != 0).then(|| CallerIdentity {
        uid: meta.uid(),
        gid: meta.gid(),
    })
}

/// Whether the host `unshare` can create a nested user namespace that maps namespace root back
/// to the caller (`--map-user`/`--map-group`, util-linux 2.38+).
pub fn unshare_supports_map_user() -> bool {
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        Command::new(find_host_binary("unshare"))
            .arg("--help")
            .output()
            .map(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                text.contains("--map-user") && text.contains("--map-group")
            })
            .unwrap_or(false)
    })
}

/// What a non-pure (ergonomic) unshare devshell sets up.
#[derive(Debug, Clone, Default)]
pub struct UnshareDev {
    /// The caller's uid/gid, mapped back from namespace root (util-linux 2.38+).
    pub identity: Option<CallerIdentity>,
    /// Real `$HOME`/`$PWD` shown at their host paths.
    pub binds: passthrough::RealPathBinds,
    /// Host root kept at [`HOST_ROOT_MOUNT`] through `pivot_root`.
    pub host_root: Option<HostRoot>,
    /// Wrappers for host commands (host path), last on `$PATH`.
    pub host_bin_dir: Option<PathBuf>,
    /// The host-command broker's socket (host path).
    pub host_sock: Option<PathBuf>,
}

/// Host tools used to keep the host root reachable from an unshare sandbox.
#[derive(Debug, Clone)]
pub struct HostRoot {
    pub loader: passthrough::HostLoader,
    pub unshare: PathBuf,
    pub pivot_root: PathBuf,
}

/// Plans an ergonomic unshare devshell for `rootfs` run from `cwd` (no side effects; the
/// host-command wrappers are materialized separately).
pub fn plan_unshare_dev(rootfs: &Path, cwd: &Path) -> UnshareDev {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let host_root = if rootfs
        .join(HOST_ROOT_MOUNT.trim_start_matches('/'))
        .is_dir()
    {
        match (
            passthrough::host_loader(),
            passthrough::host_tool("unshare"),
            passthrough::host_tool("pivot_root"),
        ) {
            (Some(loader), Some(unshare), Some(pivot_root)) => Some(HostRoot {
                loader,
                unshare,
                pivot_root,
            }),
            _ => None,
        }
    } else {
        None
    };
    UnshareDev {
        identity: caller_identity().filter(|_| unshare_supports_map_user()),
        binds: passthrough::plan_real_path_binds(rootfs, home.as_deref(), cwd),
        host_root,
        host_bin_dir: None,
        host_sock: None,
    }
}

/// Whether ergonomic bwrap can offer host-command wrappers (see [`passthrough`]).
fn bwrap_host_passthrough_available() -> bool {
    passthrough::host_loader().is_some()
}

/// Variables the host-command dispatcher reads: the host `$PATH`, working directory (to map
/// `/work` back) and `LD_LIBRARY_PATH`.
fn host_passthrough_env(set: &mut dyn FnMut(&str, OsString), cwd: &Path) {
    if let Some(p) = std::env::var_os("PATH") {
        set("GRAFT_HOST_PATH", p);
    }
    set("GRAFT_HOST_CWD", cwd.as_os_str().to_os_string());
    if let Some(ld) = std::env::var_os("LD_LIBRARY_PATH") {
        set("GRAFT_HOST_LD_LIBRARY_PATH", ld);
    }
}

/// The banner's description of a `graft develop` shell: its effective mode and who it runs as.
pub fn describe_dev_shell(
    backend: IsolationBackend,
    pure: bool,
    rootfs: &Path,
    cwd: &Path,
) -> (String, String) {
    let host_cmds = ", host commands as fallback";
    match (backend, pure) {
        (IsolationBackend::DirectLoader, true) => (
            "pure requested, not enforced by direct loader (host $HOME & $PWD)".into(),
            "your host user".into(),
        ),
        (IsolationBackend::DirectLoader, false) => (
            "host-run (real $HOME & $PWD, no sandbox)".into(),
            "your host user".into(),
        ),
        (IsolationBackend::Bubblewrap, true) => (
            "pure (isolated /work, HOME=/tmp)".into(),
            "your uid, in a user namespace".into(),
        ),
        (IsolationBackend::Bubblewrap, false) => (
            format!(
                "ergonomic (real $HOME & $PWD{})",
                if bwrap_host_passthrough_available() {
                    host_cmds
                } else {
                    ""
                }
            ),
            "your host user (uid & /etc/passwd)".into(),
        ),
        (IsolationBackend::UnshareChroot, true) => (
            "pure (isolated /work, HOME=/tmp)".into(),
            if caller_identity().is_none() {
                "root (your host user)".into()
            } else {
                "namespace root (uid 0, no host privileges)".into()
            },
        ),
        (IsolationBackend::UnshareChroot, false) => {
            let plan = plan_unshare_dev(rootfs, cwd);
            let home = if plan.binds.home.is_some() {
                "real $HOME"
            } else {
                "HOME=/tmp"
            };
            let pwd = if plan.binds.cwd.is_some() {
                "real $PWD"
            } else {
                "$PWD at /work"
            };
            let passthrough = plan.host_root.is_some();
            let mode = format!(
                "ergonomic ({} & {}{})",
                home,
                pwd,
                if passthrough { host_cmds } else { "" }
            );
            let user = match plan.identity {
                Some(id) => format!("uid {} (mapped back from namespace root)", id.uid),
                None if caller_identity().is_none() => "root (your host user)".into(),
                None => {
                    "namespace root (uid 0, no host privileges; util-linux >= 2.38 keeps your uid)"
                        .into()
                }
            };
            (mode, user)
        }
    }
}

/// Runs `chroot_bin` inside a Linux user+mount namespace with:
/// - `rootfs` bind-mounted read-only (CAS objects cannot be mutated)
/// - fresh writable `/tmp` and `/var/tmp`, and `/dev/{null,zero,urandom,random,full,tty}` bound
///   from the host (plus `/dev/kvm` in dev shells)
/// - `/proc` recursively bound
/// - `cwd` bound at `/work` and active working directory set to `/work`
/// - optional `/etc/resolv.conf`, `/graft-shims`, `/graft-envs`, `/graft-out`
/// - with `dev` (ergonomic `graft develop`): real `$HOME`/`$PWD` at their host paths, host
///   `/etc` identity files, the caller's uid/gid mapped back from namespace root, and the host
///   root kept at `/graft-host` with wrappers for host commands
#[allow(clippy::too_many_arguments)]
fn exec_via_unshare(
    rootfs: &Path,
    chroot_bin: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    output_dir: Option<&Path>,
    scripts_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
    cwd: &Path,
    dev: Option<&UnshareDev>,
) -> Result<ExitStatus, String> {
    let unshare_bin = find_host_binary("unshare");
    let mount_bin = find_host_binary("mount");

    let mut path_parts: Vec<String> = Vec::new();
    let scripts_target = scripts_dir.map(|_| scripts_mount_target(rootfs));
    if let Some(target) = scripts_target {
        path_parts.push(target.to_string());
    }
    if output_dir.is_some() {
        path_parts.push("/graft-out/bin".to_string());
    }
    for (safe_dir, _) in mounted_inputs {
        path_parts.push(format!("/inputs/{}/bin", safe_dir));
    }
    if shim_dir.is_some() {
        path_parts.push("/graft-shims".to_string());
    }
    path_parts.extend([
        "/usr/local/bin".to_string(),
        "/usr/bin".to_string(),
        "/bin".to_string(),
    ]);
    if let Some(d) = dev {
        if let Some(ref hb) = d.host_bin_dir {
            // Commands the env lacks run on the host (editor, ~/.local/bin tools, ...).
            path_parts.push(passthrough::inside(hb));
        } else if let Some(host_path) = std::env::var_os("PATH") {
            let inherited = inherited_user_path_entries(
                &host_path,
                d.binds.home.as_deref(),
                d.binds.cwd.as_deref(),
                &path_parts,
            );
            path_parts.extend(inherited);
        }
    }
    let guest_path = path_parts.join(":");

    let mut script = format!(
        "set -e\n\
         ROOT={root}\n\
         MOUNT={mount}\n\
         UNSHARE={unshare}\n\
         \"$MOUNT\" --rbind \"$ROOT\" \"$ROOT\"\n\
         \"$MOUNT\" -o remount,bind,ro \"$ROOT\" 2>/dev/null || true\n\
         \"$MOUNT\" -t tmpfs tmpfs \"$ROOT/tmp\"\n\
         if [ -d \"$ROOT/var/tmp\" ]; then \"$MOUNT\" -t tmpfs tmpfs \"$ROOT/var/tmp\"; fi\n\
         for n in null zero urandom random full tty{kvm}; do\n\
           if [ -e \"/dev/$n\" ] && [ -e \"$ROOT/dev/$n\" ]; then \"$MOUNT\" --bind \"/dev/$n\" \"$ROOT/dev/$n\" 2>/dev/null || true; fi\n\
         done\n\
         \"$MOUNT\" --rbind /proc \"$ROOT/proc\" 2>/dev/null || true\n\
         if [ -d /dev/pts ] && [ -d \"$ROOT/dev/pts\" ]; then \"$MOUNT\" --rbind /dev/pts \"$ROOT/dev/pts\" 2>/dev/null || true; fi\n\
         \"$MOUNT\" --bind {cwd} \"$ROOT/work\"\n\
         if [ -e /etc/resolv.conf ] && [ -e \"$ROOT/etc/resolv.conf\" ]; then\n\
           \"$MOUNT\" --bind /etc/resolv.conf \"$ROOT/etc/resolv.conf\" 2>/dev/null || true\n\
         fi\n",
        root = sh_quote(&rootfs.display().to_string()),
        mount = sh_quote(&mount_bin.display().to_string()),
        unshare = sh_quote(&unshare_bin.display().to_string()),
        cwd = sh_quote(&cwd.display().to_string()),
        // Dev shells (not builds or `--pure`) see the host's KVM device, as with bwrap.
        kvm = if dev.is_some() { " kvm" } else { "" },
    );

    if let Some(scdir) = scripts_dir {
        let target = scripts_target.unwrap_or("/graft-scripts");
        if target == "/graft-scripts" {
            script.push_str(&format!(
                "\"$MOUNT\" --bind {src} \"$ROOT/graft-scripts\"\n\
                 \"$MOUNT\" -o remount,bind,ro \"$ROOT/graft-scripts\" 2>/dev/null || true\n",
                src = sh_quote(&scdir.display().to_string())
            ));
        } else {
            script.push_str(&format!(
                "mkdir -p \"$ROOT{dst}\"\n\
                 \"$MOUNT\" --bind {src} \"$ROOT{dst}\"\n\
                 \"$MOUNT\" -o remount,bind,ro \"$ROOT{dst}\" 2>/dev/null || true\n",
                src = sh_quote(&scdir.display().to_string()),
                dst = target,
            ));
        }
    }

    if let Some(sdir) = shim_dir {
        script.push_str(&format!(
            "\"$MOUNT\" --bind {} \"$ROOT/graft-shims\"\n\
             \"$MOUNT\" -o remount,bind,ro \"$ROOT/graft-shims\" 2>/dev/null || true\n",
            sh_quote(&sdir.display().to_string())
        ));
        let envs = crate::store::Store::default_root().join("envs");
        if envs.is_dir() {
            script.push_str(&format!(
                "\"$MOUNT\" --bind {} \"$ROOT/graft-envs\"\n\
                 \"$MOUNT\" -o remount,bind,ro \"$ROOT/graft-envs\" 2>/dev/null || true\n",
                sh_quote(&envs.display().to_string())
            ));
        }
    }
    if let Some(odir) = output_dir {
        script.push_str(&format!(
            "\"$MOUNT\" --bind {} \"$ROOT/graft-out\"\n\
             \"$MOUNT\" -o remount,bind,ro \"$ROOT/graft-out\" 2>/dev/null || true\n",
            sh_quote(&odir.display().to_string())
        ));
    }
    if !mounted_inputs.is_empty() {
        script.push_str("\"$MOUNT\" -t tmpfs tmpfs \"$ROOT/inputs\"\n");
        for (safe_dir, host_out) in mounted_inputs {
            script.push_str(&format!(
                "mkdir -p \"$ROOT/inputs/{dir}\"\n\
                 \"$MOUNT\" --bind {src} \"$ROOT/inputs/{dir}\"\n\
                 \"$MOUNT\" -o remount,bind,ro \"$ROOT/inputs/{dir}\" 2>/dev/null || true\n",
                dir = safe_dir,
                src = sh_quote(&host_out.display().to_string()),
            ));
        }
    }

    let identity = dev.and_then(|d| d.identity);
    let mut wd = "/work".to_string();
    if let Some(d) = dev {
        script.push_str(&passthrough::real_path_binds_script(&d.binds));
        if let Some(ref c) = d.binds.cwd {
            wd = c.display().to_string();
        }
        // Host identity/network files, as in ergonomic bwrap mode.
        for rel in ERGONOMIC_ETC_HOST_FILES {
            let host_etc = Path::new("/etc").join(rel);
            let in_root = rootfs.join("etc").join(rel);
            if host_etc.is_file() && in_root.symlink_metadata().is_ok_and(|m| m.is_file()) {
                script.push_str(&format!(
                    "\"$MOUNT\" --bind {src} \"$ROOT/etc/{rel}\" 2>/dev/null || true\n",
                    src = sh_quote(&host_etc.display().to_string()),
                    rel = rel,
                ));
            }
        }
    }
    let map_args = identity
        .map(|id| format!("--map-user={} --map-group={} ", id.uid, id.gid))
        .unwrap_or_default();

    // Set guest PATH right before entering the rootfs (after all host tools ran)
    script.push_str(&format!("export PATH={}\n", sh_quote(&guest_path)));
    match dev.and_then(|d| d.host_root.as_ref()) {
        Some(hr) => {
            // pivot_root keeps the host root reachable at /graft-host (and, unlike chroot, still
            // lets host-command wrappers create their own user namespace).
            script.push_str(&format!(
                "cd \"$ROOT\"\n\
                 {pivot} . {put_old}\n\
                 cd /\n",
                pivot = sh_quote(&hr.pivot_root.display().to_string()),
                put_old = HOST_ROOT_MOUNT.trim_start_matches('/'),
            ));
            if identity.is_some() {
                script.push_str(&format!(
                    "exec {unshare} {map_args}--wd={wd} -- \"$@\"\n",
                    unshare = hr.loader.command(&hr.unshare),
                    map_args = map_args,
                    wd = sh_quote(&wd),
                ));
            } else {
                script.push_str(&format!("cd {}\nexec \"$@\"\n", sh_quote(&wd)));
            }
        }
        None => script.push_str(&format!(
            "exec \"$UNSHARE\" {map_args}--root=\"$ROOT\" --wd={wd} -- \"$@\"\n",
            map_args = map_args,
            wd = sh_quote(&wd),
        )),
    }

    let mut cmd = Command::new(&unshare_bin);
    cmd.arg("--user")
        .arg("--map-root-user")
        .arg("--mount")
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(&script)
        .arg("graft-unshare")
        .arg(chroot_bin)
        .args(args);

    let home_val = dev
        .and_then(|d| d.binds.home.as_ref())
        .map(|h| h.display().to_string())
        .unwrap_or_else(|| "/tmp".to_string());
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("HOME", home_val)
        .env("GRAFT_ENV", "1");
    if let Ok(term) = std::env::var("TERM") {
        cmd.env("TERM", term);
    }
    if let Ok(ct) = std::env::var("COLORTERM") {
        cmd.env("COLORTERM", ct);
    }
    for passthrough in ["TZ", "NO_COLOR"] {
        if !extra_vars.contains_key(passthrough) {
            if let Ok(val) = std::env::var(passthrough) {
                cmd.env(passthrough, val);
            }
        }
    }
    if let Some(d) = dev {
        cmd.env("GRAFT_MODE", "ergonomic");
        for key in ERGONOMIC_HOST_ENV_PASSTHROUGH {
            if !extra_vars.contains_key(*key) {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
        }
        for (k, v) in std::env::vars() {
            if k.starts_with("LC_") && !extra_vars.contains_key(&k) {
                cmd.env(k, v);
            }
        }
        if let Some(sock) = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from) {
            if d.binds.ordered().iter().any(|p| sock.starts_with(p))
                && !extra_vars.contains_key("SSH_AUTH_SOCK")
            {
                cmd.env("SSH_AUTH_SOCK", sock);
            }
        }
        if let (Some(_), Some(sock)) = (&d.host_bin_dir, &d.host_sock) {
            host_passthrough_env(
                &mut |k, v| {
                    cmd.env(k, v);
                },
                cwd,
            );
            cmd.env("GRAFT_HOST_SOCK", passthrough::inside(sock));
        }
    }
    if !extra_vars.contains_key("LANG") {
        let lang = if dev.is_some() {
            std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".to_string())
        } else {
            "C.UTF-8".to_string()
        };
        cmd.env("LANG", lang);
    }
    if !extra_vars.contains_key("SSL_CERT_FILE")
        && rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file()
    {
        cmd.env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
    }
    let archive_ld = archive_ld_library_path(rootfs, extra_vars);
    for (k, v) in extra_vars {
        if k == "LD_LIBRARY_PATH" && archive_ld.is_some() {
            continue;
        }
        cmd.env(k, v);
    }
    if let Some(ld) = archive_ld {
        cmd.env("LD_LIBRARY_PATH", ld);
    }

    cmd.status()
        .map_err(|e| format!("failed spawning unshare sandbox: {}", e))
}

fn spawn_script_via_direct_loader(
    rootfs: &Path,
    script_path: &Path,
    bytes: &[u8],
    loader: Option<&Path>,
    lib_path: &str,
    args: &[String],
) -> Command {
    if let Some((interp, interp_arg)) = parse_shebang(bytes) {
        if let Some(interp_bin) = resolve_bin_in_rootfs(rootfs, &interp) {
            if interp_bin != script_path {
                let ibytes = fs::read(&interp_bin).unwrap_or_default();
                let is_dyn =
                    ibytes.len() >= 4 && &ibytes[..4] == b"\x7fELF" && elf_has_interp(&ibytes);
                let interp_name = Path::new(&interp)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sh");
                if is_dyn {
                    if let Some(ld) = loader {
                        let mut c = Command::new(ld);
                        c.arg("--argv0")
                            .arg(interp_name)
                            .arg("--library-path")
                            .arg(lib_path)
                            .arg(&interp_bin);
                        if let Some(a) = interp_arg {
                            c.arg(a);
                        }
                        c.arg(script_path).args(args);
                        return c;
                    }
                } else {
                    let mut c = Command::new(&interp_bin);
                    if let Some(a) = interp_arg {
                        c.arg(a);
                    }
                    c.arg(script_path).args(args);
                    return c;
                }
            }
        }
    }
    let mut c = Command::new(script_path);
    c.args(args);
    c
}

/// Zero-privilege fallback: runs the unmodified ELF binary using the FHS rootfs's own
/// dynamic linker (`ld-linux-*.so.*` or `ld-musl-*.so.1`) with `--library-path`.
fn exec_via_direct_loader(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
    scripts_dir: Option<&Path>,
    mounted_inputs: &[(String, PathBuf)],
) -> Result<ExitStatus, String> {
    let mut rewritten_vars = extra_vars.clone();
    rewrite_graft_pkg_vars(&mut rewritten_vars, rootfs);
    rewrite_input_vars(&mut rewritten_vars, mounted_inputs);
    let extra_vars = &rewritten_vars;
    let rewritten_args: Vec<String> = args
        .iter()
        .map(|a| rewrite_input_path_str(&rewrite_graft_pkg_path_str(a, rootfs), mounted_inputs))
        .collect();
    let args = rewritten_args.as_slice();

    let lib_path = build_library_path(rootfs);
    let loader = find_dynamic_loader(rootfs);
    let loader_bin_dir = if let Some(ref ld) = loader {
        ensure_direct_loader_shims(rootfs, ld, &lib_path).ok()
    } else {
        None
    };

    let mut path_dirs = Vec::new();
    if let Some(scdir) = scripts_dir {
        path_dirs.push(scdir.display().to_string());
    }
    for (_, host_out) in mounted_inputs {
        let b = host_out.join("bin");
        if b.is_dir() {
            path_dirs.push(b.display().to_string());
        }
    }
    if let Some(sdir) = shim_dir {
        path_dirs.push(sdir.display().to_string());
    }
    if let Some(ref ldir) = loader_bin_dir {
        path_dirs.push(ldir.display().to_string());
    }
    path_dirs.push(rootfs.join("usr/bin").display().to_string());
    path_dirs.push(rootfs.join("bin").display().to_string());
    let path_env = path_dirs.join(":");

    // Allow invoking a materialized `shell.scripts` command by bare name, host path, or virtual path
    if let Some(scdir) = scripts_dir {
        if let Some((_, script_path)) = resolve_program_in_host_dir(
            scdir,
            program,
            &["/graft-scripts/", "/tmp/.graft-scripts/"],
        ) {
            let mut c = Command::new(script_path);
            c.args(args).env("PATH", &path_env).env("GRAFT_ENV", "1");
            for (k, v) in extra_vars {
                c.env(k, v);
            }
            return c
                .status()
                .map_err(|e| format!("failed executing script {}: {}", program, e));
        }
    }

    // Allow invoking an isolated shim by bare name, host path, or virtual path if present in shim_dir
    if let Some(sdir) = shim_dir {
        if let Some((_, shim_path)) = resolve_program_in_host_dir(sdir, program, &["/graft-shims/"])
        {
            let mut c = Command::new(shim_path);
            c.args(args).env("PATH", &path_env).env("GRAFT_ENV", "1");
            for (k, v) in extra_vars {
                c.env(k, v);
            }
            return c
                .status()
                .map_err(|e| format!("failed executing shim {}: {}", program, e));
        }
    }

    let bin_path = resolve_bin_in_rootfs(rootfs, program).ok_or_else(|| {
        format!(
            "binary '{}' not found inside FHS environment {}",
            program,
            rootfs.display()
        )
    })?;

    let bytes = fs::read(&bin_path).unwrap_or_default();
    let is_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7fELF";
    let is_dynamic_elf = is_elf && elf_has_interp(&bytes);

    let mut cmd = if is_dynamic_elf {
        let ld = loader.ok_or_else(|| {
            format!(
                "no dynamic loader (ld-linux / ld-musl) found in {}/lib",
                rootfs.display()
            )
        })?;
        let mut c = Command::new(&ld);
        let argv0 = Path::new(program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(program);
        c.arg("--argv0")
            .arg(argv0)
            .arg("--library-path")
            .arg(&lib_path)
            .arg(&bin_path)
            .args(args);
        c
    } else if is_elf {
        // Static ELF: run directly!
        let mut c = Command::new(&bin_path);
        c.args(args);
        c
    } else {
        spawn_script_via_direct_loader(
            rootfs,
            &bin_path,
            &bytes,
            loader.as_deref(),
            &lib_path,
            args,
        )
    };

    cmd.env("PATH", path_env).env("GRAFT_ENV", "1");
    for (k, v) in extra_vars {
        cmd.env(k, v);
    }

    cmd.status()
        .map_err(|e| format!("failed executing {}: {}", program, e))
}

fn ensure_direct_loader_shims(
    rootfs: &Path,
    loader: &Path,
    lib_path: &str,
) -> Result<PathBuf, String> {
    let env_dir = rootfs.parent().unwrap_or(rootfs);
    let shim_dir = env_dir.join("loader-bin");
    if shim_dir.join(".ready-v2").exists() {
        return Ok(shim_dir);
    }
    let tmp_dir = env_dir.join(format!(".loader-bin-tmp-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir loader-bin: {}", e))?;

    for sub in ["usr/bin", "bin"] {
        let dir = rootfs.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let out_shim = tmp_dir.join(&name);
                if out_shim.exists() {
                    continue;
                }
                let real = resolve_symlink_inside_rootfs(rootfs, &entry.path());
                let Ok(bytes) = fs::read(&real) else {
                    continue;
                };
                let is_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7fELF";
                if !is_elf {
                    continue;
                }
                let script = if elf_has_interp(&bytes) {
                    format!(
                        "#!/bin/sh\nexec {} --argv0 {} --library-path {} {} \"$@\"\n",
                        sh_quote(&loader.display().to_string()),
                        sh_quote(&name),
                        sh_quote(lib_path),
                        sh_quote(&real.display().to_string()),
                    )
                } else {
                    format!(
                        "#!/bin/sh\nexec {} \"$@\"\n",
                        sh_quote(&real.display().to_string()),
                    )
                };
                let _ = fs::write(&out_shim, script);
                let _ = fs::set_permissions(&out_shim, fs::Permissions::from_mode(0o755));
            }
        }
    }

    let _ = fs::write(tmp_dir.join(".ready-v2"), "2");
    if shim_dir.exists() {
        let _ = fs::remove_dir_all(&shim_dir);
    }
    if fs::rename(&tmp_dir, &shim_dir).is_err() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    Ok(shim_dir)
}

pub fn resolve_bin_in_rootfs(rootfs: &Path, program: &str) -> Option<PathBuf> {
    if program.starts_with('/') {
        let candidate = rootfs.join(program.trim_start_matches('/'));
        if candidate.symlink_metadata().is_ok() {
            let resolved = resolve_symlink_inside_rootfs(rootfs, &candidate);
            if resolved.starts_with(rootfs) && resolved.symlink_metadata().is_ok() {
                return Some(resolved);
            }
        }
    }
    let lookup_name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program);
    for dir in ["usr/bin", "bin", "usr/sbin", "sbin"] {
        let candidate = rootfs.join(dir).join(lookup_name);
        if candidate.symlink_metadata().is_ok() {
            let resolved = resolve_symlink_inside_rootfs(rootfs, &candidate);
            if resolved.starts_with(rootfs) && resolved.symlink_metadata().is_ok() {
                return Some(resolved);
            }
        }
    }
    None
}

/// Safely resolve absolute/relative symlinks (like `/bin/sh -> /usr/bin/bash`) strictly inside `rootfs`.
pub fn resolve_symlink_inside_rootfs(rootfs: &Path, path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    for _ in 0..16 {
        match fs::read_link(&cur) {
            Ok(target) => {
                let raw = if target.is_absolute() {
                    rootfs.join(target.strip_prefix("/").unwrap_or(&target))
                } else {
                    cur.parent().unwrap_or(rootfs).join(target)
                };
                let mut norm = PathBuf::new();
                for c in raw.components() {
                    match c {
                        Component::ParentDir => {
                            norm.pop();
                        }
                        Component::CurDir => {}
                        other => norm.push(other.as_os_str()),
                    }
                }
                if !norm.starts_with(rootfs) {
                    return cur;
                }
                cur = norm;
            }
            Err(_) => break,
        }
    }
    cur
}

fn build_library_path(rootfs: &Path) -> String {
    let candidates = [
        "usr/lib/x86_64-linux-gnu",
        "lib/x86_64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "usr/lib64",
        "lib64",
        "usr/lib",
        "lib",
    ];
    let mut dirs = Vec::new();
    for rel in candidates {
        let p = rootfs.join(rel);
        if p.symlink_metadata().map(|m| m.is_dir()).unwrap_or(false) {
            dirs.push(p.display().to_string());
        }
    }
    for rel in collect_archive_lib_dirs(rootfs) {
        dirs.push(rootfs.join(rel).display().to_string());
    }
    dirs.join(":")
}

fn find_dynamic_loader(rootfs: &Path) -> Option<PathBuf> {
    find_loader_rel(rootfs).map(|rel| rootfs.join(rel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_fake_elf(has_interp: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let p_type: u32 = if has_interp { 3 } else { 1 }; // PT_INTERP vs PT_LOAD
        buf[64..68].copy_from_slice(&p_type.to_le_bytes());
        buf
    }

    #[test]
    fn materialize_shims_filters_and_handles_static_dynamic_and_scripts() {
        let base = std::env::temp_dir().join(format!("graft-shims-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("envs/abcdef123456/rootfs");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("usr/lib/x86_64-linux-gnu")).unwrap();

        fs::write(
            rootfs.join("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            make_fake_elf(false),
        )
        .unwrap();
        fs::write(rootfs.join("usr/bin/dyn-tool"), make_fake_elf(true)).unwrap();
        fs::write(rootfs.join("usr/bin/static-tool"), make_fake_elf(false)).unwrap();
        fs::write(rootfs.join("usr/bin/sh"), make_fake_elf(true)).unwrap();
        fs::write(rootfs.join("usr/bin/script-tool"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(rootfs.join("usr/bin/ldd"), make_fake_elf(true)).unwrap();
        symlink("/usr/bin/dyn-tool", rootfs.join("usr/bin/dyn-alias")).unwrap();

        let shim_dir = base.join("shims");
        let allow = Some(vec![
            "dyn-tool".into(),
            "static-tool".into(),
            "script-tool".into(),
            "dyn-alias".into(),
        ]);
        let exposed =
            materialize_shims_filtered(&shim_dir, &[("abcdef123456".into(), rootfs, allow)])
                .unwrap();

        assert_eq!(exposed.len(), 4);
        assert!(
            !shim_dir.join("ldd").exists(),
            "dependency binary ldd must not leak"
        );

        let dyn_s = fs::read_to_string(shim_dir.join("dyn-tool")).unwrap();
        assert!(dyn_s.contains("ld-linux-x86-64.so.2") && dyn_s.contains("--library-path"));

        let stat_s = fs::read_to_string(shim_dir.join("static-tool")).unwrap();
        assert!(
            !stat_s.contains("ld-linux"),
            "static ELF must not be invoked through ld-linux: {}",
            stat_s
        );

        let scr_s = fs::read_to_string(shim_dir.join("script-tool")).unwrap();
        assert!(scr_s.contains("usr/bin/sh") && scr_s.contains("usr/bin/script-tool"));

        let alias_s = fs::read_to_string(shim_dir.join("dyn-alias")).unwrap();
        assert!(alias_s.contains("--argv0 'dyn-alias'") && alias_s.contains("usr/bin/dyn-tool"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_shebang_handles_env_flags_and_targeted_env_setup() {
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env -S python3 -u\nprint(1)\n"),
            Some(("python3".into(), Some("-u".into())))
        );
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env bash\necho ok\n"),
            Some(("bash".into(), None))
        );

        let base = std::env::temp_dir().join(format!("graft-shim-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("etc/ssl/certs")).unwrap();
        fs::write(base.join("etc/ssl/certs/ca-certificates.crt"), b"CERT").unwrap();
        fs::create_dir_all(base.join("usr/lib/git-core")).unwrap();
        fs::create_dir_all(base.join("usr/lib/python3.13")).unwrap();

        let py_env = build_shim_env_setup(&base, "python3");
        assert!(py_env.contains("PYTHONHOME"), "{}", py_env);
        assert!(py_env.contains("SSL_CERT_FILE"), "{}", py_env);
        assert!(!py_env.contains("GIT_EXEC_PATH"), "{}", py_env);

        let git_env = build_shim_env_setup(&base, "git");
        assert!(git_env.contains("GIT_EXEC_PATH"), "{}", git_env);
        assert!(!git_env.contains("PYTHONHOME"), "{}", git_env);

        let jq_env = build_shim_env_setup(&base, "jq");
        assert!(jq_env.contains("SSL_CERT_FILE"), "{}", jq_env);
        assert!(!jq_env.contains("PYTHONHOME"), "{}", jq_env);
        assert!(!jq_env.contains("GIT_EXEC_PATH"), "{}", jq_env);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ergonomic_bwrap_args_preserve_real_home_cwd_scripts_and_etc_whitelist() {
        let base = std::env::temp_dir().join(format!("graft-ergo-bwrap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        let home = base.join("fakehome");
        let proj = home.join("myproj");
        let scripts = base.join("scripts");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("etc/ssl/certs")).unwrap();
        fs::write(rootfs.join("etc/ssl/certs/ca-certificates.crt"), b"CA").unwrap();
        fs::write(rootfs.join("etc/debian_version"), b"13.0\n").unwrap();
        fs::create_dir_all(rootfs.join("var/tmp")).unwrap();
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&scripts).unwrap();

        let mut vars = BTreeMap::new();
        vars.insert("RUST_BACKTRACE".into(), "1".into());
        let args = build_ergonomic_bwrap_args(
            &rootfs,
            &proj,
            Some(&home),
            None,
            &vars,
            None,
            Some(&scripts),
            &[],
            None,
            Some(Path::new("/srv/store/host-bin/abc")),
        );
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // Must bind real $HOME and chdir to real $PWD (not `/work` or `HOME=/tmp`)
        assert!(strs.windows(3).any(|w| w[0] == "--bind"
            && w[1] == home.display().to_string()
            && w[2] == home.display().to_string()));
        assert!(strs
            .windows(2)
            .any(|w| w[0] == "--chdir" && w[1] == proj.display().to_string()));
        assert!(!strs.iter().any(|s| s == "/work"));

        // `/var/tmp` is writable scratch on top of the read-only `/var` (QEMU always uses it),
        // and the host's KVM device is passed through when present.
        let var_ro = strs
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[2] == "/var")
            .expect("rootfs /var is mirrored");
        let var_tmp = strs
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/var/tmp")
            .expect("/var/tmp is a tmpfs");
        assert!(var_tmp > var_ro, "/var/tmp must be mounted over /var");
        assert!(strs
            .windows(3)
            .any(|w| w[0] == "--dev-bind-try" && w[1] == "/dev/kvm" && w[2] == "/dev/kvm"));
        assert!(strs
            .windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "HOME" && w[2] == home.display().to_string()));
        assert!(strs
            .windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "GRAFT_MODE" && w[2] == "ergonomic"));

        // Must mount /graft-scripts and prepend it to PATH
        assert!(strs.windows(3).any(|w| w[0] == "--ro-bind"
            && w[1] == scripts.display().to_string()
            && w[2] == "/graft-scripts"));
        let path_val = strs
            .windows(3)
            .find(|w| w[0] == "--setenv" && w[1] == "PATH")
            .map(|w| w[2].as_str())
            .unwrap();
        assert!(path_val.starts_with("/graft-scripts:"), "{}", path_val);
        // Host root + host-command wrappers last on PATH, with the dispatcher's variables.
        assert!(strs
            .windows(3)
            .any(|w| w[0] == "--bind" && w[1] == "/" && w[2] == "/graft-host"));
        assert!(
            path_val.ends_with(":/usr/bin:/bin:/graft-host/srv/store/host-bin/abc"),
            "{}",
            path_val
        );
        assert!(strs
            .windows(2)
            .any(|w| w[0] == "--setenv" && w[1] == "GRAFT_HOST_CWD"));

        // Must never wholesale bind host `/etc`
        assert!(!strs
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == "/etc" && w[2] == "/etc"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inherited_user_path_keeps_home_and_cwd_dirs_in_order() {
        let home = Path::new("/home/u");
        let cwd = Path::new("/srv/proj");
        let host_path = std::ffi::OsString::from(
            "/home/u/.cargo/bin:/usr/bin:/home/u/.local/bin/:/srv/proj/node_modules/.bin:\
             relative/bin:/home/u/../../usr/sbin:/home/u/.cargo/bin:/graft-shims:/snap/bin",
        );
        let existing = vec!["/graft-shims".to_string(), "/usr/bin".to_string()];
        assert_eq!(
            inherited_user_path_entries(&host_path, Some(home), Some(cwd), &existing),
            vec![
                "/home/u/.cargo/bin".to_string(),
                "/home/u/.local/bin".to_string(),
                "/srv/proj/node_modules/.bin".to_string(),
            ]
        );
        // Without a bindable $HOME only $PWD entries survive.
        assert_eq!(
            inherited_user_path_entries(&host_path, None, Some(cwd), &existing),
            vec!["/srv/proj/node_modules/.bin".to_string()]
        );
    }

    #[test]
    fn describe_dev_shell_follows_effective_backend() {
        use IsolationBackend::*;
        let rootfs = std::env::temp_dir().join(format!("graft-describe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&rootfs);
        fs::create_dir_all(rootfs.join("home")).unwrap();
        let cwd = Path::new("/");
        let d = |b, p| describe_dev_shell(b, p, &rootfs, cwd).0;
        assert!(d(Bubblewrap, false).starts_with("ergonomic (real $HOME & $PWD"));
        assert!(d(Bubblewrap, true).starts_with("pure"));
        assert!(d(UnshareChroot, true).starts_with("pure"));
        // `/` cannot be shown at its own path, so $PWD falls back to /work.
        assert!(d(UnshareChroot, false).contains("$PWD at /work"));
        assert!(d(DirectLoader, true).contains("not enforced"));
        assert!(d(DirectLoader, false).contains("no sandbox"));
        let _ = fs::remove_dir_all(&rootfs);
    }

    #[test]
    fn shell_scripts_materializer_and_pkg_config_discovery() {
        let simple = render_shell_script_wrapper("cargo test --workspace");
        assert!(simple.contains("exec cargo test --workspace \"$@\""));
        let compound = render_shell_script_wrapper("cargo fmt --check && cargo clippy");
        assert!(!compound.contains("exec "));
        assert!(compound.contains("set -e\ncargo fmt --check && cargo clippy"));

        let base = std::env::temp_dir().join(format!("graft-scripts-pc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut scripts = BTreeMap::new();
        scripts.insert(
            "hello".into(),
            ShellScript {
                exec: "echo hi".into(),
                desc: Some("greet".into()),
            },
        );
        let dir1 = materialize_shell_scripts(&base, &scripts).unwrap().unwrap();
        let dir2 = materialize_shell_scripts(&base, &scripts).unwrap().unwrap();
        assert_eq!(dir1, dir2);
        assert!(dir1.join("hello").is_file());

        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/lib/x86_64-linux-gnu/pkgconfig")).unwrap();
        fs::write(
            rootfs.join("usr/lib/x86_64-linux-gnu/pkgconfig/openssl.pc"),
            b"Name: OpenSSL\n",
        )
        .unwrap();
        fs::create_dir_all(rootfs.join("usr/share/pkgconfig")).unwrap(); // empty, should be skipped
        let pcs = collect_pkg_config_dirs(&rootfs);
        assert_eq!(pcs.len(), 1);
        assert!(pcs[0].ends_with("usr/lib/x86_64-linux-gnu/pkgconfig"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn render_shell_script_wrapper_handles_env_assignments_builtins_and_comments() {
        // Leading `VAR=val` assignment must NOT be prefixed with `exec ` (breaks POSIX `/bin/sh`)
        let doc = render_shell_script_wrapper(
            "RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps",
        );
        assert!(!doc.contains("exec "), "{}", doc);
        assert!(
            doc.contains("RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps \"$@\""),
            "{}",
            doc
        );

        // Actually execute a leading-assignment wrapper in `/bin/sh` with extra args
        let env_wrap =
            render_shell_script_wrapper("MY_FLAG='hello world' printf '%s:%s' \"$MY_FLAG\"");
        let base = std::env::temp_dir().join(format!("graft-wrap-exec-{}", next_runtime_tmp_tag()));
        fs::create_dir_all(&base).unwrap();
        let script = base.join("run");
        fs::write(&script, &env_wrap).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let out = Command::new(&script).arg("ok").output().unwrap();
        assert!(
            out.status.success(),
            "script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Note: in `MY_FLAG='hello world' printf '%s:%s' "$MY_FLAG" "$@"`, "$MY_FLAG" expands
        // before MY_FLAG is assigned in POSIX sh, so verify via `env` instead:
        let env_wrap2 = render_shell_script_wrapper("MY_FLAG='hello world' /usr/bin/env");
        fs::write(&script, &env_wrap2).unwrap();
        let out2 = Command::new(&script)
            .args(["sh", "-c", "printf '%s' \"$MY_FLAG\""])
            .output()
            .unwrap();
        assert!(
            out2.status.success(),
            "env assignment wrapper failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out2.stdout), "hello world");

        // Builtins and comments
        let builtin = render_shell_script_wrapper("printf 'arg=%s'");
        assert!(!builtin.contains("exec "), "{}", builtin);
        assert!(builtin.contains("printf 'arg=%s' \"$@\""), "{}", builtin);

        let commented = render_shell_script_wrapper("cargo test # run tests");
        assert!(!commented.contains("exec "), "{}", commented);
        assert!(!commented.contains("\"$@\""), "{}", commented);

        let verbatim = render_shell_script_wrapper("export FOO=1");
        assert!(!verbatim.contains("exec "), "{}", verbatim);
        assert!(!verbatim.contains("\"$@\""), "{}", verbatim);

        // `#` inside an argument (like `debian#jq`) is NOT a comment
        let ref_arg = render_shell_script_wrapper("graft run debian#jq");
        assert!(
            ref_arg.contains("exec graft run debian#jq \"$@\""),
            "{}",
            ref_arg
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ergonomic_bwrap_args_splits_etc_ssl_nix_and_binds_nested_cwd() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("graft-ergo-edge-{}", next_runtime_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        let home = base.join("fakehome");
        let proj = home.join("submount-proj");
        let shims = base.join("shims");
        fs::create_dir_all(rootfs.join("etc/ssl")).unwrap();
        fs::write(rootfs.join("etc/ssl/openssl.cnf"), b"# openssl").unwrap();
        // Rootfs has `/etc/localtime` symlink and `/nix` without `/nix/store`
        let _ = symlink("/usr/share/zoneinfo/UTC", rootfs.join("etc/localtime"));
        fs::create_dir_all(rootfs.join("nix")).unwrap();
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&shims).unwrap();
        fs::write(shims.join(NIX_STORE_MANIFEST), b"/nix/store/fake-pkg\n").unwrap();

        let args = build_ergonomic_bwrap_args(
            &rootfs,
            &proj,
            Some(&home),
            None,
            &BTreeMap::new(),
            Some(&shims),
            None,
            &[],
            None,
            None,
        );
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // Both $HOME and nested $PWD must be bound, with $HOME before $PWD
        let home_pos = strs
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == home.display().to_string()
                    && w[2] == home.display().to_string()
            })
            .expect("home bind missing");
        let proj_pos = strs
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == proj.display().to_string()
                    && w[2] == proj.display().to_string()
            })
            .expect("nested cwd bind missing");
        assert!(home_pos < proj_pos, "outer $HOME must be bound before $PWD");

        // When host CA bundle exists and rootfs lacks it, `/etc/ssl` must be split as `--dir`
        // (not `--ro-bind <rootfs>/etc/ssl /etc/ssl`) so host CA can mount inside it.
        if Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
            assert!(
                !strs
                    .windows(3)
                    .any(|w| w[0] == "--ro-bind" && w[2] == "/etc/ssl"),
                "/etc/ssl must be split into --dir when host CA fallback is active: {:?}",
                strs
            );
            assert!(strs
                .windows(2)
                .any(|w| w[0] == "--dir" && w[1] == "/etc/ssl"));
            assert!(strs
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[2] == "/etc/ssl/openssl.cnf"));
            assert!(strs
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[2] == "/etc/ssl/certs/ca-certificates.crt"));
        }

        // Host `/etc/localtime` overlay must not collide with a rootfs `--symlink ... /etc/localtime`
        if Path::new("/etc/localtime").exists() {
            assert!(
                !strs
                    .windows(3)
                    .any(|w| w[0] == "--symlink" && w[2] == "/etc/localtime"),
                "must not emit --symlink for overlaid /etc/localtime"
            );
        }

        // With NIX_STORE_MANIFEST, `/nix` must be split as `--dir /nix` (not `--ro-bind`),
        // so `--tmpfs /nix/store` succeeds even when rootfs lacks `nix/store`.
        assert!(!strs
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[2] == "/nix"));
        assert!(strs.windows(2).any(|w| w[0] == "--dir" && w[1] == "/nix"));
        assert!(strs
            .windows(2)
            .any(|w| w[0] == "--tmpfs" && w[1] == "/nix/store"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_script_and_shim_programs_handles_names_virtual_and_host_paths() {
        let base =
            std::env::temp_dir().join(format!("graft-resolve-scripts-{}", next_runtime_tmp_tag()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        let scripts_dir = base.join("scripts");
        let shim_dir = base.join("shims");
        fs::create_dir_all(rootfs.join("graft-scripts")).unwrap();
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(&scripts_dir).unwrap();
        fs::create_dir_all(&shim_dir).unwrap();
        fs::write(scripts_dir.join("clang-version"), b"#!/bin/sh\necho ok\n").unwrap();
        fs::write(shim_dir.join("jq"), b"#!/bin/sh\necho jq\n").unwrap();
        fs::write(rootfs.join("usr/bin/echo"), b"#!/bin/sh\n").unwrap();

        // Bare name, virtual mount path, and host path all resolve against scripts_dir / shim_dir.
        assert_eq!(
            resolve_unshare_program(
                &rootfs,
                "clang-version",
                Some(&scripts_dir),
                Some(&shim_dir)
            )
            .unwrap(),
            "/graft-scripts/clang-version"
        );
        assert_eq!(
            resolve_unshare_program(
                &rootfs,
                "/graft-scripts/clang-version",
                Some(&scripts_dir),
                Some(&shim_dir)
            )
            .unwrap(),
            "/graft-scripts/clang-version"
        );
        assert_eq!(
            resolve_unshare_program(
                &rootfs,
                &scripts_dir.join("clang-version").display().to_string(),
                Some(&scripts_dir),
                Some(&shim_dir)
            )
            .unwrap(),
            "/graft-scripts/clang-version"
        );
        assert_eq!(
            resolve_unshare_program(
                &rootfs,
                "/graft-shims/jq",
                Some(&scripts_dir),
                Some(&shim_dir)
            )
            .unwrap(),
            "/graft-shims/jq"
        );

        // Older rootfs without `/graft-scripts` mount point falls back to `/tmp/.graft-scripts`.
        let legacy_rootfs = base.join("legacy-rootfs");
        fs::create_dir_all(legacy_rootfs.join("usr/bin")).unwrap();
        assert_eq!(
            resolve_unshare_program(
                &legacy_rootfs,
                "/tmp/.graft-scripts/clang-version",
                Some(&scripts_dir),
                None
            )
            .unwrap(),
            "/tmp/.graft-scripts/clang-version"
        );
        assert_eq!(
            resolve_unshare_program(
                &legacy_rootfs,
                "/graft-scripts/clang-version",
                Some(&scripts_dir),
                None
            )
            .unwrap(),
            "/tmp/.graft-scripts/clang-version"
        );

        // Host-dir resolution for DirectLoader accepts bare name, exact host path, and virtual path,
        // while rejecting traversal and nonexistent entries.
        let host_script = scripts_dir.join("clang-version");
        assert_eq!(
            resolve_program_in_host_dir(
                &scripts_dir,
                &host_script.display().to_string(),
                &["/graft-scripts/", "/tmp/.graft-scripts/"]
            ),
            Some(("clang-version".to_string(), host_script.clone()))
        );
        assert_eq!(
            resolve_program_in_host_dir(
                &scripts_dir,
                "/graft-scripts/clang-version",
                &["/graft-scripts/", "/tmp/.graft-scripts/"]
            ),
            Some(("clang-version".to_string(), host_script))
        );
        assert!(resolve_program_in_host_dir(
            &scripts_dir,
            "/graft-scripts/../shims/jq",
            &["/graft-scripts/"]
        )
        .is_none());
        assert!(resolve_unshare_program(
            &rootfs,
            "/graft-scripts/does-not-exist",
            Some(&scripts_dir),
            None
        )
        .is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
