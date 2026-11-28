use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationBackend {
    /// Bubblewrap (unprivileged user + mount namespace with clean virtual FHS)
    Bubblewrap,
    /// Native util-linux `unshare --user --map-root-user --mount --root=<rootfs>`
    UnshareChroot,
    /// Zero-privilege direct dynamic loader fallback (`ld-musl` / `ld-linux` --library-path)
    /// Used automatically when kernel/AppArmor disables unprivileged user namespaces.
    DirectLoader,
}

impl IsolationBackend {
    pub fn label(&self) -> &'static str {
        match self {
            IsolationBackend::Bubblewrap => "bwrap (Linux user+mount namespace)",
            IsolationBackend::UnshareChroot => "unshare --user --mount --root (Linux namespace)",
            IsolationBackend::DirectLoader => "direct ld-loader (zero-patch fallback)",
        }
    }
}

/// Probe which zero-patch FHS isolation backend is available on this host kernel.
pub fn detect_backend() -> IsolationBackend {
    if command_succeeds("bwrap", &["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"]) {
        return IsolationBackend::Bubblewrap;
    }
    if command_succeeds(
        "unshare",
        &["--user", "--map-root-user", "--mount", "--", "/bin/sh", "-c", "true"],
    ) {
        return IsolationBackend::UnshareChroot;
    }
    IsolationBackend::DirectLoader
}

pub fn find_host_binary(bin: &str) -> PathBuf {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from(bin)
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
                .filter(|e| e.path().symlink_metadata().map(|m| m.is_file()).unwrap_or(false))
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("ld-musl-") || n.starts_with("ld-linux"))
                .collect();
            names.sort();
            if let Some(n) = names.into_iter().next() {
                return Some(format!("{}/{}", dir, n));
            }
        }
    }
    None
}

/// Generate executable shim wrappers for `isolate(...)` tools so cross-distro binaries
/// can sit side-by-side in a single `$PATH` while each executes inside its own FHS rootfs.
pub fn materialize_shims(
    shim_dir: &Path,
    isolated_apps: &[(String, PathBuf)], // (env_hash, rootfs)
) -> Result<Vec<String>, String> {
    if shim_dir.exists() {
        let _ = fs::remove_dir_all(shim_dir);
    }
    fs::create_dir_all(shim_dir).map_err(|e| format!("mkdir shim_dir: {}", e))?;

    let mut exposed = Vec::new();

    for (env_hash, rootfs) in isolated_apps {
        // Each isolated rootfs is run through its *own* dynamic loader (zero patchelf). Inside a
        // bwrap sandbox the store's envs/ dir is visible at `/graft-envs`; on the host (direct
        // loader backend) the shim falls back to the real store path.
        let Some(loader_rel) = find_loader_rel(rootfs) else {
            eprintln!(
                "  [warn] isolated env {} has no dynamic loader; skipping its shims",
                &env_hash[..8.min(env_hash.len())]
            );
            continue;
        };
        let lib_rels: Vec<&str> = [
            "lib",
            "usr/lib",
            "lib64",
            "usr/lib64",
            "lib/x86_64-linux-gnu",
            "usr/lib/x86_64-linux-gnu",
        ]
        .into_iter()
        .filter(|r| rootfs.join(r).is_dir())
        .collect();
        let env_dir_name = rootfs
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| env_hash.clone());
        for bin_sub in ["usr/bin", "bin"] {
            let dir = rootfs.join(bin_sub);
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if exposed.iter().any(|e: &String| e.starts_with(&format!("{} ", name))) {
                        continue;
                    }
                    let is_elf = fs::read(entry.path())
                        .map(|b| b.len() >= 4 && &b[..4] == b"\x7fELF")
                        .unwrap_or(false);
                    if !is_elf {
                        continue;
                    }
                    let lib_path = lib_rels
                        .iter()
                        .map(|r| format!("$R/{}", r))
                        .collect::<Vec<_>>()
                        .join(":");
                    let shim_path = shim_dir.join(&name);
                    let script = format!(
                        "#!/bin/sh\nR='/graft-envs/{env}/rootfs'\n[ -d \"$R\" ] || R='{host}'\nexec \"$R/{ld}\" --argv0 '{name}' --library-path \"{libs}\" \"$R/{sub}/{name}\" \"$@\"\n",
                        env = env_dir_name,
                        host = rootfs.display().to_string().replace('\'', "'\\''"),
                        ld = loader_rel,
                        name = name,
                        libs = lib_path,
                        sub = bin_sub
                    );
                    fs::write(&shim_path, script)
                        .map_err(|e| format!("write shim {}: {}", name, e))?;
                    let _ = fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755));
                    exposed.push(format!("{} (isolated:{})", name, &env_hash[..8.min(env_hash.len())]));
                }
            }
        }
    }

    Ok(exposed)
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
    for candidate in ["bash", "zsh", "ash", "dash", "sh"] {
        if resolve_bin_in_rootfs(rootfs, candidate).is_some() {
            return Ok(candidate.to_string());
        }
    }
    Err(format!(
        "no POSIX shell (bash/zsh/ash/dash/sh) found inside FHS environment {}; add e.g. `busybox` or `bash` to your env",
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
    if let Some(h) = hook.map(str::trim).filter(|s| !s.is_empty()) {
        let script = format!("{}\nexec \"$@\"", h);
        let mut sh_args = Vec::with_capacity(args.len() + 4);
        sh_args.push("-c".to_string());
        sh_args.push(script);
        sh_args.push("graft-develop".to_string());
        sh_args.push(program.to_string());
        sh_args.extend(args.iter().cloned());
        return exec_in_rootfs(rootfs, "sh", &sh_args, extra_vars, shim_dir, force_backend);
    }
    exec_in_rootfs(rootfs, program, args, extra_vars, shim_dir, force_backend)
}

/// Execute a built artifact binary (`<output_dir>/bin/<bin_name>`) inside its build toolchain's
/// zero-patch FHS rootfs so dynamic musl/glibc executables, static binaries, and scripts all run cleanly.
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
            for (k, v) in extra_vars {
                cmd.arg("--setenv").arg(k).arg(v);
            }

            cmd.arg("--")
                .arg(format!("/graft-out/bin/{}", bin_name))
                .args(args);
            cmd.status()
                .map_err(|e| format!("failed spawning bwrap for build output: {}", e))
        }
        IsolationBackend::UnshareChroot | IsolationBackend::DirectLoader => {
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
            } else if !is_elf && bytes.starts_with(b"#!/bin/sh") {
                if let (Some(sh), Some(ref ld)) = (resolve_bin_in_rootfs(tc_rootfs, "sh"), &loader)
                {
                    let mut c = Command::new(ld);
                    c.arg("--argv0")
                        .arg("sh")
                        .arg("--library-path")
                        .arg(&lib_path)
                        .arg(&sh)
                        .arg(&host_bin)
                        .args(args);
                    c
                } else {
                    let mut c = Command::new(&host_bin);
                    c.args(args);
                    c
                }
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
    // ELF64 little-endian header is 64 bytes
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
    let backend = force_backend.unwrap_or_else(detect_backend);
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd error: {}", e))?;

    match backend {
        IsolationBackend::Bubblewrap => {
            let mut cmd = Command::new("bwrap");
            cmd.arg("--ro-bind")
                .arg(rootfs)
                .arg("/")
                .arg("--dev")
                .arg("/dev")
                .arg("--proc")
                .arg("/proc")
                .arg("--tmpfs")
                .arg("/tmp")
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
            if let Some(sdir) = shim_dir {
                cmd.arg("--ro-bind").arg(sdir).arg("/graft-shims");
                let envs = crate::store::Store::default_root().join("envs");
                if envs.is_dir() {
                    cmd.arg("--ro-bind").arg(envs).arg("/graft-envs");
                }
            }

            let path_val = if shim_dir.is_some() {
                "/graft-shims:/usr/local/bin:/usr/bin:/bin"
            } else {
                "/usr/local/bin:/usr/bin:/bin"
            };
            cmd.arg("--clearenv")
                .arg("--setenv")
                .arg("PATH")
                .arg(path_val)
                .arg("--setenv")
                .arg("HOME")
                .arg("/tmp")
                .arg("--setenv")
                .arg("GRAFT_ENV")
                .arg("1");

            if let Ok(term) = std::env::var("TERM") {
                cmd.arg("--setenv").arg("TERM").arg(term);
            }
            for (k, v) in extra_vars {
                cmd.arg("--setenv").arg(k).arg(v);
            }

            cmd.arg("--").arg(program).args(args);
            cmd.status()
                .map_err(|e| format!("failed spawning bwrap: {}", e))
        }
        IsolationBackend::UnshareChroot => {
            let bin_in_rootfs = resolve_bin_in_rootfs(rootfs, program)
                .ok_or_else(|| format!("binary '{}' not found inside rootfs {}", program, rootfs.display()))?;
            let chroot_bin = format!(
                "/{}",
                bin_in_rootfs
                    .strip_prefix(rootfs)
                    .unwrap_or(&bin_in_rootfs)
                    .display()
            );

            let mut cmd = Command::new(find_host_binary("unshare"));
            cmd.arg("--user")
                .arg("--map-root-user")
                .arg("--mount")
                .arg(format!("--root={}", rootfs.display()))
                .arg("--wd=/")
                .arg("--")
                .arg(chroot_bin)
                .args(args);

            cmd.env_clear()
                .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                .env(
                    "LD_LIBRARY_PATH",
                    "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/usr/lib64:/lib64:/usr/lib:/lib",
                )
                .env("HOME", "/tmp")
                .env("GRAFT_ENV", "1");
            if let Ok(term) = std::env::var("TERM") {
                cmd.env("TERM", term);
            }
            for (k, v) in extra_vars {
                cmd.env(k, v);
            }

            cmd.status()
                .map_err(|e| format!("failed spawning unshare: {}", e))
        }
        IsolationBackend::DirectLoader => {
            exec_via_direct_loader(rootfs, program, args, extra_vars, shim_dir)
        }
    }
}

/// Zero-privilege fallback: runs the unmodified ELF binary using the FHS rootfs's own
/// dynamic linker (`ld-musl-*.so.1` or `ld-linux-*.so.*`) with `--library-path`.
/// Also generates cached zero-patch wrapper scripts for all binaries in the rootfs so
/// sub-commands spawned from `sh -c '... | jq .'` transparently execute with the right loader!
fn exec_via_direct_loader(
    rootfs: &Path,
    program: &str,
    args: &[String],
    extra_vars: &BTreeMap<String, String>,
    shim_dir: Option<&Path>,
) -> Result<ExitStatus, String> {
    let bin_path = resolve_bin_in_rootfs(rootfs, program).ok_or_else(|| {
        format!(
            "binary '{}' not found inside FHS environment {}",
            program,
            rootfs.display()
        )
    })?;

    let is_elf = fs::read(&bin_path)
        .map(|b| b.len() >= 4 && &b[..4] == b"\x7fELF")
        .unwrap_or(false);

    let lib_path = build_library_path(rootfs);

    let loader = find_dynamic_loader(rootfs);
    let loader_bin_dir = if let Some(ref ld) = loader {
        ensure_direct_loader_shims(rootfs, ld, &lib_path).ok()
    } else {
        None
    };

    let mut path_dirs = Vec::new();
    if let Some(sdir) = shim_dir {
        path_dirs.push(sdir.display().to_string());
    }
    if let Some(ref ldir) = loader_bin_dir {
        path_dirs.push(ldir.display().to_string());
    }
    path_dirs.push(rootfs.join("usr/bin").display().to_string());
    path_dirs.push(rootfs.join("bin").display().to_string());
    let path_env = path_dirs.join(":");

    let mut cmd = if is_elf {
        let ld = loader.ok_or_else(|| {
            format!(
                "no dynamic loader (ld-musl / ld-linux) found in {}/lib",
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
    } else {
        if let Some(sh) = resolve_bin_in_rootfs(rootfs, "sh") {
            if let Some(ref ld) = loader {
                let mut c = Command::new(ld);
                c.arg("--argv0")
                    .arg("sh")
                    .arg("--library-path")
                    .arg(&lib_path)
                    .arg(&sh)
                    .arg(&bin_path)
                    .args(args);
                c
            } else {
                let mut c = Command::new(&bin_path);
                c.args(args);
                c
            }
        } else {
            let mut c = Command::new(&bin_path);
            c.args(args);
            c
        }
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
    if shim_dir.join(".ready").exists() {
        return Ok(shim_dir);
    }
    fs::create_dir_all(&shim_dir).map_err(|e| format!("mkdir loader-bin: {}", e))?;

    for sub in ["usr/bin", "bin"] {
        let dir = rootfs.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let real = resolve_symlink_inside_rootfs(rootfs, &entry.path());
                let is_elf = fs::read(&real)
                    .map(|b| b.len() >= 4 && &b[..4] == b"\x7fELF")
                    .unwrap_or(false);
                if !is_elf {
                    continue;
                }
                let out_shim = shim_dir.join(&name);
                if out_shim.exists() {
                    continue;
                }
                let script = format!(
                    "#!/bin/sh\nexec '{}' --argv0 '{}' --library-path '{}' '{}' \"$@\"\n",
                    loader.display(),
                    name,
                    lib_path,
                    real.display()
                );
                let _ = fs::write(&out_shim, script);
                let _ = fs::set_permissions(&out_shim, fs::Permissions::from_mode(0o755));
            }
        }
    }

    let _ = fs::write(shim_dir.join(".ready"), "1");
    Ok(shim_dir)
}

pub fn resolve_bin_in_rootfs(rootfs: &Path, program: &str) -> Option<PathBuf> {
    if program.starts_with('/') {
        let candidate = rootfs.join(program.trim_start_matches('/'));
        if candidate.symlink_metadata().is_ok() {
            return Some(resolve_symlink_inside_rootfs(rootfs, &candidate));
        }
    }
    for dir in ["usr/bin", "bin", "usr/sbin", "sbin"] {
        let candidate = rootfs.join(dir).join(program);
        if candidate.symlink_metadata().is_ok() {
            return Some(resolve_symlink_inside_rootfs(rootfs, &candidate));
        }
    }
    None
}

/// Safely resolve absolute symlinks (like `/bin/sh -> /bin/busybox`) relative to `rootfs`!
fn resolve_symlink_inside_rootfs(rootfs: &Path, path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    for _ in 0..8 {
        match fs::read_link(&cur) {
            Ok(target) => {
                if target.is_absolute() {
                    cur = rootfs.join(target.strip_prefix("/").unwrap_or(&target));
                } else {
                    cur = cur.parent().unwrap_or(rootfs).join(target);
                }
            }
            Err(_) => break,
        }
    }
    cur
}

fn build_library_path(rootfs: &Path) -> String {
    let candidates = [
        "lib",
        "usr/lib",
        "lib64",
        "usr/lib64",
        "lib/x86_64-linux-gnu",
        "usr/lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
    ];
    let mut dirs = Vec::new();
    for rel in candidates {
        let p = rootfs.join(rel);
        if p.exists() {
            dirs.push(p.display().to_string());
        }
    }
    dirs.join(":")
}

fn find_dynamic_loader(rootfs: &Path) -> Option<PathBuf> {
    for dir in [
        "lib",
        "usr/lib",
        "lib64",
        "lib/x86_64-linux-gnu",
        "usr/lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
    ] {
        let full = rootfs.join(dir);
        if let Ok(entries) = fs::read_dir(&full) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("ld-musl-") || name.starts_with("ld-linux") {
                    let resolved = resolve_symlink_inside_rootfs(rootfs, &entry.path());
                    if resolved.exists() {
                        return Some(resolved);
                    }
                }
            }
        }
    }
    None
}
