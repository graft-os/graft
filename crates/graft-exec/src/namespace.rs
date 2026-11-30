//! Canonical-FHS `bwrap` mount-namespace launcher (`graft-exec --spec <json> -- [args...]`).
//!
//! Runs GUI/GPU/terminal apps with the isolated domain's `/usr` and `/lib` at their real FHS
//! paths, zero env injection, whitelisted host binds, host font inclusion, optional NVIDIA
//! userspace driver passthrough, and opt-in `host_shell_args` splicing.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::json;

/// Host ABI / plugin search-path overrides that must be unset before entering a canonical-FHS
/// sandbox so host paths (e.g. NixOS `/nix/store/...` in `XDG_DATA_DIRS`, `GTK_PATH`,
/// `QT_PLUGIN_PATH`, `GIO_EXTRA_MODULES`, `LOCALE_ARCHIVE_2_27`) do not shadow the sandbox's
/// own `/usr/share` and `/usr/lib` discovery (Vulkan ICDs, GSettings, GTK/Qt/GIO plugins).
/// Unsetting `XDG_DATA_DIRS`/`XDG_CONFIG_DIRS` restores the XDG spec defaults (`/usr/local/share:/usr/share`
/// and `/etc/xdg`) without injecting any new variables.
pub const HOST_ABI_ENV_UNSET: &[&str] = &[
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GI_TYPELIB_PATH",
    "GST_PLUGIN_SYSTEM_PATH",
    "GST_PLUGIN_SYSTEM_PATH_1_0",
    "GTK_PATH",
    "GDK_PIXBUF_MODULE_FILE",
    "GDK_PIXBUF_MODULEDIR",
    "QT_PLUGIN_PATH",
    "QML2_IMPORT_PATH",
    "QML_IMPORT_PATH",
    "LIBGL_DRIVERS_PATH",
    "LIBVA_DRIVERS_PATH",
    "GBM_BACKENDS_PATH",
    "VDPAU_DRIVER_PATH",
    "VK_DRIVER_FILES",
    "VK_ICD_FILENAMES",
    "__EGL_VENDOR_LIBRARY_DIRS",
    "LOCALE_ARCHIVE",
    "LOCALE_ARCHIVE_2_27",
    "NIX_GSETTINGS_OVERRIDES_DIR",
    "TERMINFO_DIRS",
    "GHOSTTY_RESOURCES_DIR",
    "GHOSTTY_BIN_DIR",
];

/// Whitelisted `/etc` files bound individually (never bind `/etc` wholesale: NixOS symlinks
/// into `/etc/static -> /nix/store` would dangle, and host `/etc/glvnd`/`/etc/vulkan` would leak).
pub const ETC_WHITELIST: &[&str] = &[
    "passwd",
    "group",
    "hosts",
    "resolv.conf",
    "localtime",
    "machine-id",
    "nsswitch.conf",
    "ssl/certs/ca-certificates.crt",
];

#[derive(Debug, Clone)]
pub struct NamespaceSpec {
    pub argv0: String,
    pub root_candidates: Vec<String>,
    pub target_rel: String,
    pub host_shell: bool,
    pub host_shell_args: Vec<String>,
    pub extra_ro_binds: Vec<String>,
    pub extra_binds: Vec<(String, String, bool, bool)>, // (src, dst, ro, optional)
}

pub fn parse_namespace_spec(raw: &str) -> Result<NamespaceSpec, String> {
    let root = json::parse(raw)?;
    let argv0 = root
        .get_str("argv0")
        .ok_or("spec missing `argv0`")?
        .to_string();
    let root_candidates = root.get_str_vec("root_candidates");
    let mode = root.get("mode").ok_or("spec missing `mode`")?;
    if mode.get_str("kind") != Some("namespace") {
        return Err(format!(
            "graft-exec --spec expects mode.kind == \"namespace\", got {:?}",
            mode.get_str("kind")
        ));
    }
    let target_rel = mode
        .get_str("target_rel")
        .ok_or("spec missing `mode.target_rel`")?
        .to_string();
    let host_shell = mode.get_bool("host_shell").unwrap_or(false);
    let host_shell_args = mode.get_str_vec("host_shell_args");
    let extra_ro_binds = mode.get_str_vec("extra_ro_binds");
    let mut extra_binds = Vec::new();
    if let Some(arr) = root.get("binds").and_then(|v| v.as_arr()) {
        for b in arr {
            if let (Some(src), Some(dst)) = (b.get_str("src"), b.get_str("dst")) {
                let ro = b.get_bool("ro").unwrap_or(true);
                let optional = b.get_bool("optional").unwrap_or(false);
                extra_binds.push((src.to_string(), dst.to_string(), ro, optional));
            }
        }
    }
    Ok(NamespaceSpec {
        argv0,
        root_candidates,
        target_rel,
        host_shell,
        host_shell_args,
        extra_ro_binds,
        extra_binds,
    })
}

pub fn resolve_rootfs(candidates: &[String]) -> Result<PathBuf, String> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_dir() {
            return Ok(p.to_path_buf());
        }
    }
    Err(format!(
        "sandbox rootfs not found in any candidate path: {:?}",
        candidates
    ))
}

fn check_bwrap_userns() -> Result<(), String> {
    let status = Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(_) => Err(
            "unprivileged user namespaces (`bwrap`) are unavailable or blocked by AppArmor/sysctl.\n\
             `sandbox(...)` refuses to silently fall back to `ld-linux` shims (which break GUI/GPU ABI).\n\
             Enable unprivileged userns (e.g. `sysctl kernel.unprivileged_userns_clone=1` or install `/etc/apparmor.d/graft-bwrap`)."
                .to_string(),
        ),
        Err(e) => Err(format!(
            "`bwrap` (bubblewrap) is required to run `sandbox(...)` apps, but could not be executed: {}.\n\
             Install `bubblewrap` on the host (or add it to your GraftOS base).",
            e
        )),
    }
}

/// Checks whether a host path is an ELF with `PT_INTERP` (dynamically linked) and returns its
/// interpreter path if so.
fn elf_interpreter(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return None;
    }
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().ok()?) as usize;
    let e_phentsize = u16::from_le_bytes(bytes[54..56].try_into().ok()?) as usize;
    let e_phnum = u16::from_le_bytes(bytes[56..58].try_into().ok()?) as usize;
    if e_phentsize < 56 {
        return None;
    }
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 56 > bytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
        if p_type == 3 {
            // PT_INTERP
            let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().ok()?) as usize;
            let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().ok()?) as usize;
            if p_offset + p_filesz <= bytes.len() {
                let raw = &bytes[p_offset..p_offset + p_filesz];
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                return std::str::from_utf8(&raw[..end]).ok().map(str::to_string);
            }
        }
    }
    None
}

fn is_musl_rootfs(rootfs: &Path) -> bool {
    let has_musl = fs::read_dir(rootfs.join("lib"))
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("ld-musl-"))
        })
        .unwrap_or(false);
    let has_glibc = [
        "usr/lib/x86_64-linux-gnu",
        "usr/lib/aarch64-linux-gnu",
        "usr/lib64",
        "usr/lib",
        "lib64",
        "lib",
    ]
    .iter()
    .any(|d| {
        fs::read_dir(rootfs.join(d))
            .map(|rd| {
                rd.flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with("ld-linux"))
            })
            .unwrap_or(false)
    });
    has_musl && !has_glibc
}

/// Where host NVIDIA userspace libraries are exposed inside a sandbox (on the tmpfs root, so the
/// sandbox's own `/usr/lib` stays an untouched read-only bind of the domain rootfs).
const NVIDIA_LIB_DST: &str = "/run/host/nvidia/lib";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindKind {
    Ro,
    Rw,
    Dev,
}

/// A host path mounted into the sandbox on top of the mirrored rootfs.
#[derive(Debug, Clone)]
struct Inject {
    src: PathBuf,
    dst: String,
    kind: BindKind,
}

fn normalize_dst(dst: &str) -> String {
    let trimmed = dst.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{}", trimmed)
    }
}

fn is_same_or_under(path: &str, parent: &str) -> bool {
    parent == "/" || path == parent || path.starts_with(&format!("{}/", parent))
}

/// Records a host bind. Optional binds whose source is missing are dropped *before* planning, so
/// the rootfs' own file at that path stays visible (bwrap `-try` would leave an empty hole).
/// The first injection for a destination wins.
fn add_inject(
    injects: &mut Vec<Inject>,
    src: impl Into<PathBuf>,
    dst: &str,
    kind: BindKind,
    optional: bool,
) {
    let src = src.into();
    if optional && !src.exists() {
        return;
    }
    let dst = normalize_dst(dst);
    if dst == "/" || injects.iter().any(|i| i.dst == dst) {
        return;
    }
    injects.push(Inject { src, dst, kind });
}

/// Mirrors `rootfs` onto bwrap's tmpfs root: every entry is bound read-only (symlinks recreated)
/// except directories that contain an injection point, which become tmpfs `--dir`s whose
/// children are mirrored recursively. Injection destinations therefore never have to exist in
/// the (read-only, shared) rootfs, which `--ro-bind <rootfs> /` would require.
fn mirror_rootfs(rootfs: &Path, rel: &str, injected: &[String], args: &mut Vec<OsString>) {
    let dir = rootfs.join(rel.trim_start_matches('/'));
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if rel.is_empty() && matches!(name.as_str(), "dev" | "proc" | "sys" | "tmp") {
            continue;
        }
        let p = format!("{}/{}", rel, name);
        if injected.iter().any(|d| d == &p) {
            continue;
        }
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(entry.path()) {
                args.push("--symlink".into());
                args.push(target.into_os_string());
                args.push(p.into());
            }
        } else if meta.is_dir() && injected.iter().any(|d| d.starts_with(&format!("{}/", p))) {
            args.push("--dir".into());
            args.push(p.clone().into());
            mirror_rootfs(rootfs, &p, injected, args);
        } else {
            args.push("--ro-bind".into());
            args.push(entry.path().into_os_string());
            args.push(p.into());
        }
    }
}

fn is_nvidia_userspace_lib(name: &str) -> bool {
    (name.starts_with("libnvidia-")
        || name.starts_with("libEGL_nvidia")
        || name.starts_with("libGLX_nvidia")
        || name.starts_with("libGLESv1_CM_nvidia")
        || name.starts_with("libGLESv2_nvidia")
        || name.starts_with("libcuda")
        || name.starts_with("libnvcuvid")
        || name.starts_with("libvdpau_nvidia"))
        && (name.ends_with(".so") || name.contains(".so."))
}

/// Detects the proprietary NVIDIA driver on the host and injects `/dev/nvidia*`, the host's
/// `libnvidia-*` userspace libraries (at `NVIDIA_LIB_DST`), and the EGL/Vulkan/EGL-external
/// vendor JSONs. Returns `true` when NVIDIA libraries were injected (the caller then points the
/// sandbox's `LD_LIBRARY_PATH` at them: their sonames are resolved by the loader, not by path).
fn add_nvidia_injects(injects: &mut Vec<Inject>, rootfs: &Path) -> bool {
    let nvidia_active = Path::new("/proc/driver/nvidia/version").exists()
        || std::env::var("GRAFT_NVIDIA_FORCE").ok().as_deref() == Some("1");
    if !nvidia_active {
        return false;
    }
    if is_musl_rootfs(rootfs) {
        eprintln!(
            "[graft-exec] note: host uses proprietary NVIDIA drivers, which require glibc and are unsupported in musl sandboxes."
        );
        return false;
    }

    if let Ok(rd) = fs::read_dir("/dev") {
        let mut devs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("nvidia"))
                    .unwrap_or(false)
            })
            .collect();
        devs.sort();
        for dev in devs {
            let dst = dev.display().to_string();
            add_inject(injects, dev, &dst, BindKind::Dev, true);
        }
    }

    let mut any_lib = false;
    for dir in [
        "/run/opengl-driver/lib",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/usr/lib",
    ] {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_nvidia_userspace_lib(&name) {
                continue;
            }
            let before = injects.len();
            add_inject(
                injects,
                entry.path(),
                &format!("{}/{}", NVIDIA_LIB_DST, name),
                BindKind::Ro,
                true,
            );
            any_lib |= injects.len() > before;
        }
    }

    for (src_dir, dst_dir) in [
        (
            "/run/opengl-driver/share/glvnd/egl_vendor.d",
            "/etc/glvnd/egl_vendor.d",
        ),
        ("/usr/share/glvnd/egl_vendor.d", "/etc/glvnd/egl_vendor.d"),
        ("/run/opengl-driver/share/vulkan/icd.d", "/etc/vulkan/icd.d"),
        ("/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"),
        (
            "/run/opengl-driver/share/egl/egl_external_platform.d",
            "/etc/egl/egl_external_platform.d",
        ),
        (
            "/usr/share/egl/egl_external_platform.d",
            "/etc/egl/egl_external_platform.d",
        ),
    ] {
        let Ok(rd) = fs::read_dir(src_dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.to_ascii_lowercase().contains("nvidia") && fname.ends_with(".json") {
                add_inject(
                    injects,
                    entry.path(),
                    &format!("{}/{}", dst_dir, fname),
                    BindKind::Ro,
                    true,
                );
            }
        }
    }
    any_lib
}

/// Writes `content` to `dir/name` only when it differs (temp file + rename, safe across
/// concurrent launches) and returns the path. Scratch files are deterministic per content, so
/// launches reuse them instead of leaking one directory per process.
fn write_scratch_file(dir: &Path, name: &str, content: &str, mode: u32) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    let path = dir.join(name);
    if fs::read_to_string(&path).ok().as_deref() == Some(content) {
        return Ok(path);
    }
    let tmp = dir.join(format!(".{}.{}", name, std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {}: {}", path.display(), e)
    })?;
    Ok(path)
}

/// Extracts absolute `<dir>/...</dir>` font paths from a host fontconfig XML file.
fn parse_fontconfig_dirs(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut rest = text.as_str();
    while let Some(start) = rest.find("<dir>") {
        rest = &rest[start + 5..];
        let Some(end) = rest.find("</dir>") else {
            break;
        };
        let raw = rest[..end].trim();
        rest = &rest[end + 6..];
        if raw.starts_with('/') {
            let p = PathBuf::from(raw);
            if p.is_dir() && !out.contains(&p) {
                out.push(p);
            }
        }
    }
}

/// Host font dirs at `/run/host/fonts/<tag>` plus a fontconfig `local.conf` including them, so
/// sandboxed apps see host fonts (incl. CJK/emoji) on Debian, Arch, and NixOS.
fn add_host_font_injects(injects: &mut Vec<Inject>, scratch_dir: &Path) {
    let mut font_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for (tag, host) in [
        ("sys", "/usr/share/fonts"),
        ("local", "/usr/local/share/fonts"),
        ("nixos", "/run/current-system/sw/share/X11/fonts"),
    ] {
        let p = PathBuf::from(host);
        if p.is_dir() {
            seen.push(p.clone());
            font_dirs.push((tag.to_string(), p));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let user_fonts = PathBuf::from(&home).join(".local/share/fonts");
        if user_fonts.is_dir() && !seen.contains(&user_fonts) {
            seen.push(user_fonts.clone());
            font_dirs.push(("user".to_string(), user_fonts));
        }
    }
    // Discover host fontconfig `<dir>` entries (essential on NixOS where fonts live in /nix/store)
    let mut fc_dirs = Vec::new();
    parse_fontconfig_dirs(Path::new("/etc/fonts/fonts.conf"), &mut fc_dirs);
    if let Ok(rd) = fs::read_dir("/etc/fonts/conf.d") {
        let mut confs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        confs.sort();
        for c in confs {
            if c.extension().and_then(|s| s.to_str()) == Some("conf") {
                parse_fontconfig_dirs(&c, &mut fc_dirs);
            }
        }
    }
    for (i, dir) in fc_dirs.into_iter().enumerate() {
        if !seen.contains(&dir) {
            seen.push(dir.clone());
            font_dirs.push((format!("fc-{}", i), dir));
        }
    }
    if font_dirs.is_empty() {
        return;
    }
    let mut conf = String::from("<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<fontconfig>\n");
    for (tag, host_path) in &font_dirs {
        let dst = format!("/run/host/fonts/{}", tag);
        add_inject(injects, host_path.clone(), &dst, BindKind::Ro, true);
        conf.push_str(&format!("  <dir>{}</dir>\n", dst));
    }
    conf.push_str("</fontconfig>\n");
    if let Ok(local_conf) = write_scratch_file(scratch_dir, "fonts-local.conf", &conf, 0o644) {
        // Bind into `/etc/fonts/conf.d/` directly (Arch CAS rootfs doesn't run post_install
        // to create `51-local.conf`, whereas `/etc/fonts/fonts.conf` always scans `conf.d/*.conf`).
        add_inject(
            injects,
            local_conf,
            "/etc/fonts/conf.d/99-graft-host-fonts.conf",
            BindKind::Ro,
            false,
        );
    }
}

/// Exposes `graft-exec` inside `/run/host/graft-exec/` so a sandboxed terminal with
/// `host_shell = true` can invoke `--host` regardless of whether `graft-exec` was built
/// statically or dynamically against a different host libc.
fn add_host_bridge_injects(
    injects: &mut Vec<Inject>,
    scratch_dir: &Path,
) -> Result<String, String> {
    let self_exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| format!("resolve graft-exec path: {}", e))?;
    add_inject(
        injects,
        self_exe.clone(),
        "/run/host/graft-exec/graft-exec",
        BindKind::Ro,
        false,
    );

    let Some(interp) = elf_interpreter(&self_exe) else {
        return Ok("/run/host/graft-exec/graft-exec".to_string());
    };
    // Dynamic-build fallback: run the host binary with the host's own loader and every shared
    // library directory mapped into this process (covers NixOS split /nix/store lib dirs like
    // glibc + gcc-lib, as well as Debian/Arch/Fedora multiarch dirs).
    let interp_real = fs::canonicalize(&interp).unwrap_or_else(|_| PathBuf::from(&interp));
    add_inject(
        injects,
        interp_real.clone(),
        "/run/host/graft-exec/ld.so",
        BindKind::Ro,
        false,
    );
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = interp_real.parent() {
        candidate_dirs.push(parent.to_path_buf());
    }
    if let Ok(maps) = fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            let Some(path_str) = line.split_whitespace().nth(5) else {
                continue;
            };
            if !path_str.starts_with('/') {
                continue;
            }
            let p = Path::new(path_str);
            let is_so = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".so") || n.contains(".so."));
            if is_so {
                if let Some(parent) = p.parent() {
                    let pb = parent.to_path_buf();
                    if pb.is_dir() && !candidate_dirs.contains(&pb) {
                        candidate_dirs.push(pb);
                    }
                }
            }
        }
    }
    for d in [
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/usr/lib",
    ] {
        let p = fs::canonicalize(d).unwrap_or_else(|_| PathBuf::from(d));
        if p.is_dir() && !candidate_dirs.contains(&p) {
            candidate_dirs.push(p);
        }
    }
    let mut lib_mounts: Vec<String> = Vec::new();
    for (idx, dir) in candidate_dirs.into_iter().enumerate() {
        let dst = format!("/run/host/graft-exec/lib{}", idx);
        add_inject(injects, dir, &dst, BindKind::Ro, true);
        lib_mounts.push(dst);
    }
    let script = format!(
        "#!/bin/sh\nexec /run/host/graft-exec/ld.so --library-path '{}' /run/host/graft-exec/graft-exec \"$@\"\n",
        lib_mounts.join(":")
    );
    let wrapper = write_scratch_file(scratch_dir, "run-graft-exec", &script, 0o755)?;
    add_inject(
        injects,
        wrapper,
        "/run/host/graft-exec/run",
        BindKind::Ro,
        false,
    );
    Ok("/run/host/graft-exec/run".to_string())
}

/// Working directories that must not be bound over the sandbox's own FHS tree (binding the host's
/// `/usr/share/x` over the domain's `/usr/share/x` would mix ABIs again).
fn cwd_is_bindable(cwd: &str) -> bool {
    if cwd == "/" {
        return false;
    }
    ![
        "/usr",
        "/etc",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/nix",
        "/graft",
        "/opt/graft",
    ]
    .iter()
    .any(|sys| is_same_or_under(cwd, sys))
}
/// Computes the final target argv, applying `host_shell_args` ONLY when `host_shell` is opted in
/// AND the caller did not already pass an explicit command flag (`-e`, `--command`, or the
/// adapter's own leading flag).
pub fn splice_host_shell_args(
    host_shell: bool,
    host_shell_args: &[String],
    bridge_bin: &str,
    sandbox_root_host: &str,
    host_shell_bin: &str,
    user_args: &[String],
) -> Vec<String> {
    if !host_shell || host_shell_args.is_empty() {
        return user_args.to_vec();
    }

    // Do not inject shell flags when user invokes a meta/action subcommand (`+version`, `--help`, etc.)
    if let Some(first) = user_args.first() {
        if first.starts_with('+') || matches!(first.as_str(), "-h" | "--help" | "-V" | "--version")
        {
            return user_args.to_vec();
        }
    }

    // Detect if user already passed an explicit command flag (e.g. `-e`, `--command`, or first flag in template)
    let adapter_flag = host_shell_args
        .first()
        .filter(|s| s.starts_with('-'))
        .map(|s| s.split('=').next().unwrap_or(s.as_str()));
    let user_has_override = user_args.iter().any(|a| {
        let head = a.split('=').next().unwrap_or(a.as_str());
        head == "-e" || head == "--command" || adapter_flag.is_some_and(|f| head == f)
    });
    if user_has_override {
        return user_args.to_vec();
    }

    let bridge_tokens = [
        bridge_bin.to_string(),
        "--host".to_string(),
        "--sandbox-root".to_string(),
        sandbox_root_host.to_string(),
        "--".to_string(),
        host_shell_bin.to_string(),
    ];
    let bridge_joined = bridge_tokens.join(" ");

    let mut out = Vec::new();
    for tpl in host_shell_args {
        if tpl == "{}" {
            out.extend(bridge_tokens.iter().cloned());
        } else if tpl.contains("{}") {
            out.push(tpl.replace("{}", &bridge_joined));
        } else {
            out.push(tpl.clone());
        }
    }
    out.extend(user_args.iter().cloned());
    out
}

pub fn build_bwrap_args(
    spec: &NamespaceSpec,
    rootfs: &Path,
    scratch_dir: &Path,
    user_args: &[String],
) -> Result<Vec<OsString>, String> {
    let mut injects: Vec<Inject> = Vec::new();

    // Devices (PID and network namespaces intentionally shared with the host)
    for dev in [
        "/dev/dri",
        "/dev/shm",
        "/dev/snd",
        "/dev/input",
        "/dev/kfd",
        "/dev/video0",
    ] {
        add_inject(&mut injects, dev, dev, BindKind::Dev, true);
    }
    add_inject(&mut injects, "/sys", "/sys", BindKind::Ro, true);
    add_inject(&mut injects, "/tmp", "/tmp", BindKind::Rw, true);

    // X11/Wayland/PipeWire/D-Bus/hostd runtime sockets
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        if !rt.is_empty() {
            add_inject(&mut injects, rt.clone(), &rt, BindKind::Rw, true);
        }
    }
    add_inject(&mut injects, "/run/dbus", "/run/dbus", BindKind::Ro, true);

    // Whitelisted /etc files only (never wholesale /etc!)
    for rel in ETC_WHITELIST {
        let p = format!("/etc/{}", rel);
        add_inject(&mut injects, p.clone(), &p, BindKind::Ro, true);
    }

    add_host_font_injects(&mut injects, scratch_dir);
    let nvidia_libs = add_nvidia_injects(&mut injects, rootfs);

    // User home, working directory, and read-only Graft shim stores (so CLI shims work inside
    // sandboxed editors/IDEs like VS Code while preserving $PATH)
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty() && h != "/");
    if let Some(ref h) = home {
        add_inject(&mut injects, h.clone(), h, BindKind::Rw, true);
        let dot_graft = format!("{}/.graft", h.trim_end_matches('/'));
        add_inject(
            &mut injects,
            dot_graft.clone(),
            &dot_graft,
            BindKind::Ro,
            true,
        );
    }
    for store_dir in [
        "/graft/apps",
        "/graft/bin",
        "/opt/graft/apps",
        "/opt/graft/bin",
    ] {
        add_inject(&mut injects, store_dir, store_dir, BindKind::Ro, true);
    }
    for extra_ro in &spec.extra_ro_binds {
        add_inject(&mut injects, extra_ro.clone(), extra_ro, BindKind::Ro, true);
    }
    for (src, dst, ro, opt) in &spec.extra_binds {
        let kind = if *ro { BindKind::Ro } else { BindKind::Rw };
        add_inject(&mut injects, src.clone(), dst, kind, *opt);
    }

    let mut chdir: Option<String> = None;
    if let Ok(cwd) = std::env::current_dir() {
        let cwd_s = cwd.display().to_string();
        if cwd_is_bindable(&cwd_s) {
            add_inject(&mut injects, cwd.clone(), &cwd_s, BindKind::Rw, true);
            chdir = Some(cwd_s);
        }
    }
    if chdir.is_none() {
        chdir = home.clone();
    }

    // Opt-in host shell bridge for terminals
    let final_user_args = if spec.host_shell {
        let bridge_bin = add_host_bridge_injects(&mut injects, scratch_dir)?;
        let host_shell_bin = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        splice_host_shell_args(
            spec.host_shell,
            &spec.host_shell_args,
            &bridge_bin,
            &rootfs.display().to_string(),
            &host_shell_bin,
            user_args,
        )
    } else {
        user_args.to_vec()
    };

    // Canonical FHS: the domain rootfs mirrored at `/` on bwrap's tmpfs root (zero env injection)
    let mut args: Vec<OsString> = vec![
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
    ];
    let injected: Vec<String> = injects.iter().map(|i| i.dst.clone()).collect();
    mirror_rootfs(rootfs, "", &injected, &mut args);

    // Host binds, parents before children (`/home/u` before `/home/u/project`)
    injects.sort_by(|a, b| a.dst.cmp(&b.dst));
    for inj in &injects {
        let flag = match inj.kind {
            BindKind::Ro => "--ro-bind",
            BindKind::Rw => "--bind",
            BindKind::Dev => "--dev-bind",
        };
        args.push(flag.into());
        args.push(inj.src.as_os_str().to_os_string());
        args.push(inj.dst.clone().into());
    }

    // Clear host ABI/plugin search-path overrides (e.g. NixOS `/nix/store/...` in
    // XDG_DATA_DIRS, GTK_PATH, QT_PLUGIN_PATH, GIO_EXTRA_MODULES) so canonical `/usr`
    // discovery (Vulkan ICDs, GSettings, GTK/Qt/GIO plugins) works without injecting env vars.
    for var in HOST_ABI_ENV_UNSET {
        args.push("--unsetenv".into());
        args.push((*var).into());
    }

    if nvidia_libs {
        // The only variable graft-exec sets, and only for NVIDIA: the vendor JSONs name
        // `libEGL_nvidia.so.0` & co. by soname, and their DT_NEEDED siblings live next to them.
        let ld_path = match std::env::var("LD_LIBRARY_PATH") {
            Ok(existing) if !existing.is_empty() => format!("{}:{}", NVIDIA_LIB_DST, existing),
            _ => NVIDIA_LIB_DST.to_string(),
        };
        args.push("--setenv".into());
        args.push("LD_LIBRARY_PATH".into());
        args.push(ld_path.into());
    }

    if let Some(dir) = chdir {
        args.push("--chdir".into());
        args.push(dir.into());
    }
    args.push("--die-with-parent".into());
    args.push("--".into());
    let target_abs = if spec.target_rel.starts_with('/') {
        spec.target_rel.clone()
    } else {
        format!("/{}", spec.target_rel)
    };
    args.push(target_abs.into());
    for a in final_user_args {
        args.push(a.into());
    }
    Ok(args)
}

/// Per-user scratch directory for deterministic helper files (fontconfig include, bridge wrapper).
fn scratch_dir() -> PathBuf {
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(rt) if !rt.is_empty() => PathBuf::from(rt).join("graft-exec"),
        _ => std::env::temp_dir().join(format!("graft-exec-{}", unsafe { getuid() })),
    }
}

extern "C" {
    fn getuid() -> u32;
}

pub fn run_namespace_spec(spec_path: &Path, user_args: &[String]) -> Result<(), String> {
    let raw = fs::read_to_string(spec_path)
        .map_err(|e| format!("read launch spec {}: {}", spec_path.display(), e))?;
    let spec = parse_namespace_spec(&raw)?;
    let rootfs = resolve_rootfs(&spec.root_candidates)?;
    check_bwrap_userns()?;

    let bwrap_args = build_bwrap_args(&spec, &rootfs, &scratch_dir(), user_args)?;
    let err = Command::new("bwrap").args(&bwrap_args).exec();
    Err(format!("exec bwrap for '{}' failed: {}", spec.argv0, err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_shell_args_splices_both_inline_and_separate_forms_and_respects_user_override() {
        // Ghostty style: `--command={}`
        let out = splice_host_shell_args(
            true,
            &["--command={}".into()],
            "/run/host/graft-exec/run",
            "/graft/apps/abc",
            "/bin/bash",
            &["--title=Dev".into()],
        );
        assert_eq!(
            out,
            vec![
                "--command=/run/host/graft-exec/run --host --sandbox-root /graft/apps/abc -- /bin/bash",
                "--title=Dev"
            ]
        );

        // Meta/action subcommands (`+version`, `--help`) must NOT inject host_shell_args
        let action = splice_host_shell_args(
            true,
            &["--command=exec {}".into()],
            "/run/host/graft-exec/run",
            "/graft/apps/abc",
            "/bin/bash",
            &["+version".into()],
        );
        assert_eq!(action, vec!["+version"]);

        // User already passed `-e` or `--command=...`: must NOT inject
        let overridden = splice_host_shell_args(
            true,
            &["--command={}".into()],
            "/run/host/graft-exec/run",
            "/graft/apps/abc",
            "/bin/bash",
            &["-e".into(), "htop".into()],
        );
        assert_eq!(overridden, vec!["-e", "htop"]);

        // Alacritty style: `["-e", "{}"]`
        let ala = splice_host_shell_args(
            true,
            &["-e".into(), "{}".into()],
            "/run/host/graft-exec/run",
            "/graft/apps/abc",
            "/bin/zsh",
            &[],
        );
        assert_eq!(
            ala,
            vec![
                "-e",
                "/run/host/graft-exec/run",
                "--host",
                "--sandbox-root",
                "/graft/apps/abc",
                "--",
                "/bin/zsh"
            ]
        );
    }

    #[test]
    fn bwrap_args_use_etc_whitelist_and_zero_env_injection() {
        let base = std::env::temp_dir().join(format!("graft-exec-ns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("etc/fonts")).unwrap();
        fs::write(rootfs.join("etc/os-release"), "ID=arch\n").unwrap();
        fs::write(rootfs.join("etc/fonts/fonts.conf"), "<fontconfig/>").unwrap();
        std::os::unix::fs::symlink("usr/lib", rootfs.join("lib")).unwrap();
        let scratch = base.join("scratch");
        let spec = NamespaceSpec {
            argv0: "firefox".into(),
            root_candidates: vec![rootfs.display().to_string()],
            target_rel: "usr/bin/firefox".into(),
            host_shell: false,
            host_shell_args: vec![],
            extra_ro_binds: vec![],
            extra_binds: vec![],
        };
        let args =
            build_bwrap_args(&spec, &rootfs, &scratch, &["https://example.com".into()]).unwrap();
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        let joined = args.join(" ");
        let has = |triple: &[&str]| args.windows(triple.len()).any(|w| w == triple);
        let r = |p: &str| rootfs.join(p).display().to_string();

        // The rootfs is mirrored onto bwrap's tmpfs root, never bound read-only at `/`
        assert!(!has(&["--ro-bind", &r(""), "/"]), "{}", joined);
        assert!(has(&["--ro-bind", &r("usr"), "/usr"]), "{}", joined);
        assert!(has(&["--symlink", "usr/lib", "/lib"]), "{}", joined);
        // `/etc` is split so whitelisted host files can be mounted even if the rootfs lacks them
        assert!(has(&["--dir", "/etc"]), "{}", joined);
        assert!(
            has(&["--ro-bind", &r("etc/os-release"), "/etc/os-release"]),
            "{}",
            joined
        );
        if Path::new("/etc/resolv.conf").exists() {
            assert!(
                has(&["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"]),
                "{}",
                joined
            );
        }
        if Path::new("/dev/dri").exists() {
            assert!(has(&["--dev-bind", "/dev/dri", "/dev/dri"]), "{}", joined);
        }
        assert!(
            !has(&["--ro-bind", "/etc", "/etc"]),
            "must not wholesale bind /etc"
        );
        assert!(
            !joined.contains("--unshare-pid"),
            "must share PID namespace with host"
        );
        if !Path::new("/proc/driver/nvidia/version").exists() {
            assert!(
                !joined.contains("--setenv"),
                "must inject zero env vars: {}",
                joined
            );
        }
        assert!(
            joined.ends_with("-- /usr/bin/firefox https://example.com"),
            "{}",
            joined
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mirror_splits_only_directories_containing_injection_points() {
        let base = std::env::temp_dir().join(format!("graft-exec-mirror-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("etc/ssl/certs")).unwrap();
        fs::create_dir_all(rootfs.join("etc/xdg")).unwrap();
        fs::create_dir_all(rootfs.join("usr/share")).unwrap();
        fs::write(rootfs.join("etc/ssl/openssl.cnf"), "").unwrap();
        let mut args = Vec::new();
        mirror_rootfs(
            &rootfs,
            "",
            &[
                "/etc/ssl/certs/ca-certificates.crt".to_string(),
                "/home/u".to_string(),
            ],
            &mut args,
        );
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        let r = |p: &str| rootfs.join(p).display().to_string();
        let expected: Vec<String> = [
            "--dir",
            "/etc",
            "--dir",
            "/etc/ssl",
            "--dir",
            "/etc/ssl/certs",
            "--ro-bind",
            &r("etc/ssl/openssl.cnf"),
            "/etc/ssl/openssl.cnf",
            "--ro-bind",
            &r("etc/xdg"),
            "/etc/xdg",
            "--ro-bind",
            &r("usr"),
            "/usr",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(args, expected);
        let _ = fs::remove_dir_all(&base);
    }
}
