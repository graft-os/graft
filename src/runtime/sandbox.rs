//! Canonical-FHS `sandbox(...)` runtime helpers shared by `graft` and `graft-os`:
//! - Closure augmentation (domain Mesa/Vulkan + IME frontends)
//! - Prefix-independent hardlink-merged derived CAS activation root (unlink-before-write)
//! - Namespace `LaunchSpec` + shim installation
//! - `.desktop`, icon, and D-Bus `.service` export with `Exec=` rewriting
//! - `graft-hostd` systemd user socket/service, XDG autostart, and AppArmor/sysctl provisioning

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::lang::eval::{EnvSpec, PkgRef, SandboxOptions};
use crate::registry::RegistryIndex;

use super::launch::{render_sh_shim, LaunchMode, LaunchSpec};
use super::resolve_symlink_inside_rootfs;

pub const SANDBOX_ACTIVATION_VERSION: &str = "v1";

/// Computes the prefix-independent derived CAS hash for an activated sandbox rootfs.
pub fn activated_env_hash(env_hash: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"graft-sandbox-activated\n");
    h.update(SANDBOX_ACTIVATION_VERSION.as_bytes());
    h.update(b"\n");
    h.update(env_hash.as_bytes());
    hex::encode(h.finalize())
}

/// Infers the effective desktop input method (`"fcitx5"` or `"ibus"`) from an explicit
/// `input_method` declaration or session environment variables (`GTK_IM_MODULE` / `QT_IM_MODULE`).
pub fn effective_input_method<'a>(
    explicit: Option<&'a str>,
    vars: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    if let Some(im) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(im);
    }
    for key in ["GTK_IM_MODULE", "QT_IM_MODULE", "INPUT_METHOD"] {
        if let Some(val) = vars.get(key) {
            let lower = val.to_ascii_lowercase();
            if lower.contains("fcitx") {
                return Some("fcitx5");
            }
            if lower.contains("ibus") {
                return Some("ibus");
            }
        }
    }
    None
}

/// Lock `variant` of a `sandbox(...)` closure: everything besides its roots that changes which
/// packages `augment_sandbox_env` adds.
pub fn sandbox_lock_variant(
    opts: &SandboxOptions,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
) -> String {
    format!(
        "sandbox/{}:gpu={}:im={}",
        SANDBOX_ACTIVATION_VERSION,
        u8::from(opts.gpu),
        effective_input_method(input_method, vars).unwrap_or("none")
    )
}

/// The lock `variant` an app's locked environment must carry to be replayed.
pub fn expected_lock_variant(
    app: &crate::lang::eval::AppSpec,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
) -> Option<String> {
    app.sandbox_options()
        .map(|o| sandbox_lock_variant(o, input_method, vars))
}

/// Returns domain-specific extra packages to augment a `sandbox(...)` closure with
/// (Mesa/Vulkan drivers when `opts.gpu = true`, and IM frontends when `input_method` is set).
pub fn sandbox_extra_packages(
    provider: &str,
    opts: &SandboxOptions,
    input_method: Option<&str>,
) -> Vec<&'static str> {
    let mut extra = Vec::new();
    if opts.gpu {
        match provider {
            "arch" | "cachyos" => {
                extra.extend(["mesa", "vulkan-radeon", "vulkan-intel", "vulkan-icd-loader"]);
            }
            "debian" | "ubuntu" => {
                extra.extend([
                    "libgl1-mesa-dri",
                    "libegl-mesa0",
                    "libglx-mesa0",
                    "mesa-vulkan-drivers",
                    "libvulkan1",
                ]);
            }
            "alpine" => {
                extra.extend([
                    "mesa-dri-gallium",
                    "mesa-vulkan-ati",
                    "mesa-vulkan-intel",
                    "vulkan-loader",
                ]);
            }
            "fedora" => {
                extra.extend(["mesa-dri-drivers", "mesa-vulkan-drivers", "vulkan-loader"]);
            }
            "opensuse" => {
                extra.extend([
                    "Mesa-dri",
                    "libvulkan_radeon",
                    "libvulkan_intel",
                    "libvulkan1",
                ]);
            }
            "void" => {
                extra.extend([
                    "mesa-dri",
                    "mesa-vulkan-radeon",
                    "mesa-vulkan-intel",
                    "vulkan-loader",
                ]);
            }
            _ => {}
        }
    }
    if let Some(im) = input_method {
        let lower = im.to_ascii_lowercase();
        if lower.contains("fcitx") {
            match provider {
                "arch" | "cachyos" => extra.extend(["fcitx5-gtk", "fcitx5-qt"]),
                "debian" | "ubuntu" => extra.extend([
                    "fcitx5-frontend-gtk3",
                    "fcitx5-frontend-gtk4",
                    "fcitx5-frontend-qt5",
                ]),
                "fedora" => extra.extend(["fcitx5-gtk", "fcitx5-qt"]),
                "opensuse" => {
                    extra.extend(["fcitx5-gtk3", "fcitx5-gtk4", "fcitx5-qt5", "fcitx5-qt6"])
                }
                "void" => extra.extend(["fcitx5-gtk", "fcitx5-gtk+3", "fcitx5-qt"]),
                _ => {}
            }
        } else if lower.contains("ibus") {
            match provider {
                "arch" | "cachyos" => extra.push("ibus"),
                "debian" | "ubuntu" => extra.extend(["ibus-gtk3", "ibus-gtk4"]),
                "fedora" => extra.extend(["ibus-gtk3", "ibus-gtk4"]),
                "opensuse" => extra.extend(["ibus-gtk3", "ibus-gtk4"]),
                "void" => extra.extend(["ibus-gtk+3", "ibus-gtk4"]),
                _ => {}
            }
        }
    }
    extra
}

/// Returns an augmented `EnvSpec` for a `sandbox(...)` app, appending packages from
/// [`sandbox_extra_packages`] that exist in `index` (directly or via `provides`), and warning
/// whenever a requested extra package is missing from `index`.
pub fn augment_sandbox_env(
    env: &EnvSpec,
    opts: &SandboxOptions,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
    index: &RegistryIndex,
) -> EnvSpec {
    let (out, missing) = augment_sandbox_env_with_report(env, opts, input_method, vars, index);
    if !missing.is_empty() {
        eprintln!(
            "  [warn] sandbox extra package(s) not found in {} index (skipped): {}",
            env.domain,
            missing.join(", ")
        );
    }
    out
}

/// Like [`augment_sandbox_env`], returning `(augmented_env, missing_package_names)` without
/// printing directly so callers and tests can inspect skipped extra packages.
pub fn augment_sandbox_env_with_report(
    env: &EnvSpec,
    opts: &SandboxOptions,
    input_method: Option<&str>,
    vars: &BTreeMap<String, String>,
    index: &RegistryIndex,
) -> (EnvSpec, Vec<&'static str>) {
    let mut out = env.clone();
    let mut missing = Vec::new();
    let im = effective_input_method(input_method, vars);
    for pkg_name in sandbox_extra_packages(&env.domain.provider, opts, im) {
        if out.packages.iter().any(|p| p.name == pkg_name) {
            continue;
        }
        if index.packages.contains_key(pkg_name) || index.provides_map.contains_key(pkg_name) {
            out.packages.push(PkgRef {
                domain: env.domain.clone(),
                name: pkg_name.to_string(),
                version_req: None,
                archive: None,
            });
        } else {
            missing.push(pkg_name);
        }
    }
    (out, missing)
}

/// Hardlinks `src` tree into `dst` (recreating directories and symlinks; hardlinking regular
/// files so CAS disk usage stays near zero).
fn hardlink_tree(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))?;
    for entry in rd.flatten() {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let Ok(meta) = sp.symlink_metadata() else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target =
                fs::read_link(&sp).map_err(|e| format!("read_link {}: {}", sp.display(), e))?;
            if dp.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dp);
            }
            std::os::unix::fs::symlink(&target, &dp)
                .map_err(|e| format!("symlink {}: {}", dp.display(), e))?;
        } else if ft.is_dir() {
            hardlink_tree(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(0o755));
        } else if ft.is_file() {
            if dp.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dp);
            }
            if fs::hard_link(&sp, &dp).is_err() {
                fs::copy(&sp, &dp)
                    .map_err(|e| format!("copy {} -> {}: {}", sp.display(), dp.display(), e))?;
            }
        }
    }
    Ok(())
}

/// Unlinks any pre-existing hardlinked cache file before activation triggers run, ensuring
/// trigger tools write brand-new inodes instead of mutating files shared across CAS envs!
fn unlink_mutable_caches_before_activation(rootfs: &Path) {
    let exact_caches = [
        "usr/share/glib-2.0/schemas/gschemas.compiled",
        "usr/share/mime/mime.cache",
        "usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "usr/lib64/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "usr/lib/aarch64-linux-gnu/gdk-pixbuf-2.0/2.10.0/loaders.cache",
        "usr/lib/gio/modules/giomodule.cache",
        "usr/lib64/gio/modules/giomodule.cache",
        "usr/lib/x86_64-linux-gnu/gio/modules/giomodule.cache",
        "usr/lib/aarch64-linux-gnu/gio/modules/giomodule.cache",
        "usr/lib/gtk-3.0/3.0.0/immodules.cache",
        "usr/lib64/gtk-3.0/3.0.0/immodules.cache",
        "usr/lib/x86_64-linux-gnu/gtk-3.0/3.0.0/immodules.cache",
        "usr/lib/aarch64-linux-gnu/gtk-3.0/3.0.0/immodules.cache",
    ];
    for rel in exact_caches {
        let p = rootfs.join(rel);
        if p.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&p);
        }
    }
    // Unlink per-theme icon caches
    if let Ok(rd) = fs::read_dir(rootfs.join("usr/share/icons")) {
        for entry in rd.flatten() {
            let cache = entry.path().join("icon-theme.cache");
            if cache.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&cache);
            }
        }
    }
    // Clear any pre-existing fontconfig cache files
    let fc_dir = rootfs.join("var/cache/fontconfig");
    if fc_dir.is_dir() {
        let _ = fs::remove_dir_all(&fc_dir);
        let _ = fs::create_dir_all(&fc_dir);
    }
}

/// Runs the domain's own activation triggers inside canonical `/` (`bwrap --bind <rootfs> /`)
/// so generated caches contain canonical `/usr/...` paths and stay prefix-independent.
fn run_canonical_activation_triggers(rootfs: &Path) -> Result<(), String> {
    let bwrap_ok = Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !bwrap_ok {
        // Committing the root anyway would cache it under its final hash without caches forever.
        return Err(
            "activating a sandbox(...) rootfs runs its domain triggers (glib-compile-schemas, \
             gdk-pixbuf-query-loaders, fc-cache, ...) inside `bwrap`, which is unavailable here \
             (install bubblewrap / enable unprivileged user namespaces)"
                .to_string(),
        );
    }

    let run_in_root = |prog: &str, args: &[&str]| {
        if !rootfs.join(prog.trim_start_matches('/')).exists() {
            return;
        }
        let mut cmd = Command::new("bwrap");
        cmd.arg("--bind")
            .arg(rootfs)
            .arg("/")
            .arg("--dev")
            .arg("/dev")
            .arg("--proc")
            .arg("/proc")
            .arg("--tmpfs")
            .arg("/tmp")
            .arg("--clearenv")
            .arg("--setenv")
            .arg("PATH")
            .arg("/usr/bin:/bin")
            .arg("--")
            .arg(prog)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match cmd.output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "  [warn] sandbox activation trigger {} failed: {}",
                prog,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("  [warn] sandbox activation trigger {} failed: {}", prog, e),
        }
    };

    // 1. GSettings schemas
    if rootfs.join("usr/share/glib-2.0/schemas").is_dir() {
        run_in_root(
            "/usr/bin/glib-compile-schemas",
            &["/usr/share/glib-2.0/schemas"],
        );
    }

    // 2. GDK-Pixbuf loaders.cache
    for prog in [
        "/usr/bin/gdk-pixbuf-query-loaders",
        "/usr/bin/gdk-pixbuf-query-loaders-64",
        "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders",
        "/usr/lib/aarch64-linux-gnu/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders",
        "/usr/lib64/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders",
        "/usr/lib/gdk-pixbuf-2.0/gdk-pixbuf-query-loaders",
    ] {
        if rootfs.join(prog.trim_start_matches('/')).exists() {
            run_in_root(prog, &["--update-cache"]);
            break;
        }
    }

    // 3. GIO modules cache
    for mod_dir in [
        "/usr/lib/x86_64-linux-gnu/gio/modules",
        "/usr/lib/aarch64-linux-gnu/gio/modules",
        "/usr/lib64/gio/modules",
        "/usr/lib/gio/modules",
    ] {
        if rootfs.join(mod_dir.trim_start_matches('/')).is_dir() {
            for prog in [
                "/usr/bin/gio-querymodules",
                "/usr/lib/x86_64-linux-gnu/glib-2.0/gio-querymodules",
                "/usr/lib/aarch64-linux-gnu/glib-2.0/gio-querymodules",
            ] {
                if rootfs.join(prog.trim_start_matches('/')).exists() {
                    run_in_root(prog, &[mod_dir]);
                    break;
                }
            }
        }
    }

    // 4. GTK3 immodules cache (for fcitx5/ibus)
    for prog in [
        "/usr/bin/gtk-query-immodules-3.0",
        "/usr/lib/x86_64-linux-gnu/libgtk-3-0/gtk-query-immodules-3.0",
        "/usr/lib/x86_64-linux-gnu/libgtk-3-0t64/gtk-query-immodules-3.0",
    ] {
        if rootfs.join(prog.trim_start_matches('/')).exists() {
            run_in_root(prog, &["--update-cache"]);
            break;
        }
    }

    // 5. MIME database
    if rootfs.join("usr/share/mime/packages").is_dir() {
        run_in_root("/usr/bin/update-mime-database", &["/usr/share/mime"]);
    }

    // 6. Fontconfig cache
    let _ = fs::create_dir_all(rootfs.join("var/cache/fontconfig"));
    run_in_root("/usr/bin/fc-cache", &["-f"]);
    Ok(())
}

/// Materializes a prefix-independent, hardlink-merged derived CAS activation rootfs at
/// `<store_root>/envs/<activated_hash>/rootfs`. Never mutates files in `base_rootfs`.
pub fn materialize_activated_sandbox_rootfs(
    store_root: &Path,
    base_env_hash: &str,
    base_rootfs: &Path,
) -> Result<(String, PathBuf), String> {
    let act_hash = activated_env_hash(base_env_hash);
    let act_env_dir = store_root.join("envs").join(&act_hash);
    let act_rootfs = act_env_dir.join("rootfs");
    if act_rootfs.is_dir() {
        return Ok((act_hash, act_rootfs));
    }

    let envs_dir = store_root.join("envs");
    fs::create_dir_all(&envs_dir).map_err(|e| format!("mkdir envs: {}", e))?;
    let tmp_dir = envs_dir.join(format!(
        ".tmp-act-{}-{}",
        &act_hash[..12],
        std::process::id()
    ));
    let tmp_rootfs = tmp_dir.join("rootfs");
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    hardlink_tree(base_rootfs, &tmp_rootfs)?;
    unlink_mutable_caches_before_activation(&tmp_rootfs);
    if let Err(e) = run_canonical_activation_triggers(&tmp_rootfs) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(e);
    }

    match fs::rename(&tmp_dir, &act_env_dir) {
        Ok(()) => Ok((act_hash, act_rootfs)),
        Err(_) if act_rootfs.is_dir() => {
            let _ = fs::remove_dir_all(&tmp_dir);
            Ok((act_hash, act_rootfs))
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            Err(format!("commit activated sandbox rootfs: {}", e))
        }
    }
}

/// Writes `LaunchSpec` JSON files into `spec_dir` and executable shims into `shim_dir` for a
/// `sandbox(...)` app. Returns sorted exposed binary names.
#[allow(clippy::too_many_arguments)]
pub fn write_sandbox_shims(
    shim_dir: &Path,
    spec_dir_host: &Path,
    spec_dir_runtime: &str,
    rootfs: &Path,
    root_candidates: &[String],
    exec_candidates: &[String],
    allow_bins: Option<&[String]>,
    opts: &SandboxOptions,
    extra_ro_binds: &[String],
) -> Result<Vec<String>, String> {
    fs::create_dir_all(shim_dir).map_err(|e| format!("mkdir {}: {}", shim_dir.display(), e))?;
    fs::create_dir_all(spec_dir_host)
        .map_err(|e| format!("mkdir {}: {}", spec_dir_host.display(), e))?;

    let mut seen = BTreeSet::new();
    let mut exposed = Vec::new();

    for bin_sub in ["usr/bin", "bin"] {
        let dir = rootfs.join(bin_sub);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            if seen.contains(&name) {
                continue;
            }
            if let Some(allow) = allow_bins {
                if !allow.iter().any(|a| a == &name) {
                    continue;
                }
            } else if matches!(name.as_str(), "sh" | "ash" | "busybox" | "ldd") {
                continue;
            }

            let real = resolve_symlink_inside_rootfs(rootfs, &entry.path());
            let Ok(meta) = real.symlink_metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let target_rel = format!("{}/{}", bin_sub, name);
            let spec_file_host = spec_dir_host.join(format!("{}.json", name));
            let spec_file_runtime =
                format!("{}/{}.json", spec_dir_runtime.trim_end_matches('/'), name);

            let spec = LaunchSpec {
                argv0: name.clone(),
                root_candidates: root_candidates.to_vec(),
                mode: LaunchMode::Namespace {
                    target_rel,
                    exec_candidates: exec_candidates.to_vec(),
                    spec_path: Some(spec_file_runtime),
                    host_shell: opts.host_shell,
                    host_shell_args: opts.host_shell_args.clone(),
                    extra_ro_binds: extra_ro_binds.to_vec(),
                },
                env_defaults: Vec::new(),
                binds: Vec::new(),
            };

            let json_text = serde_json::to_string_pretty(&spec)
                .map_err(|e| format!("serialize launch spec {}: {}", name, e))?;
            fs::write(&spec_file_host, json_text + "\n")
                .map_err(|e| format!("write spec {}: {}", spec_file_host.display(), e))?;

            let script = render_sh_shim(&spec);
            let shim_path = shim_dir.join(&name);
            if shim_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&shim_path);
            }
            fs::write(&shim_path, script)
                .map_err(|e| format!("write sandbox shim {}: {}", name, e))?;
            let _ = fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755));

            seen.insert(name.clone());
            exposed.push(name);
        }
    }

    exposed.sort();
    Ok(exposed)
}

/// Rewrites `Exec=` and `TryExec=` lines in `.desktop` and D-Bus `.service` files to point at
/// `<shim_prefix>/<bin>` whenever the referenced binary is in `exposed_bins`.
pub fn rewrite_export_exec_lines(
    content: &str,
    shim_prefix: &str,
    exposed_bins: &[String],
) -> String {
    rewrite_exec_lines(content, shim_prefix, exposed_bins).0
}

/// Like `rewrite_export_exec_lines`, also reporting whether any `Exec=` line was rewritten.
fn rewrite_exec_lines(content: &str, shim_prefix: &str, exposed_bins: &[String]) -> (String, bool) {
    let prefix = shim_prefix.trim_end_matches('/');
    let mut any_exec = false;
    let mut out = String::with_capacity(content.len() + 64);
    for line in content.lines() {
        let rewritten = ["Exec=", "TryExec="].iter().find_map(|key| {
            let val = line.strip_prefix(key)?;
            let mut parts = val.splitn(2, char::is_whitespace);
            let cmd = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("");
            let bin = cmd.trim_matches('"').rsplit('/').next().unwrap_or(cmd);
            if exposed_bins.iter().any(|b| b == bin) {
                if *key == "Exec=" {
                    any_exec = true;
                }
                if rest.is_empty() {
                    Some(format!("{}{}/{}", key, prefix, bin))
                } else {
                    Some(format!("{}{}/{} {}", key, prefix, bin, rest))
                }
            } else {
                None
            }
        });
        match rewritten {
            Some(r) => out.push_str(&r),
            None => out.push_str(line),
        }
        out.push('\n');
    }
    (out, any_exec)
}

/// Exports `.desktop` files, app icons, and D-Bus `.service` activation files from a sandbox
/// rootfs into `share_dst` (e.g. `<os_rootfs>/usr/local/share` or a home generation's `share`),
/// rewriting `Exec=` / `TryExec=` to `<shim_prefix>/<bin>`.
///
/// Only entries whose `Exec=` launches an exposed binary are exported: the closure also carries
/// `.desktop`/`.service` files of its dependencies (e.g. `ca.desrt.dconf.service`,
/// `org.fcitx.Fcitx5.desktop`) whose `Exec=` paths do not exist on the host and would shadow or
/// break the host's own services. Icons come from the `hicolor` theme and `pixmaps` only (whole
/// themes such as Adwaita stay inside the sandbox) and never overwrite existing files.
pub fn export_sandbox_assets(
    share_dst: &Path,
    sandbox_rootfs: &Path,
    shim_prefix: &str,
    exposed_bins: &[String],
) -> Result<(), String> {
    if exposed_bins.is_empty() {
        return Ok(());
    }
    for (src_sub, dst_sub, ext) in [
        ("usr/share/applications", "applications", "desktop"),
        ("usr/share/dbus-1/services", "dbus-1/services", "service"),
    ] {
        let Ok(rd) = fs::read_dir(sandbox_rootfs.join(src_sub)) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some(ext) {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            let (rewritten, launches_exposed) = rewrite_exec_lines(&raw, shim_prefix, exposed_bins);
            if !launches_exposed {
                continue;
            }
            let dst_dir = share_dst.join(dst_sub);
            fs::create_dir_all(&dst_dir)
                .map_err(|e| format!("mkdir {}: {}", dst_dir.display(), e))?;
            fs::write(dst_dir.join(entry.file_name()), rewritten)
                .map_err(|e| format!("export {}: {}", entry.file_name().to_string_lossy(), e))?;
        }
    }
    for sub in ["icons/hicolor", "pixmaps"] {
        let src = sandbox_rootfs.join("usr/share").join(sub);
        if src.is_dir() {
            copy_dir_merge_no_clobber(&src, &share_dst.join(sub))?;
        }
    }
    Ok(())
}

fn copy_dir_merge_no_clobber(src: &Path, dst: &Path) -> Result<(), String> {
    let Ok(rd) = fs::read_dir(src) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let Ok(meta) = sp.symlink_metadata() else {
            continue;
        };
        // `icon-theme.cache` / `index.theme` describe the *sandbox's* theme state, not the host's.
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "icon-theme.cache" || name == "index.theme" {
            continue;
        }
        if meta.file_type().is_dir() {
            copy_dir_merge_no_clobber(&sp, &dp)?;
        } else if dp.symlink_metadata().is_err() {
            fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
            if meta.file_type().is_symlink() {
                if let Ok(t) = fs::read_link(&sp) {
                    let _ = std::os::unix::fs::symlink(t, &dp);
                }
            } else if meta.file_type().is_file() {
                fs::copy(&sp, &dp).map_err(|e| format!("copy {}: {}", sp.display(), e))?;
            }
        }
    }
    Ok(())
}

/// Installs `graft-exec` at `dst` atomically (temp file + rename): `dst` may be the binary of a
/// running `graft-hostd`, and writing into an executing file fails with `ETXTBSY`.
pub fn install_exec_binary(src: &Path, dst: &Path) -> Result<(), String> {
    if fs::canonicalize(src)
        .ok()
        .is_some_and(|s| fs::canonicalize(dst).ok() == Some(s))
    {
        return Ok(());
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    let tmp = parent.join(format!(".graft-exec.tmp-{}", std::process::id()));
    fs::copy(src, &tmp).map_err(|e| format!("copy graft-exec to {}: {}", tmp.display(), e))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("install graft-exec to {}: {}", dst.display(), e)
    })
}

/// Locates the `graft-exec` binary (explicit override, next to current binary, workspace target
/// dir, `~/.graft/bin`, `/graft/bin`, `/opt/graft/bin`, or `$PATH`).
pub fn find_graft_exec_binary(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("graft-exec");
            if sibling.is_file() {
                return Some(sibling);
            }
            // During `cargo test` (`target/debug/deps/<bin>`), look one level up in `target/debug`
            if let Some(parent) = dir.parent() {
                let up = parent.join("graft-exec");
                if up.is_file() {
                    return Some(up);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".graft/bin/graft-exec");
        if p.is_file() {
            return Some(p);
        }
    }
    for fixed in ["/graft/bin/graft-exec", "/opt/graft/bin/graft-exec"] {
        let p = PathBuf::from(fixed);
        if p.is_file() {
            return Some(p);
        }
    }
    let from_path = super::find_host_binary("graft-exec");
    if from_path.is_file() {
        return Some(from_path);
    }
    None
}

pub fn render_hostd_systemd_socket() -> &'static str {
    "[Unit]\n\
     Description=Graft host-shell PTY bridge socket\n\
     \n\
     [Socket]\n\
     ListenStream=%t/graft-hostd.sock\n\
     SocketMode=0600\n\
     \n\
     [Install]\n\
     WantedBy=sockets.target\n"
}

pub fn render_hostd_systemd_service(exec_bin_path: &str) -> String {
    format!(
        "[Unit]\n\
         Description=Graft host-shell PTY bridge daemon\n\
         Requires=graft-hostd.socket\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={} --hostd\n\
         Restart=on-failure\n",
        exec_bin_path
    )
}

pub fn render_hostd_xdg_autostart(exec_bin_path: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Graft Host-Shell Bridge\n\
         Exec={} --hostd\n\
         X-GNOME-Autostart-enabled=true\n\
         NoDisplay=true\n",
        exec_bin_path
    )
}

pub fn render_bwrap_apparmor_profile() -> &'static str {
    "abi <abi/4.0>,\n\
     include <tunables/global>\n\
     \n\
     profile graft-bwrap /usr/bin/bwrap flags=(unconfined) {\n\
       userns,\n\
     }\n"
}

pub fn render_userns_sysctl() -> &'static str {
    "# Enabled declaratively by GraftOS for `sandbox(...)` apps\n\
     kernel.unprivileged_userns_clone = 1\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn activated_rootfs_unlinks_caches_without_mutating_base_cas() {
        let base = std::env::temp_dir().join(format!("graft-act-cas-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let store_root = base.join("store");
        let base_rootfs = store_root.join("envs/deadbeef1234/rootfs");
        fs::create_dir_all(base_rootfs.join("usr/share/glib-2.0/schemas")).unwrap();
        fs::create_dir_all(base_rootfs.join("usr/bin")).unwrap();
        let orig_cache = base_rootfs.join("usr/share/glib-2.0/schemas/gschemas.compiled");
        fs::write(&orig_cache, b"ORIGINAL-CAS-BYTES").unwrap();
        let orig_bin = base_rootfs.join("usr/bin/app");
        fs::write(&orig_bin, b"BIN").unwrap();
        let orig_bin_ino = fs::metadata(&orig_bin).unwrap().ino();

        let bwrap_ok = Command::new("bwrap")
            .args(["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let res = materialize_activated_sandbox_rootfs(&store_root, "deadbeef1234", &base_rootfs);
        if !bwrap_ok {
            // Without bwrap the activation must fail instead of caching a trigger-less root.
            assert!(res.is_err());
            assert!(!store_root
                .join("envs")
                .join(activated_env_hash("deadbeef1234"))
                .exists());
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let (act_hash, act_rootfs) = res.unwrap();
        assert_ne!(act_hash, "deadbeef1234");
        assert!(act_rootfs.is_dir());

        // Regular binaries stay hardlinked (zero extra disk cost)
        assert_eq!(
            fs::metadata(act_rootfs.join("usr/bin/app")).unwrap().ino(),
            orig_bin_ino
        );
        // Pre-existing cache was unlinked before activation so original CAS file is untouched!
        assert_eq!(fs::read(&orig_cache).unwrap(), b"ORIGINAL-CAS-BYTES");
        assert!(
            !act_rootfs
                .join("usr/share/glib-2.0/schemas/gschemas.compiled")
                .exists(),
            "stale hardlinked cache must be unlinked before triggers run"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn exports_rewrite_desktop_and_dbus_service_exec_lines() {
        let base = std::env::temp_dir().join(format!("graft-export-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/share/applications")).unwrap();
        fs::create_dir_all(rootfs.join("usr/share/dbus-1/services")).unwrap();
        fs::write(
            rootfs.join("usr/share/applications/com.mitchellh.ghostty.desktop"),
            "[Desktop Entry]\nName=Ghostty\nExec=/usr/bin/ghostty --gtk-single-instance=true\nTryExec=ghostty\n",
        )
        .unwrap();
        fs::write(
            rootfs.join("usr/share/dbus-1/services/com.mitchellh.ghostty.service"),
            "[D-BUS Service]\nName=com.mitchellh.ghostty\nExec=/usr/bin/ghostty --gapplication-service\n",
        )
        .unwrap();

        // Dependency-owned entries from the closure must not be exported (they would shadow the
        // host's own dconf service / fcitx5 launcher with paths that do not exist on the host).
        fs::write(
            rootfs.join("usr/share/dbus-1/services/ca.desrt.dconf.service"),
            "[D-BUS Service]\nName=ca.desrt.dconf\nExec=/usr/lib/dconf-service\n",
        )
        .unwrap();
        fs::write(
            rootfs.join("usr/share/applications/org.fcitx.Fcitx5.desktop"),
            "[Desktop Entry]\nName=Fcitx 5\nExec=fcitx5\n",
        )
        .unwrap();
        fs::create_dir_all(rootfs.join("usr/share/icons/hicolor/48x48/apps")).unwrap();
        fs::create_dir_all(rootfs.join("usr/share/icons/Adwaita/48x48")).unwrap();
        fs::write(
            rootfs.join("usr/share/icons/hicolor/48x48/apps/ghostty.png"),
            b"PNG",
        )
        .unwrap();
        fs::write(
            rootfs.join("usr/share/icons/hicolor/index.theme"),
            b"[Icon Theme]",
        )
        .unwrap();
        fs::write(
            rootfs.join("usr/share/icons/Adwaita/index.theme"),
            b"[Icon Theme]",
        )
        .unwrap();

        let share_dst = base.join("share");
        export_sandbox_assets(&share_dst, &rootfs, "/usr/local/bin", &["ghostty".into()]).unwrap();
        assert!(!share_dst
            .join("dbus-1/services/ca.desrt.dconf.service")
            .exists());
        assert!(!share_dst
            .join("applications/org.fcitx.Fcitx5.desktop")
            .exists());
        assert!(share_dst
            .join("icons/hicolor/48x48/apps/ghostty.png")
            .is_file());
        assert!(!share_dst.join("icons/hicolor/index.theme").exists());
        assert!(!share_dst.join("icons/Adwaita").exists());

        let desktop =
            fs::read_to_string(share_dst.join("applications/com.mitchellh.ghostty.desktop"))
                .unwrap();
        assert!(
            desktop.contains("Exec=/usr/local/bin/ghostty --gtk-single-instance=true\n"),
            "{}",
            desktop
        );
        assert!(
            desktop.contains("TryExec=/usr/local/bin/ghostty\n"),
            "{}",
            desktop
        );

        let dbus =
            fs::read_to_string(share_dst.join("dbus-1/services/com.mitchellh.ghostty.service"))
                .unwrap();
        assert!(
            dbus.contains("Exec=/usr/local/bin/ghostty --gapplication-service\n"),
            "{}",
            dbus
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sandbox_extra_packages_covers_gpu_and_fcitx5() {
        let opts = SandboxOptions::default();
        let arch_pkgs = sandbox_extra_packages("arch", &opts, Some("fcitx5"));
        assert!(arch_pkgs.contains(&"mesa"));
        assert!(arch_pkgs.contains(&"vulkan-radeon"));
        assert!(arch_pkgs.contains(&"fcitx5-gtk"));
        assert!(arch_pkgs.contains(&"fcitx5-qt"));

        let no_gpu = SandboxOptions {
            gpu: false,
            host_shell: false,
            host_shell_args: vec![],
        };
        let deb_pkgs = sandbox_extra_packages("debian", &no_gpu, Some("fcitx5"));
        assert!(!deb_pkgs.contains(&"libgl1-mesa-dri"));
        assert!(deb_pkgs.contains(&"fcitx5-frontend-gtk4"));

        // Names checked against the live openSUSE Tumbleweed and Void `current` indices: a
        // misspelled name is reported in `missing` instead of disappearing silently.
        let suse = sandbox_extra_packages("opensuse", &no_gpu, Some("fcitx5"));
        assert!(suse.contains(&"fcitx5-qt5") && suse.contains(&"fcitx5-qt6"));
        assert!(!suse.contains(&"fcitx5-qt"));
        let void_ibus = sandbox_extra_packages("void", &no_gpu, Some("ibus"));
        assert!(void_ibus.contains(&"ibus-gtk+3"));
        assert!(!void_ibus.contains(&"ibus-gtk3"));
    }

    #[test]
    fn augment_sandbox_env_verifies_every_provider_against_index_and_reports_missing() {
        use crate::lang::types::AbiDomain;
        use crate::registry::PackageMeta;

        let mk_meta = |name: &str, provides: Vec<String>| PackageMeta {
            name: name.into(),
            version: "1.0".into(),
            arch: "x86_64".into(),
            description: String::new(),
            license: String::new(),
            size: 0,
            installed_size: 0,
            upstream_checksum: String::new(),
            download_url: format!("https://example.invalid/{}.pkg", name),
            depends: Vec::new(),
            recommends: Vec::new(),
            provides,
            provider_priority: 0,
            conflicts: Vec::new(),
            essential: false,
            source: None,
            source_version: None,
            alternatives: BTreeMap::new(),
        };

        let fixtures: &[(&str, &str, &[&str])] = &[
            (
                "arch",
                "latest",
                &[
                    "mesa",
                    "vulkan-radeon",
                    "vulkan-intel",
                    "vulkan-icd-loader",
                    "fcitx5-gtk",
                    "fcitx5-qt",
                    "ibus",
                ],
            ),
            (
                "cachyos",
                "v3",
                &[
                    "mesa",
                    "vulkan-radeon",
                    "vulkan-intel",
                    "vulkan-icd-loader",
                    "fcitx5-gtk",
                    "fcitx5-qt",
                    "ibus",
                ],
            ),
            (
                "debian",
                "trixie",
                &[
                    "libgl1-mesa-dri",
                    "libegl-mesa0",
                    "libglx-mesa0",
                    "mesa-vulkan-drivers",
                    "libvulkan1",
                    "fcitx5-frontend-gtk3",
                    "fcitx5-frontend-gtk4",
                    "fcitx5-frontend-qt5",
                    "ibus-gtk3",
                    "ibus-gtk4",
                ],
            ),
            (
                "ubuntu",
                "noble",
                &[
                    "libgl1-mesa-dri",
                    "libegl-mesa0",
                    "libglx-mesa0",
                    "mesa-vulkan-drivers",
                    "libvulkan1",
                    "fcitx5-frontend-gtk3",
                    "fcitx5-frontend-gtk4",
                    "fcitx5-frontend-qt5",
                    "ibus-gtk3",
                    "ibus-gtk4",
                ],
            ),
            (
                "alpine",
                "v3.21",
                &[
                    "mesa-dri-gallium",
                    "mesa-vulkan-ati",
                    "mesa-vulkan-intel",
                    "vulkan-loader",
                ],
            ),
            (
                "fedora",
                "44",
                &[
                    "mesa-dri-drivers",
                    "mesa-vulkan-drivers",
                    "vulkan-loader",
                    "fcitx5-gtk",
                    "fcitx5-qt",
                    "ibus-gtk3",
                    "ibus-gtk4",
                ],
            ),
            (
                "opensuse",
                "tumbleweed",
                &[
                    "Mesa-dri",
                    "libvulkan_radeon",
                    "libvulkan_intel",
                    "libvulkan1",
                    "fcitx5-gtk3",
                    "fcitx5-gtk4",
                    "fcitx5-qt5",
                    "fcitx5-qt6",
                    "ibus-gtk3",
                    "ibus-gtk4",
                ],
            ),
            (
                "void",
                "glibc",
                &[
                    "mesa-dri",
                    "mesa-vulkan-radeon",
                    "mesa-vulkan-intel",
                    "vulkan-loader",
                    "fcitx5-gtk",
                    "fcitx5-gtk+3",
                    "fcitx5-qt",
                    "ibus-gtk+3",
                    "ibus-gtk4",
                ],
            ),
        ];

        let opts = SandboxOptions::default();
        let vars = BTreeMap::new();
        for (provider, release, pkgs) in fixtures {
            let domain = AbiDomain {
                provider: (*provider).into(),
                release: (*release).into(),
                arch: "x86_64".into(),
                repos: Default::default(),
            };
            let mut idx = RegistryIndex::new(domain.clone());
            for p in *pkgs {
                idx.insert(mk_meta(p, Vec::new()));
            }
            let base_env = EnvSpec {
                domain: domain.clone(),
                packages: vec![],
            };

            for im in [None, Some("fcitx5"), Some("ibus")] {
                let (aug, missing) =
                    augment_sandbox_env_with_report(&base_env, &opts, im, &vars, &idx);
                assert!(
                    missing.is_empty(),
                    "provider={} im={:?} had unexpected missing extras: {:?}",
                    provider,
                    im,
                    missing
                );
                let expected = sandbox_extra_packages(provider, &opts, im);
                let got: Vec<&str> = aug.packages.iter().map(|p| p.name.as_str()).collect();
                assert_eq!(got, expected, "provider={} im={:?}", provider, im);
            }
        }

        // Missing packages are explicitly reported instead of silently dropped, while virtual
        // `provides` still satisfy extra package names.
        let void_dom = AbiDomain {
            provider: "void".into(),
            release: "glibc".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut partial_idx = RegistryIndex::new(void_dom.clone());
        partial_idx.insert(mk_meta("mesa-dri", Vec::new()));
        partial_idx.insert(mk_meta("custom-vulkan", vec!["vulkan-loader=1.0".into()]));
        let base_env = EnvSpec {
            domain: void_dom,
            packages: vec![],
        };
        let (aug, missing) =
            augment_sandbox_env_with_report(&base_env, &opts, Some("ibus"), &vars, &partial_idx);
        let added: Vec<&str> = aug.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(added, vec!["mesa-dri", "vulkan-loader"]);
        assert_eq!(
            missing,
            vec![
                "mesa-vulkan-radeon",
                "mesa-vulkan-intel",
                "ibus-gtk+3",
                "ibus-gtk4"
            ]
        );
    }
}
