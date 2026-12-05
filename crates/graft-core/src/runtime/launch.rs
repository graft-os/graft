//! Unified app launcher specification and shell-shim renderer shared by `graft` and `graft-os`.
//!
//! - `isolate(...)` (Loader / Static / Script / Nix) renders minimal, self-contained `/bin/sh`
//!   shims with zero host environment pollution (only targeted SSL/terminfo/git/python defaults).
//! - `sandbox(...)` (Namespace) serializes a `LaunchSpec` JSON and dispatches to `graft-exec`
//!   so GUI/GPU/terminal apps run inside a canonical-FHS `bwrap` mount namespace with zero env
//!   injection.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{
    elf_has_interp, find_loader_rel, has_python_stdlib, parse_shebang, resolve_bin_in_rootfs,
    resolve_symlink_inside_rootfs, sh_quote,
};

/// Host `/etc` entries safe to bind individually into isolated/sandboxed namespaces.
/// Never bind `/etc` wholesale: on NixOS `/etc` contains symlinks into `/etc/static -> /nix/store`
/// that dangle inside a foreign rootfs, and host `/etc/glvnd` or `/etc/vulkan` can leak host ABI.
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

/// Standard FHS / multiarch library directories scanned inside an isolated rootfs (in priority order).
pub const LIB_REL_DIRS: &[&str] = &[
    "usr/lib/x86_64-linux-gnu",
    "lib/x86_64-linux-gnu",
    "usr/lib/aarch64-linux-gnu",
    "lib/aarch64-linux-gnu",
    "usr/lib64",
    "lib64",
    "usr/lib",
    "lib",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindMount {
    pub src: String,
    pub dst: String,
    #[serde(default = "default_true")]
    pub ro: bool,
    #[serde(default)]
    pub optional: bool,
}

fn default_true() -> bool {
    true
}

/// Execution strategy for a materialized app binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchMode {
    /// Dynamic ELF executed via the env's own `ld-linux` / `ld-musl --library-path`.
    DynamicLoader {
        loader_rel: String,
        lib_rels: Vec<String>,
        target_rel: String,
    },
    /// Static ELF executed directly from the env rootfs.
    StaticDirect { target_rel: String },
    /// `#!` script executed via its interpreter inside the env rootfs.
    Script {
        interp_name: String,
        interp_rel: String,
        #[serde(default)]
        interp_arg: Option<String>,
        #[serde(default)]
        loader_rel: Option<String>,
        #[serde(default)]
        lib_rels: Vec<String>,
        script_rel: String,
    },
    /// Nix closure executable (`/nix/store/<p>/bin/<x>`): runs directly when `/nix/store/<p>`
    /// already exists, else in a `bwrap` rooted at the env with whitelisted `/etc`.
    Nix {
        target_abs: String,
        /// Pre-rendered `bwrap` words mirroring the env rootfs onto a tmpfs root
        /// (`--ro-bind "$R/usr" /usr`, `--dir /etc`, ...; see `nix_mirror_tokens`).
        #[serde(default)]
        root_mirror: Vec<String>,
    },
    /// Canonical-FHS mount-namespace app executed by `graft-exec`.
    Namespace {
        /// Relative path inside the sandbox rootfs (e.g. `usr/bin/firefox`).
        target_rel: String,
        /// Candidate paths to the `graft-exec` binary checked in order.
        #[serde(default)]
        exec_candidates: Vec<String>,
        /// Optional path to the serialized JSON spec (when rendered as a sh dispatcher).
        #[serde(default)]
        spec_path: Option<String>,
        /// Explicitly opt in to spawning the user's host shell via `graft-hostd`.
        #[serde(default)]
        host_shell: bool,
        /// Terminal command-injection arguments when `host_shell` is true
        /// (e.g. `["--command={}"]` or `["-e", "{}"]`; `{}` is replaced with the host bridge cmd).
        #[serde(default)]
        host_shell_args: Vec<String>,
        /// Extra read-only host paths (e.g. `~/.graft`, `/graft/apps`) to expose inside sandbox.
        #[serde(default)]
        extra_ro_binds: Vec<String>,
    },
}

/// Declarative launcher specification for a single exposed executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub argv0: String,
    /// Candidate rootfs directories checked in order (`$R`).
    /// - `graft` host shims: `["/graft-envs/<dir>/rootfs", "<host-cas-rootfs>"]`
    /// - `graft-os` images: `["/graft/apps/<hash>"]`
    /// - `graft-os adopt`: `["/opt/graft/apps/<hash>"]`
    pub root_candidates: Vec<String>,
    pub mode: LaunchMode,
    /// Minimal targeted env defaults (emitted only when unset in caller's env).
    /// Values may reference `$R` which resolves to the chosen rootfs candidate.
    #[serde(default)]
    pub env_defaults: Vec<(String, String)>,
    /// Additional bind mounts (used by Namespace mode).
    #[serde(default)]
    pub binds: Vec<BindMount>,
}

/// Collects existing library directories inside `rootfs` (in canonical multiarch priority order),
/// plus any `lib/` / `lib64/` directories belonging to prefix-mounted remote archives (`/graft/pkg/*`).
pub fn collect_lib_rels(rootfs: &Path) -> Vec<String> {
    let mut dirs: Vec<String> = LIB_REL_DIRS
        .iter()
        .filter(|r| {
            rootfs
                .join(r)
                .symlink_metadata()
                .map(|m| m.is_dir())
                .unwrap_or(false)
        })
        .map(|r| (*r).to_string())
        .collect();
    dirs.extend(super::collect_archive_lib_dirs(rootfs));
    dirs
}

/// Collects minimal, non-polluting env defaults for Loader/Static/Script shims
/// (CA bundle, terminfo, git-core helpers, Python stdlib). Never emits GUI/Mesa/XDG vars.
pub fn collect_loader_env_defaults(rootfs: &Path, bin_name: &str) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file() {
        env.push((
            "SSL_CERT_FILE".to_string(),
            "$R/etc/ssl/certs/ca-certificates.crt".to_string(),
        ));
    }
    if rootfs.join("usr/share/terminfo").is_dir() {
        env.push((
            "TERMINFO_DIRS".to_string(),
            "$R/usr/share/terminfo:/usr/share/terminfo".to_string(),
        ));
    }
    if bin_name.starts_with("git") && rootfs.join("usr/lib/git-core").is_dir() {
        env.push((
            "GIT_EXEC_PATH".to_string(),
            "$R/usr/lib/git-core".to_string(),
        ));
        if rootfs.join("usr/share/git-core/templates").is_dir() {
            env.push((
                "GIT_TEMPLATE_DIR".to_string(),
                "$R/usr/share/git-core/templates".to_string(),
            ));
        }
    }
    if bin_name.starts_with("python") && has_python_stdlib(rootfs) {
        env.push(("PYTHONHOME".to_string(), "$R/usr".to_string()));
    }
    env
}

fn push_root_resolution(out: &mut String, candidates: &[String]) {
    if let Some((first, rest)) = candidates.split_first() {
        out.push_str(&format!("R={}\n", sh_quote(first)));
        for cand in rest {
            out.push_str(&format!("[ -d \"$R\" ] || R={}\n", sh_quote(cand)));
        }
    }
}

fn push_env_defaults(out: &mut String, env_defaults: &[(String, String)]) {
    for (k, v) in env_defaults {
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
}

/// Top-level rootfs entries never mirrored into a Nix fallback sandbox: kernel/runtime mounts
/// provided separately, and graft's own build-sandbox mount points.
const NIX_MIRROR_SKIP: &[&str] = &[
    "dev",
    "proc",
    "sys",
    "tmp",
    "run",
    "home",
    "work",
    "out",
    "inputs",
    "graft-shims",
    "graft-envs",
    "graft-out",
];

/// Renders `bwrap` words that mirror `rootfs` (as `$R`) onto bwrap's tmpfs root. Directories on
/// the way to a whitelisted `/etc` file become tmpfs `--dir`s with their children mirrored, so
/// the host file can always be mounted even when the env lacks it (a `--ro-bind <rootfs> /`
/// root is read-only and bwrap cannot create missing mount points in it).
pub fn nix_mirror_tokens(rootfs: &Path) -> Vec<String> {
    let injected: Vec<String> = ETC_WHITELIST
        .iter()
        .map(|r| format!("/etc/{}", r))
        .collect();
    let mut out = Vec::new();
    mirror_rel(rootfs, "", &injected, &mut out);
    out
}

fn mirror_rel(rootfs: &Path, rel: &str, injected: &[String], out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(rootfs.join(rel.trim_start_matches('/'))) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if rel.is_empty() && NIX_MIRROR_SKIP.contains(&name.as_str()) {
            continue;
        }
        let p = format!("{}/{}", rel, name);
        let Ok(meta) = entry.path().symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(entry.path()) {
                out.push(format!(
                    "--symlink {} {}",
                    sh_quote(&target.to_string_lossy()),
                    sh_quote(&p)
                ));
            }
        } else if meta.is_dir() && injected.iter().any(|d| d.starts_with(&format!("{}/", p))) {
            out.push(format!("--dir {}", sh_quote(&p)));
            mirror_rel(rootfs, &p, injected, out);
        } else {
            out.push(format!("--ro-bind \"$R\"{} {}", sh_quote(&p), sh_quote(&p)));
        }
    }
    if rel.is_empty() && !rootfs.join("etc").is_dir() {
        out.push("--dir /etc".to_string());
    }
}

/// Renders a single `LaunchSpec` into a POSIX `/bin/sh` shim script.
pub fn render_sh_shim(spec: &LaunchSpec) -> String {
    let mut out = String::from("#!/bin/sh\n");
    match &spec.mode {
        LaunchMode::DynamicLoader {
            loader_rel,
            lib_rels,
            target_rel,
        } => {
            push_root_resolution(&mut out, &spec.root_candidates);
            push_env_defaults(&mut out, &spec.env_defaults);
            let libs = lib_rels
                .iter()
                .map(|r| format!("$R/{}", r))
                .collect::<Vec<_>>()
                .join(":");
            out.push_str(&format!(
                "exec \"$R/{ld}\" --argv0 {argv0} --library-path \"{libs}\" \"$R/{rel}\" \"$@\"\n",
                ld = loader_rel,
                argv0 = sh_quote(&spec.argv0),
                libs = libs,
                rel = target_rel,
            ));
        }
        LaunchMode::StaticDirect { target_rel } => {
            push_root_resolution(&mut out, &spec.root_candidates);
            push_env_defaults(&mut out, &spec.env_defaults);
            out.push_str(&format!("exec \"$R/{}\" \"$@\"\n", target_rel));
        }
        LaunchMode::Script {
            interp_name,
            interp_rel,
            interp_arg,
            loader_rel,
            lib_rels,
            script_rel,
        } => {
            push_root_resolution(&mut out, &spec.root_candidates);
            push_env_defaults(&mut out, &spec.env_defaults);
            let extra_arg = interp_arg
                .as_ref()
                .map(|a| format!(" {}", sh_quote(a)))
                .unwrap_or_default();
            if let Some(ld) = loader_rel {
                let libs = lib_rels
                    .iter()
                    .map(|r| format!("$R/{}", r))
                    .collect::<Vec<_>>()
                    .join(":");
                out.push_str(&format!(
                    "exec \"$R/{ld}\" --argv0 {argv0} --library-path \"{libs}\" \"$R/{irel}\"{earg} \"$R/{srel}\" \"$@\"\n",
                    ld = ld,
                    argv0 = sh_quote(interp_name),
                    libs = libs,
                    irel = interp_rel,
                    earg = extra_arg,
                    srel = script_rel,
                ));
            } else {
                out.push_str(&format!(
                    "exec \"$R/{irel}\"{earg} \"$R/{srel}\" \"$@\"\n",
                    irel = interp_rel,
                    earg = extra_arg,
                    srel = script_rel,
                ));
            }
        }
        LaunchMode::Nix {
            target_abs,
            root_mirror,
        } => {
            out.push_str(&format!("P={}\n", sh_quote(target_abs)));
            out.push_str("if [ -x \"$P\" ]; then exec \"$P\" \"$@\"; fi\n");
            push_root_resolution(&mut out, &spec.root_candidates);
            // The rootfs is mirrored onto bwrap's tmpfs root (see `nix_mirror_tokens`), so `$HOME`,
            // `$PWD`, `/run` and the whitelisted `/etc` files never need mount points inside it.
            // `$PWD` is not bound over the sandbox's own system directories.
            out.push_str(
                "D=\"$PWD\"\n\
                 case \"$D\" in /|/usr|/usr/*|/etc|/etc/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/lib64|/lib64/*|/nix|/nix/*) D= ;; esac\n\
                 set -- --die-with-parent -- \"$P\" \"$@\"\n\
                 if [ -n \"$D\" ]; then set -- --bind \"$D\" \"$D\" --chdir \"$D\" \"$@\"; elif [ -n \"$HOME\" ]; then set -- --chdir \"$HOME\" \"$@\"; fi\n\
                 case \"$HOME\" in \"\"|/) ;; *) set -- --bind-try \"$HOME\" \"$HOME\" \"$@\" ;; esac\n",
            );
            let etc_binds: String = ETC_WHITELIST
                .iter()
                .map(|rel| format!(" --ro-bind-try /etc/{r} /etc/{r}", r = rel))
                .collect();
            out.push_str(&format!(
                "exec bwrap --dev /dev --proc /proc{mirror} --bind /tmp /tmp --ro-bind-try /run /run --ro-bind-try /sys /sys{etc} \"$@\"\n",
                mirror = root_mirror
                    .iter()
                    .map(|w| format!(" {}", w))
                    .collect::<String>(),
                etc = etc_binds,
            ));
        }
        LaunchMode::Namespace {
            exec_candidates,
            spec_path,
            ..
        } => {
            if let Some((first, rest)) = exec_candidates.split_first() {
                out.push_str(&format!("E={}\n", sh_quote(first)));
                for cand in rest {
                    out.push_str(&format!("[ -x \"$E\" ] || E={}\n", sh_quote(cand)));
                }
            } else {
                out.push_str("E=graft-exec\n");
            }
            let sp = spec_path.as_deref().unwrap_or("");
            out.push_str(&format!("exec \"$E\" --spec {} -- \"$@\"\n", sh_quote(sp),));
        }
    }
    out
}

/// Inspects an isolated `rootfs` and constructs `LaunchSpec`s for every exposed binary
/// (handling Nix closures, dynamic ELFs, static ELFs, symlinks inside rootfs, and `#!` scripts).
pub fn build_app_launch_specs(
    rootfs: &Path,
    root_candidates: &[String],
    allow_bins: Option<&[String]>,
    skip_shell_utils_when_unfiltered: bool,
) -> Vec<(String, LaunchSpec)> {
    let loader_rel = find_loader_rel(rootfs);
    let lib_rels = collect_lib_rels(rootfs);
    let mut seen = BTreeSet::new();
    let mut specs = Vec::new();

    for bin_sub in ["usr/bin", "bin"] {
        let dir = rootfs.join(bin_sub);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<_> = entries.flatten().collect();
        sorted.sort_by_key(|e| e.file_name());

        for entry in sorted {
            let name = entry.file_name().to_string_lossy().to_string();
            if seen.contains(&name) {
                continue;
            }
            if let Some(allow) = allow_bins {
                if !allow.iter().any(|a| a == &name) {
                    continue;
                }
            } else if skip_shell_utils_when_unfiltered
                && matches!(name.as_str(), "sh" | "ash" | "busybox" | "ldd")
            {
                continue;
            }

            // Detect Nix closure symlink (`usr/bin/<x> -> /nix/store/<p>/bin/<x>`) even if the
            // host does not have `/nix/store` mounted.
            if let Ok(link_target) = fs::read_link(entry.path()) {
                let target_s = link_target.to_string_lossy().to_string();
                if target_s.starts_with("/nix/store/") {
                    seen.insert(name.clone());
                    specs.push((
                        name.clone(),
                        LaunchSpec {
                            argv0: name,
                            root_candidates: root_candidates.to_vec(),
                            mode: LaunchMode::Nix {
                                target_abs: target_s,
                                root_mirror: nix_mirror_tokens(rootfs),
                            },
                            env_defaults: Vec::new(),
                            binds: Vec::new(),
                        },
                    ));
                    continue;
                }
            }

            let real = resolve_symlink_inside_rootfs(rootfs, &entry.path());
            let Ok(real_meta) = real.symlink_metadata() else {
                continue;
            };
            if !real_meta.is_file() {
                continue;
            }
            let Ok(real_rel_path) = real.strip_prefix(rootfs) else {
                continue;
            };
            let real_rel = real_rel_path.to_string_lossy().to_string();
            let Ok(bytes) = fs::read(&real) else {
                continue;
            };

            let is_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7fELF";
            let spec_opt = if real_rel.starts_with("nix/store/") {
                Some(LaunchSpec {
                    argv0: name.clone(),
                    root_candidates: root_candidates.to_vec(),
                    mode: LaunchMode::Nix {
                        target_abs: format!("/{}", real_rel),
                        root_mirror: nix_mirror_tokens(rootfs),
                    },
                    env_defaults: Vec::new(),
                    binds: Vec::new(),
                })
            } else if is_elf && elf_has_interp(&bytes) {
                loader_rel.as_ref().map(|ld| LaunchSpec {
                    argv0: name.clone(),
                    root_candidates: root_candidates.to_vec(),
                    mode: LaunchMode::DynamicLoader {
                        loader_rel: ld.clone(),
                        lib_rels: lib_rels.clone(),
                        target_rel: real_rel,
                    },
                    env_defaults: collect_loader_env_defaults(rootfs, &name),
                    binds: Vec::new(),
                })
            } else if is_elf {
                Some(LaunchSpec {
                    argv0: name.clone(),
                    root_candidates: root_candidates.to_vec(),
                    mode: LaunchMode::StaticDirect {
                        target_rel: real_rel,
                    },
                    env_defaults: collect_loader_env_defaults(rootfs, &name),
                    binds: Vec::new(),
                })
            } else if bytes.starts_with(b"#!") {
                build_script_launch_spec(
                    rootfs,
                    &name,
                    &bytes,
                    root_candidates,
                    loader_rel.as_deref(),
                    &lib_rels,
                    &real_rel,
                )
            } else {
                None
            };

            if let Some(spec) = spec_opt {
                seen.insert(name.clone());
                specs.push((name, spec));
            }
        }
    }

    specs
}

fn build_script_launch_spec(
    rootfs: &Path,
    bin_name: &str,
    bytes: &[u8],
    root_candidates: &[String],
    loader_rel: Option<&str>,
    lib_rels: &[String],
    script_rel: &str,
) -> Option<LaunchSpec> {
    let (interp_raw, interp_arg) = parse_shebang(bytes)?;
    let Some(interp_path) = resolve_bin_in_rootfs(rootfs, &interp_raw) else {
        // Standalone archive rootfs without bundled `/bin/sh`: execute POSIX sh scripts directly.
        if interp_raw == "/bin/sh" {
            return Some(LaunchSpec {
                argv0: bin_name.to_string(),
                root_candidates: root_candidates.to_vec(),
                mode: LaunchMode::StaticDirect {
                    target_rel: script_rel.to_string(),
                },
                env_defaults: collect_loader_env_defaults(rootfs, bin_name),
                binds: Vec::new(),
            });
        }
        return None;
    };
    let interp_rel = interp_path
        .strip_prefix(rootfs)
        .ok()?
        .to_string_lossy()
        .to_string();
    let interp_name = Path::new(&interp_raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sh")
        .to_string();
    let interp_bytes = fs::read(&interp_path).ok()?;
    let interp_is_dyn = interp_bytes.len() >= 4
        && &interp_bytes[..4] == b"\x7fELF"
        && elf_has_interp(&interp_bytes);

    let mut env_defaults = collect_loader_env_defaults(rootfs, bin_name);
    for pair in collect_loader_env_defaults(rootfs, &interp_name) {
        if !env_defaults.iter().any(|(k, _)| k == &pair.0) {
            env_defaults.push(pair);
        }
    }

    let ld = if interp_is_dyn {
        Some(loader_rel?.to_string())
    } else {
        None
    };

    Some(LaunchSpec {
        argv0: bin_name.to_string(),
        root_candidates: root_candidates.to_vec(),
        mode: LaunchMode::Script {
            interp_name,
            interp_rel,
            interp_arg,
            loader_rel: ld,
            lib_rels: if interp_is_dyn {
                lib_rels.to_vec()
            } else {
                Vec::new()
            },
            script_rel: script_rel.to_string(),
        },
        env_defaults,
        binds: Vec::new(),
    })
}

/// Writes shims for a single isolated app directly into `shim_dir` (used by `graft-os` images
/// and `graft-os adopt`). Returns sorted list of exposed binary names.
pub fn write_app_shims(
    shim_dir: &Path,
    rootfs: &Path,
    root_candidates: &[String],
    allow_bins: Option<&[String]>,
    skip_shell_utils_when_unfiltered: bool,
) -> Result<Vec<String>, String> {
    fs::create_dir_all(shim_dir).map_err(|e| format!("mkdir {}: {}", shim_dir.display(), e))?;
    let specs = build_app_launch_specs(
        rootfs,
        root_candidates,
        allow_bins,
        skip_shell_utils_when_unfiltered,
    );
    let mut exposed = Vec::with_capacity(specs.len());
    for (name, spec) in specs {
        let script = render_sh_shim(&spec);
        let shim_path = shim_dir.join(&name);
        if shim_path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&shim_path);
        }
        fs::write(&shim_path, script).map_err(|e| format!("write shim {}: {}", name, e))?;
        let _ = fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755));
        exposed.push(name);
    }
    exposed.sort();
    Ok(exposed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_fake_elf(has_interp: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let p_type: u32 = if has_interp { 3 } else { 1 };
        buf[64..68].copy_from_slice(&p_type.to_le_bytes());
        buf
    }

    #[test]
    fn golden_shims_cover_both_graft_host_and_graft_os_prefixes() {
        let base = std::env::temp_dir().join(format!("graft-launch-golden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("alpine-curl");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("lib")).unwrap();
        fs::create_dir_all(rootfs.join("usr/lib64")).unwrap();
        fs::create_dir_all(rootfs.join("etc/ssl/certs")).unwrap();
        fs::write(rootfs.join("lib/ld-musl-x86_64.so.1"), make_fake_elf(false)).unwrap();
        fs::write(rootfs.join("usr/bin/curl"), make_fake_elf(true)).unwrap();
        fs::write(rootfs.join("etc/ssl/certs/ca-certificates.crt"), b"CA").unwrap();

        // 1. GraftOS single-prefix (`/graft/apps/<hash>`)
        let os_specs = build_app_launch_specs(
            &rootfs,
            &["/graft/apps/abc123".to_string()],
            Some(&["curl".to_string()]),
            true,
        );
        assert_eq!(os_specs.len(), 1);
        let os_sh = render_sh_shim(&os_specs[0].1);
        assert_eq!(
            os_sh,
            "#!/bin/sh\n\
             R='/graft/apps/abc123'\n\
             [ -n \"${SSL_CERT_FILE:-}\" ] || [ ! -f \"$R/etc/ssl/certs/ca-certificates.crt\" ] || export SSL_CERT_FILE=\"$R/etc/ssl/certs/ca-certificates.crt\"\n\
             exec \"$R/lib/ld-musl-x86_64.so.1\" --argv0 'curl' --library-path \"$R/usr/lib64:$R/lib\" \"$R/usr/bin/curl\" \"$@\"\n"
        );
        assert!(
            !os_sh.contains("XDG_DATA_DIRS"),
            "Loader shim must not leak XDG_DATA_DIRS"
        );

        // 2. Graft dual-candidate prefix (sandbox `/graft-envs/...` + host fallback)
        let host_specs = build_app_launch_specs(
            &rootfs,
            &[
                "/graft-envs/abc123/rootfs".to_string(),
                "/home/u/.graft/envs/abc123/rootfs".to_string(),
            ],
            Some(&["curl".to_string()]),
            false,
        );
        let host_sh = render_sh_shim(&host_specs[0].1);
        assert_eq!(
            host_sh,
            "#!/bin/sh\n\
             R='/graft-envs/abc123/rootfs'\n\
             [ -d \"$R\" ] || R='/home/u/.graft/envs/abc123/rootfs'\n\
             [ -n \"${SSL_CERT_FILE:-}\" ] || [ ! -f \"$R/etc/ssl/certs/ca-certificates.crt\" ] || export SSL_CERT_FILE=\"$R/etc/ssl/certs/ca-certificates.crt\"\n\
             exec \"$R/lib/ld-musl-x86_64.so.1\" --argv0 'curl' --library-path \"$R/usr/lib64:$R/lib\" \"$R/usr/bin/curl\" \"$@\"\n"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn nix_shim_uses_etc_whitelist_not_wholesale_bind() {
        let base = std::env::temp_dir().join(format!("graft-launch-nix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rootfs = base.join("nix-rg");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        symlink(
            "/nix/store/00000000000000000000000000000000-ripgrep/bin/rg",
            rootfs.join("usr/bin/rg"),
        )
        .unwrap();

        let specs = build_app_launch_specs(
            &rootfs,
            &["/graft/apps/nix123".to_string()],
            Some(&["rg".to_string()]),
            true,
        );
        assert_eq!(specs.len(), 1);
        let sh = render_sh_shim(&specs[0].1);
        assert!(
            sh.contains("--ro-bind-try /etc/resolv.conf /etc/resolv.conf"),
            "{}",
            sh
        );
        assert!(
            sh.contains("--ro-bind-try /etc/passwd /etc/passwd"),
            "{}",
            sh
        );
        assert!(
            !sh.contains("--ro-bind-try /etc /etc"),
            "must never wholesale bind /etc (breaks NixOS symlinks): {}",
            sh
        );

        let _ = fs::remove_dir_all(&base);
    }
}
