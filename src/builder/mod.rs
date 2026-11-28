use crate::lang::eval::BuildSpec;
use crate::runtime::{self, IsolationBackend};
use crate::store::lockfile::LockedEnv;
use crate::store::{sha256_hex, Store};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BuildResult {
    pub name: String,
    pub input_hash: String,
    pub output_ca_hash: String,
    pub output_dir: PathBuf,
    pub cached: bool,
}

/// Executes a declarative `build { ... }` recipe inside a zero-patch siphoned toolchain FHS,
/// caches by deterministic input hash, and computes a Content-Addressed (CA) output hash
/// over all generated artifacts (enabling early-cutoff dependency invalidation).
pub fn run_build(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<BuildResult, String> {
    let (tc_hash, tc_rootfs) =
        store.materialize_fhs_env(&toolchain_locked.domain, &toolchain_locked.packages)?;

    // Resolve and hash optional `src` path (prefer the defining module's `source_dir`!)
    let effective_base = spec.source_dir.as_deref().unwrap_or(base_dir);
    let (src_abs, src_hash) = if let Some(ref rel) = spec.src {
        let p = effective_base.join(rel);
        if !p.exists() {
            return Err(format!("build.src '{}' does not exist", p.display()));
        }
        let h = hash_path_tree(&p)?;
        (Some(p), h)
    } else {
        (None, "no-src".to_string())
    };

    // Deterministic input build hash
    let mut hasher = Sha256::new();
    hasher.update(b"GRAFT-BUILD-V2\n");
    hasher.update(spec.name.as_bytes());
    hasher.update(b"\n");
    hasher.update(tc_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(src_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(spec.run.rendered.as_bytes());
    if spec.network {
        // Network builds are impure: keep them in a separate cache namespace.
        hasher.update(b"\nNETWORK:1");
    }
    for (k, v) in &spec.vars {
        hasher.update(b"\nVAR:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
    }
    let input_hash = hex::encode(hasher.finalize())[..24].to_string();

    let build_root = store.root.join("builds").join(&input_hash);
    let out_dir = build_root.join("out");
    let ca_marker = build_root.join(".graft-ca-hash");

    if ca_marker.exists() && out_dir.exists() {
        let ca_hash = fs::read_to_string(&ca_marker)
            .unwrap_or_default()
            .trim()
            .to_string();
        return Ok(BuildResult {
            name: spec.name.clone(),
            input_hash,
            output_ca_hash: ca_hash,
            output_dir: out_dir,
            cached: true,
        });
    }

    let tmp_root = store
        .root
        .join("builds")
        .join(format!(".tmp-{}-{}", input_hash, std::process::id()));
    let tmp_out = tmp_root.join("out");
    let tmp_work = tmp_root.join("work");
    fs::create_dir_all(&tmp_out).map_err(|e| format!("mkdir build out: {}", e))?;
    fs::create_dir_all(&tmp_work).map_err(|e| format!("mkdir build work: {}", e))?;

    if let Some(ref src_path) = src_abs {
        if src_path.is_dir() {
            copy_dir_recursive(src_path, &tmp_work.join("src"))?;
        } else {
            let fname = src_path
                .file_name()
                .ok_or("invalid src filename")?;
            fs::copy(src_path, tmp_work.join(fname))
                .map_err(|e| format!("copy src file: {}", e))?;
        }
    }

    let mut vars = spec.vars.clone();
    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());

    let backend = force_backend.unwrap_or_else(runtime::detect_backend);
    eprintln!(
        "==> Building '{}' [input:{}] (backend: {})",
        spec.name,
        &input_hash[..12],
        backend.label()
    );
    eprintln!("    cmd: {}", spec.run.rendered);
    if spec.network {
        eprintln!("    [warn] network access enabled for this build (impure, `network = true`)");
    }

    let status = match backend {
        IsolationBackend::Bubblewrap => {
            let src_in_sandbox = if let Some(ref src_path) = src_abs {
                if src_path.is_dir() {
                    "/work/src".to_string()
                } else {
                    format!("/work/{}", src_path.file_name().unwrap().to_string_lossy())
                }
            } else {
                "/work".to_string()
            };
            vars.insert("OUT".to_string(), "/out".to_string());
            vars.insert("SRC".to_string(), src_in_sandbox);
            run_bwrap_build(
                &tc_rootfs,
                &tmp_work,
                &tmp_out,
                &spec.run.rendered,
                &vars,
                spec.network,
            )?
        }
        IsolationBackend::UnshareChroot => {
            // Hardlink tc_rootfs into tmp_root/sandbox (near-zero copy). The sandbox root is
            // remounted read-only inside the namespace so the build can never write through a
            // hardlink into a shared CAS object; /work, /out and /tmp are bound read-write on top.
            let sandbox_root = tmp_root.join("sandbox");
            hardlink_dir_recursive(&tc_rootfs, &sandbox_root)?;
            for mp in ["work", "out", "tmp"] {
                let p = sandbox_root.join(mp);
                if p.symlink_metadata().is_ok() && !p.is_dir() {
                    let _ = fs::remove_file(&p);
                }
                let _ = fs::create_dir_all(&p);
            }

            let src_in_sandbox = if let Some(ref src_path) = src_abs {
                if src_path.is_dir() {
                    "/work/src".to_string()
                } else {
                    format!("/work/{}", src_path.file_name().unwrap().to_string_lossy())
                }
            } else {
                "/work".to_string()
            };
            vars.insert("OUT".to_string(), "/out".to_string());
            vars.insert("SRC".to_string(), src_in_sandbox);

            run_unshare_build(
                &sandbox_root,
                &tmp_work,
                &tmp_out,
                &spec.run.rendered,
                &vars,
                spec.network,
            )?
        }
        IsolationBackend::DirectLoader => {
            vars.insert("OUT".to_string(), tmp_out.display().to_string());
            vars.insert(
                "SRC".to_string(),
                if let Some(ref src_path) = src_abs {
                    if src_path.is_dir() {
                        tmp_work.join("src").display().to_string()
                    } else {
                        tmp_work
                            .join(src_path.file_name().unwrap())
                            .display()
                            .to_string()
                    }
                } else {
                    tmp_work.display().to_string()
                },
            );
            runtime::exec_in_rootfs(
                &tc_rootfs,
                "sh",
                &["-eu".to_string(), "-c".to_string(), spec.run.rendered.clone()],
                &vars,
                None,
                Some(IsolationBackend::DirectLoader),
            )?
        }
    };

    if !status.success() {
        let _ = fs::remove_dir_all(&tmp_root);
        return Err(format!(
            "build '{}' failed with exit code {:?}",
            spec.name,
            status.code()
        ));
    }

    // Compute Content-Addressed output hash over $OUT!
    let output_ca_hash = hash_path_tree(&tmp_out)?;

    if build_root.exists() {
        let _ = fs::remove_dir_all(&build_root);
    }
    fs::create_dir_all(&build_root).map_err(|e| format!("mkdir build root: {}", e))?;
    fs::rename(&tmp_out, &out_dir).map_err(|e| format!("commit build output: {}", e))?;
    fs::write(&ca_marker, &output_ca_hash)
        .map_err(|e| format!("write ca hash marker: {}", e))?;
    let _ = fs::remove_dir_all(&tmp_root);

    Ok(BuildResult {
        name: spec.name.clone(),
        input_hash,
        output_ca_hash,
        output_dir: out_dir,
        cached: false,
    })
}

pub fn hash_path_tree(path: &Path) -> Result<String, String> {
    let mut entries = Vec::new();
    collect_files(path, path, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    for (rel, full) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let bytes = fs::read(&full).map_err(|e| format!("read {}: {}", full.display(), e))?;
        hasher.update(sha256_hex(&bytes).as_bytes());
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

fn run_bwrap_build(
    tc_rootfs: &Path,
    work_dir: &Path,
    out_dir: &Path,
    script: &str,
    vars: &BTreeMap<String, String>,
    network: bool,
) -> Result<std::process::ExitStatus, String> {
    let mut cmd = std::process::Command::new("bwrap");
    // Hermetic by default: fresh user/pid/ipc/uts/net namespaces, no network unless opted in.
    cmd.arg("--unshare-all").arg("--die-with-parent");
    if network {
        cmd.arg("--share-net");
    }
    cmd.arg("--ro-bind")
        .arg(tc_rootfs)
        .arg("/")
        .arg("--dev")
        .arg("/dev")
        .arg("--proc")
        .arg("/proc")
        .arg("--tmpfs")
        .arg("/tmp")
        .arg("--bind")
        .arg(work_dir)
        .arg("/work")
        .arg("--bind")
        .arg(out_dir)
        .arg("/out")
        .arg("--chdir")
        .arg("/work")
        .arg("--clearenv")
        .arg("--setenv")
        .arg("PATH")
        .arg("/usr/local/bin:/usr/bin:/bin")
        .arg("--setenv")
        .arg("HOME")
        .arg("/tmp")
        .arg("--setenv")
        .arg("GRAFT_ENV")
        .arg("1");
    for (k, v) in vars {
        cmd.arg("--setenv").arg(k).arg(v);
    }
    cmd.arg("--")
        .arg("/bin/sh")
        .arg("-eu")
        .arg("-c")
        .arg(script);
    cmd.status()
        .map_err(|e| format!("failed spawning bwrap build sandbox: {}", e))
}

fn run_unshare_build(
    sandbox_root: &Path,
    work_dir: &Path,
    out_dir: &Path,
    script: &str,
    vars: &BTreeMap<String, String>,
    network: bool,
) -> Result<std::process::ExitStatus, String> {
    // Prepare mount targets for `/dev/{null,zero,urandom,random}` and `/proc` inside sandbox
    let dev_dir = sandbox_root.join("dev");
    let _ = fs::create_dir_all(&dev_dir);
    let _ = fs::create_dir_all(sandbox_root.join("proc"));
    for node in ["null", "zero", "urandom", "random"] {
        let p = dev_dir.join(node);
        if !p.exists() {
            let _ = fs::write(&p, b"");
        }
    }

    let unshare_bin = runtime::find_host_binary("unshare");
    let mount_bin = runtime::find_host_binary("mount");
    let chroot_bin = runtime::find_host_binary("chroot");

    let q = |p: &Path| p.display().to_string().replace('\'', "'\\''");
    let sb_str = q(sandbox_root);
    let work_str = q(work_dir);
    let out_str = q(out_dir);
    let mount_str = mount_bin.display().to_string().replace('\'', "'\\''");
    let chroot_str = chroot_bin.display().to_string().replace('\'', "'\\''");
    let inner_script = format!("cd /work && {}", script).replace('\'', "'\\''");

    let bootstrap = format!(
        "set -e; \
         '{mount}' --rbind '{sb}' '{sb}'; \
         '{mount}' -o remount,bind,ro '{sb}' || {{ echo 'graft: cannot make build root read-only' >&2; exit 97; }}; \
         '{mount}' --bind '{work}' '{sb}/work'; \
         '{mount}' --bind '{out}' '{sb}/out'; \
         '{mount}' -t tmpfs tmpfs '{sb}/tmp'; \
         '{mount}' --bind /dev/null '{sb}/dev/null' 2>/dev/null || true; \
         '{mount}' --bind /dev/zero '{sb}/dev/zero' 2>/dev/null || true; \
         '{mount}' --bind /dev/urandom '{sb}/dev/urandom' 2>/dev/null || true; \
         '{mount}' --bind /dev/random '{sb}/dev/random' 2>/dev/null || true; \
         '{mount}' --rbind /proc '{sb}/proc' 2>/dev/null || true; \
         exec '{chroot}' '{sb}' /bin/sh -eu -c '{inner}'",
        mount = mount_str,
        chroot = chroot_str,
        sb = sb_str,
        work = work_str,
        out = out_str,
        inner = inner_script
    );

    let mut cmd = std::process::Command::new(unshare_bin);
    cmd.arg("--user").arg("--map-root-user").arg("--mount");
    if !network {
        cmd.arg("--net");
    }
    cmd.arg("--").arg("/bin/sh").arg("-c").arg(bootstrap);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env(
            "LD_LIBRARY_PATH",
            "/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu:/usr/lib64:/lib64:/usr/lib:/lib",
        )
        .env("HOME", "/tmp")
        .env("GRAFT_ENV", "1");
    for (k, v) in vars {
        cmd.env(k, v);
    }
    cmd.status()
        .map_err(|e| format!("failed spawning unshare build sandbox: {}", e))
}

fn hardlink_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))? {
        let entry = entry.map_err(|e| format!("entry err: {}", e))?;
        let fname = entry.file_name();
        if crate::store::is_graft_metadata_name(&fname) {
            continue;
        }
        let s = entry.path();
        let d = dst.join(&fname);
        let meta = fs::symlink_metadata(&s).map_err(|e| format!("lstat {}: {}", s.display(), e))?;
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&s) {
                let _ = std::os::unix::fs::symlink(target, &d);
            }
        } else if meta.file_type().is_dir() {
            hardlink_dir_recursive(&s, &d)?;
        } else if meta.file_type().is_file() {
            if fs::hard_link(&s, &d).is_err() {
                fs::copy(&s, &d).map_err(|e| format!("copy {}: {}", s.display(), e))?;
            }
        }
    }
    Ok(())
}

fn should_skip_src_entry(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "build" | "builddir" | "result" | "node_modules" | ".graft" | ".graft-os"
    )
}

fn collect_files(root: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    if cur.is_file() {
        let rel = cur
            .strip_prefix(root)
            .unwrap_or(cur)
            .to_string_lossy()
            .to_string();
        out.push((rel, cur.to_path_buf()));
        return Ok(());
    }
    if cur.is_dir() {
        let rd = fs::read_dir(cur).map_err(|e| format!("read_dir {}: {}", cur.display(), e))?;
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if should_skip_src_entry(&fname) {
                continue;
            }
            collect_files(root, &entry.path(), out)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))? {
        let entry = entry.map_err(|e| format!("entry err: {}", e))?;
        let fname = entry.file_name();
        if should_skip_src_entry(&fname.to_string_lossy()) {
            continue;
        }
        let s = entry.path();
        let d = dst.join(&fname);
        let meta = fs::symlink_metadata(&s).map_err(|e| format!("lstat {}: {}", s.display(), e))?;
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&s) {
                let _ = std::os::unix::fs::symlink(target, &d);
            }
        } else if meta.file_type().is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else if meta.file_type().is_file() {
            fs::copy(&s, &d).map_err(|e| format!("copy {}: {}", s.display(), e))?;
        }
    }
    Ok(())
}
