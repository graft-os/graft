use crate::lang::eval::BuildSpec;
use crate::runtime::{self, IsolationBackend};
use crate::store::lockfile::LockedEnv;
use crate::store::{sha256_hex, Store};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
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
    hasher.update(b"GRAFT-BUILD-V3\n");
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
            let fname = src_path.file_name().ok_or("invalid src filename")?;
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
            let src_in_sandbox = sandbox_src_path(src_abs.as_deref())?;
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
            let src_in_sandbox = sandbox_src_path(src_abs.as_deref())?;
            vars.insert("OUT".to_string(), "/out".to_string());
            vars.insert("SRC".to_string(), src_in_sandbox);
            run_unshare_build(
                &tc_rootfs,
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
                        let fname = src_path.file_name().ok_or("invalid src filename")?;
                        tmp_work.join(fname).display().to_string()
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

fn sandbox_src_path(src_abs: Option<&Path>) -> Result<String, String> {
    match src_abs {
        Some(p) if p.is_dir() => Ok("/work/src".to_string()),
        Some(p) => {
            let fname = p.file_name().ok_or("invalid src filename")?;
            Ok(format!("/work/{}", fname.to_string_lossy()))
        }
        None => Ok("/work".to_string()),
    }
}

#[derive(Debug)]
enum HashEntry {
    File(String, PathBuf, bool),
    Symlink(String, String),
}

impl HashEntry {
    fn rel(&self) -> &str {
        match self {
            HashEntry::File(r, _, _) | HashEntry::Symlink(r, _) => r,
        }
    }
}

/// Deterministic content hash of a file or directory tree.
/// Never follows symlinks (hashes symlink targets directly) and includes executable permission bits.
pub fn hash_path_tree(path: &Path) -> Result<String, String> {
    let mut entries = Vec::new();
    collect_entries(path, path, &mut entries)?;
    entries.sort_by(|a, b| a.rel().cmp(b.rel()));

    let mut hasher = Sha256::new();
    for entry in entries {
        match entry {
            HashEntry::File(rel, full, is_exec) => {
                hasher.update(b"F:");
                hasher.update(rel.as_bytes());
                hasher.update(if is_exec { b"\0x\0" } else { b"\0-\0" });
                let bytes =
                    fs::read(&full).map_err(|e| format!("read {}: {}", full.display(), e))?;
                hasher.update(sha256_hex(&bytes).as_bytes());
                hasher.update(b"\n");
            }
            HashEntry::Symlink(rel, target) => {
                hasher.update(b"L:");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update(target.as_bytes());
                hasher.update(b"\n");
            }
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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
        .arg("/work");

    if network && Path::new("/etc/resolv.conf").exists() {
        cmd.arg("--ro-bind")
            .arg("/etc/resolv.conf")
            .arg("/etc/resolv.conf");
    }

    cmd.arg("--clearenv")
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
    tc_rootfs: &Path,
    work_dir: &Path,
    out_dir: &Path,
    script: &str,
    vars: &BTreeMap<String, String>,
    network: bool,
) -> Result<std::process::ExitStatus, String> {
    let unshare_bin = runtime::find_host_binary("unshare");
    let mount_bin = runtime::find_host_binary("mount");

    let resolv_mount = if network {
        "if [ -e /etc/resolv.conf ] && [ -e \"$ROOT/etc/resolv.conf\" ]; then \
         \"$MOUNT\" --bind /etc/resolv.conf \"$ROOT/etc/resolv.conf\" 2>/dev/null || true; fi\n"
    } else {
        ""
    };

    let bootstrap = format!(
        "set -e\n\
         ROOT={root}\n\
         MOUNT={mount}\n\
         UNSHARE={unshare}\n\
         \"$MOUNT\" --rbind \"$ROOT\" \"$ROOT\"\n\
         \"$MOUNT\" -o remount,bind,ro \"$ROOT\" || {{ echo 'graft: cannot make build root read-only' >&2; exit 97; }}\n\
         \"$MOUNT\" --bind {work} \"$ROOT/work\"\n\
         \"$MOUNT\" --bind {out} \"$ROOT/out\"\n\
         \"$MOUNT\" -t tmpfs tmpfs \"$ROOT/tmp\"\n\
         for n in null zero urandom random full; do\n\
           if [ -e \"/dev/$n\" ] && [ -e \"$ROOT/dev/$n\" ]; then \"$MOUNT\" --bind \"/dev/$n\" \"$ROOT/dev/$n\" 2>/dev/null || true; fi\n\
         done\n\
         \"$MOUNT\" --rbind /proc \"$ROOT/proc\" 2>/dev/null || true\n\
         {resolv}\
         export PATH=/usr/local/bin:/usr/bin:/bin\n\
         exec \"$UNSHARE\" --root=\"$ROOT\" --wd=/work -- /bin/sh -eu -c \"$1\" graft-build\n",
        root = sh_quote(&tc_rootfs.display().to_string()),
        mount = sh_quote(&mount_bin.display().to_string()),
        unshare = sh_quote(&unshare_bin.display().to_string()),
        work = sh_quote(&work_dir.display().to_string()),
        out = sh_quote(&out_dir.display().to_string()),
        resolv = resolv_mount,
    );

    let mut cmd = std::process::Command::new(&unshare_bin);
    cmd.arg("--user").arg("--map-root-user").arg("--mount");
    if !network {
        cmd.arg("--net");
    }
    cmd.arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg(&bootstrap)
        .arg("graft-unshare-build")
        .arg(script);
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("HOME", "/tmp")
        .env("GRAFT_ENV", "1");
    for (k, v) in vars {
        cmd.env(k, v);
    }
    cmd.status()
        .map_err(|e| format!("failed spawning unshare build sandbox: {}", e))
}

fn should_skip_src_entry(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "build" | "builddir" | "result" | "node_modules" | ".graft" | ".graft-os"
    )
}

fn collect_entries(root: &Path, cur: &Path, out: &mut Vec<HashEntry>) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(cur).map_err(|e| format!("lstat {}: {}", cur.display(), e))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let rel = cur
            .strip_prefix(root)
            .unwrap_or(cur)
            .to_string_lossy()
            .to_string();
        let target = fs::read_link(cur)
            .map_err(|e| format!("read_link {}: {}", cur.display(), e))?
            .to_string_lossy()
            .to_string();
        out.push(HashEntry::Symlink(rel, target));
        return Ok(());
    }
    if ft.is_file() {
        let rel = cur
            .strip_prefix(root)
            .unwrap_or(cur)
            .to_string_lossy()
            .to_string();
        let is_exec = (meta.permissions().mode() & 0o111) != 0;
        out.push(HashEntry::File(rel, cur.to_path_buf(), is_exec));
        return Ok(());
    }
    if ft.is_dir() {
        let rd = fs::read_dir(cur).map_err(|e| format!("read_dir {}: {}", cur.display(), e))?;
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if should_skip_src_entry(&fname) {
                continue;
            }
            collect_entries(root, &entry.path(), out)?;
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
        let meta =
            fs::symlink_metadata(&s).map_err(|e| format!("lstat {}: {}", s.display(), e))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn hash_path_tree_handles_symlinks_and_exec_bits() {
        let dir = std::env::temp_dir().join(format!("graft-hash-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("script.sh");
        fs::write(&f, "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        // Broken symlink must not error or escape
        symlink("/nonexistent/target", dir.join("dangling")).unwrap();

        let h1 = hash_path_tree(&dir).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        let h2 = hash_path_tree(&dir).unwrap();
        assert_ne!(h1, h2, "executable bit change must change CA output hash");

        fs::remove_file(dir.join("dangling")).unwrap();
        symlink("/other/target", dir.join("dangling")).unwrap();
        let h3 = hash_path_tree(&dir).unwrap();
        assert_ne!(h2, h3, "symlink target change must change CA output hash");

        let _ = fs::remove_dir_all(&dir);
    }
}
