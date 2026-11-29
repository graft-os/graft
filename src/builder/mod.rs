use crate::lang::eval::BuildSpec;
use crate::registry::{self, solver};
use crate::runtime::{self, IsolationBackend};
use crate::store::lockfile::{LockedEnv, Lockfile};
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
    /// Transitive upstream build input hashes (`build.inputs`) kept alive by GC
    pub dep_build_hashes: Vec<String>,
    /// Transitive toolchain CAS env hashes (including upstream `build.inputs`) kept alive by GC
    pub dep_env_hashes: Vec<String>,
    /// Transitive toolchain package sha256s (including upstream `build.inputs`) kept alive by GC
    pub dep_pkg_shas: Vec<String>,
}

/// Builds all upstream `spec.inputs` recursively, replaying locked toolchains from `lock`
/// when provided. Reused by both `run_build_with_lock` and `graft develop` for Build DAGs.
pub fn build_dep_inputs(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    lock: Option<&Lockfile>,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<Vec<BuildResult>, String> {
    let mut dep_results = Vec::with_capacity(spec.inputs.len());
    for (idx, dep) in spec.inputs.iter().enumerate() {
        let dep_key = format!("input-{}-{}", idx, dep.name);
        let dep_tc_locked = if let Some(locked_env) = lock.and_then(|lf| lf.environments.get(&dep_key))
        {
            locked_env.clone()
        } else if let Some(ref tc) = dep.toolchain {
            if lock.is_some() && tc.domain.to_string() == toolchain_locked.domain {
                // Shared toolchain with parent build under --locked
                let mut tc_names: Vec<&str> = tc.packages.iter().map(|p| p.name.as_str()).collect();
                let mut parent_roots: Vec<&str> =
                    toolchain_locked.roots.iter().map(String::as_str).collect();
                tc_names.sort();
                parent_roots.sort();
                if tc_names == parent_roots {
                    toolchain_locked.clone()
                } else {
                    return Err(format!(
                        "missing locked toolchain '{}' for build input '{}' in graft.lock (re-run `graft lock`)",
                        dep_key, dep.name
                    ));
                }
            } else if lock.is_some() {
                return Err(format!(
                    "missing locked toolchain '{}' for build input '{}' in graft.lock (re-run `graft lock`)",
                    dep_key, dep.name
                ));
            } else {
                let idx_reg = registry::load_registry_index(&tc.domain, &store.root, false)?;
                let reqs: Vec<String> = tc.packages.iter().map(|p| p.name.clone()).collect();
                let resolved = solver::resolve(&idx_reg, &reqs)?;
                let pkgs = store.fetch_and_store_packages(&resolved.packages, 6)?;
                LockedEnv {
                    domain: tc.domain.to_string(),
                    provider: tc.domain.provider.clone(),
                    release: tc.domain.release.clone(),
                    arch: tc.domain.arch.clone(),
                    roots: resolved.roots,
                    packages: pkgs,
                    variant: None,
                }
            }
        } else {
            toolchain_locked.clone()
        };
        let dep_base = dep.source_dir.as_deref().unwrap_or(base_dir);
        let res = run_build_with_lock(dep, &dep_tc_locked, lock, dep_base, store, force_backend)?;
        dep_results.push(res);
    }
    Ok(dep_results)
}

/// Executes a declarative `build { ... }` recipe (recursively building any `build.inputs` DAG
/// dependencies first) inside a zero-patch siphoned toolchain FHS, caching by deterministic input
/// hash with **Content-Addressed (CA) early-cutoff invalidation**.
pub fn run_build(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<BuildResult, String> {
    run_build_with_lock(spec, toolchain_locked, None, base_dir, store, force_backend)
}

/// Like `run_build`, but replays upstream `build.inputs` toolchains strictly from `lock`
/// when provided (enabling 100% offline `--locked` multi-stage Build DAG execution).
pub fn run_build_with_lock(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    lock: Option<&Lockfile>,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<BuildResult, String> {
    run_build_with_options(
        spec,
        toolchain_locked,
        lock,
        base_dir,
        store,
        force_backend,
        false,
    )
}

/// Like `run_build_with_lock`, with `force_rebuild` to bypass the top-level build cache.
pub fn run_build_with_options(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    lock: Option<&Lockfile>,
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
    force_rebuild: bool,
) -> Result<BuildResult, String> {
    let dep_results = build_dep_inputs(spec, toolchain_locked, lock, base_dir, store, force_backend)?;

    run_build_with_inputs_opts(
        spec,
        toolchain_locked,
        &dep_results,
        base_dir,
        store,
        force_backend,
        force_rebuild,
    )
}

/// Executes `spec` given already-built upstream `dep_inputs`.
/// Downstream cache keys incorporate each dependency's **Content-Addressed output hash**
/// (`dep.output_ca_hash`), so upstream changes that produce identical artifacts trigger
/// early-cutoff cache hits without rebuilding downstream consumers.
pub fn run_build_with_inputs(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    dep_inputs: &[BuildResult],
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
) -> Result<BuildResult, String> {
    run_build_with_inputs_opts(
        spec,
        toolchain_locked,
        dep_inputs,
        base_dir,
        store,
        force_backend,
        false,
    )
}

fn run_build_with_inputs_opts(
    spec: &BuildSpec,
    toolchain_locked: &LockedEnv,
    dep_inputs: &[BuildResult],
    base_dir: &Path,
    store: &Store,
    force_backend: Option<IsolationBackend>,
    force_rebuild: bool,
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

    // Deterministic input build hash (uses dep.output_ca_hash for true early-cutoff caching!)
    let mut hasher = Sha256::new();
    hasher.update(b"GRAFT-BUILD-V3\n");
    hasher.update(spec.name.as_bytes());
    hasher.update(b"\n");
    hasher.update(tc_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(src_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(spec.run.rendered.as_bytes());
    for dep in dep_inputs {
        hasher.update(b"\nINPUT:");
        hasher.update(dep.name.as_bytes());
        hasher.update(b"=");
        hasher.update(dep.output_ca_hash.as_bytes());
    }
    if spec.network {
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

    let mut dep_build_hashes_set = std::collections::BTreeSet::new();
    let mut dep_env_hashes_set = std::collections::BTreeSet::new();
    let mut dep_pkg_shas_set = std::collections::BTreeSet::new();
    dep_env_hashes_set.insert(tc_hash.clone());
    for lp in &toolchain_locked.packages {
        dep_pkg_shas_set.insert(lp.sha256.clone());
    }
    for dep in dep_inputs {
        dep_build_hashes_set.insert(dep.input_hash.clone());
        for h in &dep.dep_build_hashes {
            dep_build_hashes_set.insert(h.clone());
        }
        for h in &dep.dep_env_hashes {
            dep_env_hashes_set.insert(h.clone());
        }
        for sha in &dep.dep_pkg_shas {
            dep_pkg_shas_set.insert(sha.clone());
        }
    }
    let dep_build_hashes: Vec<String> = dep_build_hashes_set.into_iter().collect();
    let dep_env_hashes: Vec<String> = dep_env_hashes_set.into_iter().collect();
    let dep_pkg_shas: Vec<String> = dep_pkg_shas_set.into_iter().collect();

    if !force_rebuild && ca_marker.exists() && out_dir.exists() {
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
            dep_build_hashes,
            dep_env_hashes,
            dep_pkg_shas,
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
    vars.entry("TZ".to_string()).or_insert_with(|| "UTC".to_string());
    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());

    let mounted_inputs: Vec<(String, String, PathBuf)> = dep_inputs
        .iter()
        .map(|d| {
            let safe_dir = sanitize_input_dir(&d.name);
            let env_key = format!("INPUT_{}", sanitize_env_ident(&d.name));
            (safe_dir, env_key, d.output_dir.clone())
        })
        .collect();

    let backend = force_backend.unwrap_or_else(runtime::detect_backend);
    eprintln!(
        "==> Building '{}' [input:{}] (backend: {})",
        spec.name,
        &input_hash[..12],
        backend.label()
    );
    eprintln!("    cmd: {}", spec.run.rendered);
    if !mounted_inputs.is_empty() {
        let names: Vec<&str> = mounted_inputs.iter().map(|(d, _, _)| d.as_str()).collect();
        eprintln!("    inputs: {:?} (CA early-cutoff enabled)", names);
    }
    if spec.network {
        eprintln!("    [warn] network access enabled for this build (impure, `network = true`)");
    }

    let status = match backend {
        IsolationBackend::Bubblewrap => {
            let src_in_sandbox = sandbox_src_path(src_abs.as_deref())?;
            vars.insert("OUT".to_string(), "/out".to_string());
            vars.insert("SRC".to_string(), src_in_sandbox);
            for (safe_dir, env_key, _) in &mounted_inputs {
                vars.insert(env_key.clone(), format!("/inputs/{}", safe_dir));
            }
            run_bwrap_build(
                &tc_rootfs,
                &tmp_work,
                &tmp_out,
                &mounted_inputs,
                &spec.run.rendered,
                &vars,
                spec.network,
            )?
        }
        IsolationBackend::UnshareChroot => {
            let src_in_sandbox = sandbox_src_path(src_abs.as_deref())?;
            vars.insert("OUT".to_string(), "/out".to_string());
            vars.insert("SRC".to_string(), src_in_sandbox);
            for (safe_dir, env_key, _) in &mounted_inputs {
                vars.insert(env_key.clone(), format!("/inputs/{}", safe_dir));
            }
            run_unshare_build(
                &tc_rootfs,
                &tmp_work,
                &tmp_out,
                &mounted_inputs,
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
            for (_, env_key, out_path) in &mounted_inputs {
                vars.insert(env_key.clone(), out_path.display().to_string());
            }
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
        dep_build_hashes,
        dep_env_hashes,
        dep_pkg_shas,
    })
}

pub fn sanitize_input_dir(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches('_');
    if trimmed.is_empty() {
        "input".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn sanitize_env_ident(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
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

fn build_sandbox_path(mounted_inputs: &[(String, String, PathBuf)]) -> String {
    let mut parts: Vec<String> = mounted_inputs
        .iter()
        .map(|(safe_dir, _, _)| format!("/inputs/{}/bin", safe_dir))
        .collect();
    parts.extend([
        "/usr/local/bin".to_string(),
        "/usr/bin".to_string(),
        "/bin".to_string(),
    ]);
    parts.join(":")
}

fn run_bwrap_build(
    tc_rootfs: &Path,
    work_dir: &Path,
    out_dir: &Path,
    mounted_inputs: &[(String, String, PathBuf)],
    script: &str,
    vars: &BTreeMap<String, String>,
    network: bool,
) -> Result<std::process::ExitStatus, String> {
    let mut cmd = std::process::Command::new("bwrap");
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

    for (safe_dir, _, host_out) in mounted_inputs {
        cmd.arg("--ro-bind")
            .arg(host_out)
            .arg(format!("/inputs/{}", safe_dir));
    }

    if network && Path::new("/etc/resolv.conf").exists() {
        cmd.arg("--ro-bind")
            .arg("/etc/resolv.conf")
            .arg("/etc/resolv.conf");
    }

    let guest_path = build_sandbox_path(mounted_inputs);
    cmd.arg("--clearenv")
        .arg("--setenv")
        .arg("PATH")
        .arg(&guest_path)
        .arg("--setenv")
        .arg("HOME")
        .arg("/tmp")
        .arg("--setenv")
        .arg("LANG")
        .arg("C.UTF-8")
        .arg("--setenv")
        .arg("GRAFT_ENV")
        .arg("1");
    if tc_rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file() {
        cmd.arg("--setenv")
            .arg("SSL_CERT_FILE")
            .arg("/etc/ssl/certs/ca-certificates.crt");
    }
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
    mounted_inputs: &[(String, String, PathBuf)],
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

    let mut inputs_mount = String::new();
    if !mounted_inputs.is_empty() {
        inputs_mount.push_str("\"$MOUNT\" -t tmpfs tmpfs \"$ROOT/inputs\"\n");
        for (safe_dir, _, host_out) in mounted_inputs {
            inputs_mount.push_str(&format!(
                "mkdir -p \"$ROOT/inputs/{dir}\"\n\
                 \"$MOUNT\" --bind {src} \"$ROOT/inputs/{dir}\"\n\
                 \"$MOUNT\" -o remount,bind,ro \"$ROOT/inputs/{dir}\" 2>/dev/null || true\n",
                dir = safe_dir,
                src = sh_quote(&host_out.display().to_string()),
            ));
        }
    }

    let guest_path = build_sandbox_path(mounted_inputs);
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
         {inputs}\
         {resolv}\
         export PATH={path}\n\
         exec \"$UNSHARE\" --root=\"$ROOT\" --wd=/work -- /bin/sh -eu -c \"$1\" graft-build\n",
        root = sh_quote(&tc_rootfs.display().to_string()),
        mount = sh_quote(&mount_bin.display().to_string()),
        unshare = sh_quote(&unshare_bin.display().to_string()),
        work = sh_quote(&work_dir.display().to_string()),
        out = sh_quote(&out_dir.display().to_string()),
        inputs = inputs_mount,
        resolv = resolv_mount,
        path = sh_quote(&guest_path),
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
        .env("LANG", "C.UTF-8")
        .env("GRAFT_ENV", "1");
    if tc_rootfs.join("etc/ssl/certs/ca-certificates.crt").is_file() {
        cmd.env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
    }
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

    #[test]
    fn sanitize_input_helpers_are_safe() {
        assert_eq!(sanitize_input_dir("my-codegen"), "my-codegen");
        assert_eq!(sanitize_input_dir("../evil/name"), "evil_name");
        assert_eq!(sanitize_env_ident("my-codegen"), "MY_CODEGEN");
    }
}
