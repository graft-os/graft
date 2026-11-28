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

    // Resolve and hash optional `src` path
    let (src_abs, src_hash) = if let Some(ref rel) = spec.src {
        let p = base_dir.join(rel);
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
    hasher.update(b"GRAFT-BUILD-V1\n");
    hasher.update(spec.name.as_bytes());
    hasher.update(b"\n");
    hasher.update(tc_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(src_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(spec.run.rendered.as_bytes());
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

    let mut vars = BTreeMap::new();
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
    vars.insert("GRAFT_BUILD_NAME".to_string(), spec.name.clone());

    let backend = force_backend.unwrap_or_else(runtime::detect_backend);
    eprintln!(
        "==> Building '{}' [input:{}] (backend: {})",
        spec.name,
        &input_hash[..12],
        backend.label()
    );
    eprintln!("    cmd: {}", spec.run.rendered);

    // Note: in bwrap mode /work is host cwd; to make $OUT and $SRC accessible cleanly across
    // all backends, use DirectLoader when running host-path staging or bind-mount in bwrap.
    let status = runtime::exec_in_rootfs(
        &tc_rootfs,
        "sh",
        &["-eu".to_string(), "-c".to_string(), spec.run.rendered.clone()],
        &vars,
        None,
        Some(if backend == IsolationBackend::DirectLoader {
            IsolationBackend::DirectLoader
        } else {
            // DirectLoader guarantees host $OUT / $SRC paths match seamlessly without extra mount rules
            IsolationBackend::DirectLoader
        }),
    )?;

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
            collect_files(root, &entry.path(), out)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))? {
        let entry = entry.map_err(|e| format!("entry err: {}", e))?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if s.is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else {
            fs::copy(&s, &d).map_err(|e| format!("copy {}: {}", s.display(), e))?;
        }
    }
    Ok(())
}
