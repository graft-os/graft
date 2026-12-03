pub mod exec;
pub mod home_files;
pub mod install;
pub mod lang_tools;
pub mod resolve;
pub mod world;
pub mod yolo;

use graft::lang;
use graft::lang::eval::Value;
use std::fs;
use std::path::{Path, PathBuf};

thread_local! {
    /// The .graft file the current command evaluated, used to point resolution errors at it.
    static CURRENT_SOURCE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub fn set_current_source(path: PathBuf) {
    CURRENT_SOURCE.with(|c| *c.borrow_mut() = Some(path));
}

pub fn annotate_current_source_error(msg: String) -> String {
    let annotated = CURRENT_SOURCE.with(|c| {
        let path = c.borrow().clone()?;
        let src = fs::read_to_string(&path).ok()?;
        lang::annotate_resolution_error(&msg, &path.display().to_string(), &src)
    });
    annotated.unwrap_or(msg)
}

pub fn read_source(file: &Path) -> Result<String, String> {
    fs::read_to_string(file).map_err(|e| format!("failed reading {}: {}", file.display(), e))
}

/// Default lockfile path for a `.graft` recipe: `graft.lock` in the recipe's directory.
pub fn default_lock_path(recipe: &Path) -> PathBuf {
    match recipe.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join("graft.lock"),
        _ => PathBuf::from("graft.lock"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMode {
    Develop,
    Run,
    Build,
    Lock,
}

pub fn eval_target(
    file: &Path,
    target: Option<&str>,
    prefer_build: bool,
) -> Result<(String, Value), String> {
    eval_target_with_priority(
        file,
        target,
        if prefer_build {
            TargetMode::Build
        } else {
            TargetMode::Develop
        },
    )
}

pub fn eval_target_with_priority(
    file: &Path,
    target: Option<&str>,
    mode: TargetMode,
) -> Result<(String, Value), String> {
    let src = read_source(file)?;
    let filename = file.display().to_string();
    set_current_source(file.to_path_buf());
    let (_, output) =
        lang::check_and_eval_file(&src, file).map_err(|d| d.render(&filename, &src))?;

    if let Some(name) = target {
        let val = output
            .bindings
            .get(name)
            .cloned()
            .ok_or_else(|| format!("binding '{}' not found in {}", name, filename))?;
        return Ok((name.to_string(), val));
    }

    if matches!(mode, TargetMode::Develop) {
        // For `graft develop` / `graft env` / `graft task`, prefer an explicit `Shell` binding
        // (`default` if it is a Shell, else `dev`, else first Shell) so a single `graft.graft`
        // can define both `let default = build { ... }` and `let dev = shell { ... }`.
        if let Some(v) = output.bindings.get("default") {
            if matches!(v, Value::Shell(_)) {
                return Ok(("default".to_string(), v.clone()));
            }
        }
        if let Some(v) = output.bindings.get("dev") {
            if matches!(v, Value::Shell(_)) {
                return Ok(("dev".to_string(), v.clone()));
            }
        }
        for (k, v) in &output.bindings {
            if matches!(v, Value::Shell(_)) {
                return Ok((k.clone(), v.clone()));
            }
        }
    }

    if let Some(v) = output.bindings.get("default") {
        let matches_default = match mode {
            TargetMode::Build => matches!(v, Value::Build(_)),
            TargetMode::Develop => matches!(
                v,
                Value::Shell(_) | Value::Build(_) | Value::Env(_) | Value::App(_) | Value::Pkg(_)
            ),
            TargetMode::Run => matches!(
                v,
                Value::Build(_) | Value::App(_) | Value::Pkg(_) | Value::Shell(_) | Value::Env(_)
            ),
            TargetMode::Lock => matches!(
                v,
                Value::Shell(_)
                    | Value::Build(_)
                    | Value::Env(_)
                    | Value::App(_)
                    | Value::Pkg(_)
                    | Value::Home(_)
            ),
        };
        if matches_default {
            return Ok(("default".to_string(), v.clone()));
        }
    }

    match mode {
        TargetMode::Build => {
            for (k, v) in &output.bindings {
                if matches!(v, Value::Build(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
        TargetMode::Develop => {
            // Priority: Shell -> Build -> Env -> App -> Pkg
            for (k, v) in &output.bindings {
                if matches!(v, Value::Shell(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
            for (k, v) in &output.bindings {
                if matches!(
                    v,
                    Value::Build(_) | Value::Env(_) | Value::App(_) | Value::Pkg(_)
                ) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
        TargetMode::Run => {
            // Priority: Build/App/Pkg -> Shell/Env
            for (k, v) in &output.bindings {
                if matches!(v, Value::Build(_) | Value::App(_) | Value::Pkg(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
            for (k, v) in &output.bindings {
                if matches!(v, Value::Shell(_) | Value::Env(_)) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
        TargetMode::Lock => {
            for (k, v) in &output.bindings {
                if matches!(
                    v,
                    Value::Shell(_)
                        | Value::Build(_)
                        | Value::Env(_)
                        | Value::App(_)
                        | Value::Pkg(_)
                        | Value::Home(_)
                ) {
                    return Ok((k.clone(), v.clone()));
                }
            }
        }
    }

    Err(format!(
        "no matching runnable binding found in {} (define `let default = ...` or pass `--target <name>` / `#<name>`)",
        filename
    ))
}

pub fn create_out_link(link_path: &Path, target_dir: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir out-link parent {}: {}", parent.display(), e))?;
    }
    if let Ok(meta) = link_path.symlink_metadata() {
        if !meta.file_type().is_symlink() {
            return Err(format!(
                "out-link '{}' already exists and is not a symlink",
                link_path.display()
            ));
        }
    }
    let abs_target = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    let tmp = link_path.with_extension(format!("graft-tmp-{}", std::process::id()));
    if tmp.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&tmp);
    }
    std::os::unix::fs::symlink(&abs_target, &tmp)
        .map_err(|e| format!("symlink {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, link_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit out-link {}: {}", link_path.display(), e)
    })?;
    Ok(())
}
