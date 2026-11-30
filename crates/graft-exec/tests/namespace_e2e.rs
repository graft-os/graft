//! Launches a real `bwrap` sandbox through `graft-exec --spec`, with `$HOME`, the working
//! directory and `$XDG_RUNTIME_DIR` at paths that do not exist in the (read-only) rootfs.
//! Skipped when `bwrap`/user namespaces are unavailable or the host `/bin/sh` cannot be exposed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bwrap_usable() -> bool {
    Command::new("bwrap")
        .args(["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn sandbox_runs_with_home_cwd_and_runtime_dir_missing_from_rootfs() {
    if !bwrap_usable() {
        eprintln!("skipping: bwrap / unprivileged user namespaces unavailable");
        return;
    }
    // A shell that only needs `/nix/store` (NixOS) can run from a rootfs we fabricate here.
    let sh = fs::canonicalize("/bin/sh").unwrap_or_else(|_| PathBuf::from("/bin/sh"));
    if !sh.starts_with("/nix/store") {
        eprintln!("skipping: host /bin/sh is not self-contained in /nix/store");
        return;
    }

    let exe = env!("CARGO_BIN_EXE_graft-exec");
    let base =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ns-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let rootfs = base.join("rootfs");
    fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
    fs::create_dir_all(rootfs.join("etc")).unwrap();
    fs::write(rootfs.join("etc/marker"), "from-rootfs\n").unwrap();
    std::os::unix::fs::symlink(&sh, rootfs.join("usr/bin/sh")).unwrap();
    std::os::unix::fs::symlink("usr/bin", rootfs.join("bin")).unwrap();
    let home = base.join("home");
    let proj = home.join("proj");
    let rt = base.join("rt");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&rt).unwrap();

    let spec = format!(
        r#"{{"argv0":"sh","root_candidates":["{root}"],"mode":{{"kind":"namespace","target_rel":"usr/bin/sh","exec_candidates":[],"host_shell":false,"host_shell_args":[],"extra_ro_binds":["/nix"]}},"env_defaults":[],"binds":[]}}"#,
        root = rootfs.display()
    );
    let spec_path = base.join("sh.json");
    fs::write(&spec_path, spec).unwrap();

    let out = Command::new(exe)
        .arg("--spec")
        .arg(&spec_path)
        .arg("--")
        .arg("-c")
        .arg(
            "read m < /etc/marker; echo \"MARKER=$m\"; echo \"PWD=$(pwd)\"; \
             [ -d \"$HOME\" ] && echo HOME_OK; [ -d \"$XDG_RUNTIME_DIR\" ] && echo RT_OK; \
             echo probe > \"$HOME/proj/written\" && echo WRITE_OK; \
             echo \"LD=${LD_LIBRARY_PATH:-none}\"",
        )
        .current_dir(&proj)
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &rt)
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .expect("run graft-exec --spec");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        stdout,
        stderr
    );
    assert!(stdout.contains("MARKER=from-rootfs\n"), "{}", stdout);
    assert!(
        stdout.contains(&format!("PWD={}\n", proj.display())),
        "{}",
        stdout
    );
    assert!(stdout.contains("HOME_OK\n"), "{}", stdout);
    assert!(stdout.contains("RT_OK\n"), "{}", stdout);
    assert!(stdout.contains("WRITE_OK\n"), "{}", stdout);
    assert!(
        Path::new(&proj.join("written")).is_file(),
        "home bind must be writable"
    );
    if !Path::new("/proc/driver/nvidia/version").exists() {
        assert!(
            stdout.contains("LD=none\n"),
            "no env may be injected: {}",
            stdout
        );
    }
    // Rootfs stays untouched: no mount points were created in it.
    assert!(!rootfs.join("home").exists() && !rootfs.join("run").exists());

    let _ = fs::remove_dir_all(&base);
}
