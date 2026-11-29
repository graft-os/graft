use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn graft_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graft"))
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "graft-itest-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_check_passes_all_valid_examples_and_rejects_type_error() {
    let root = manifest_dir();
    for rel in [
        "graft.graft",
        "examples/devshell.graft",
        "examples/custom_build.graft",
        "examples/run_app.graft",
        "examples/cross_distro.graft",
        "examples/build_dag.graft",
        "examples/override.graft",
        "examples/module_match.graft",
    ] {
        let out = Command::new(graft_bin())
            .arg("check")
            .arg(root.join(rel))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "graft check {} failed:\nstdout: {}\nstderr: {}",
            rel,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let bad = Command::new(graft_bin())
        .arg("check")
        .arg(root.join("examples/type_error.graft"))
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("ABI domain mismatch"), "{}", stderr);
}

#[test]
fn cli_eval_hashes_and_typo_diagnostics() {
    let root = manifest_dir();
    let out = Command::new(graft_bin())
        .args(["eval", "--hashes"])
        .arg(root.join("examples/override.graft"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("updatedTag : String"), "{}", stdout);
    assert!(stdout.contains("[ast:"), "{}", stdout);

    // Verify "did you mean" hint + multibyte UTF-8 rendering never panics
    let tmp = temp_dir("typo");
    let bad_file = tmp.join("typo.graft");
    fs::write(
        &bad_file,
        "-- 한국어 주석 테스트\nimport debian from registry.debian {}\nlet x = deban.jq\n",
    )
    .unwrap();
    let res = Command::new(graft_bin())
        .arg("check")
        .arg(&bad_file)
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("did you mean 'debian'"), "{}", stderr);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_init_doctor_store_profile_home_and_gc_work_offline() {
    let tmp = temp_dir("offline");
    let store = tmp.join("store");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("pyproject.toml"), "[project]\nname='demo'\n").unwrap();

    // `graft init` auto-detects Python template and passes `graft check`
    let init = Command::new(graft_bin())
        .arg("init")
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    assert!(String::from_utf8_lossy(&init.stdout).contains("Python Debian Trixie"));

    let check = Command::new(graft_bin())
        .args(["check", "graft.graft"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));

    // Refuses overwrite without --force
    let init2 = Command::new(graft_bin())
        .arg("init")
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(!init2.status.success());

    // `doctor`, `store`, `store verify`, `profile list`, `home generations`, `gc --dry-run`
    for args in [
        vec!["doctor"],
        vec!["store"],
        vec!["store", "verify"],
        vec!["profile", "list"],
        vec!["home", "generations"],
        vec!["gc", "--dry-run"],
    ] {
        let out = Command::new(graft_bin())
            .args(&args)
            .env("GRAFT_STORE", &store)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "graft {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
