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

    // `graft check` with no args defaults to `./graft.graft` (matching `graft init` instructions!)
    let check = Command::new(graft_bin())
        .arg("check")
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));

    // `graft eval --json` with no args also defaults to `./graft.graft`
    let eval_default = Command::new(graft_bin())
        .args(["eval", "--json"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(eval_default.status.success(), "{}", String::from_utf8_lossy(&eval_default.stderr));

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

#[test]
fn cli_lock_check_and_profile_diff_work_offline() {
    let tmp = temp_dir("lock-profile");
    let store = tmp.join("store");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();

    let graft_file = proj.join("graft.graft");
    fs::write(
        &graft_file,
        r#"
import debian from registry.debian { release = "trixie", arch = "x86_64" }
let default = shell {
    env = compose debian.{ bash, jq },
}
"#,
    )
    .unwrap();
    let lock_file = proj.join("graft.lock");

    // Missing lockfile -> `graft lock --check` fails cleanly
    let miss = Command::new(graft_bin())
        .args(["lock", "graft.graft", "--check", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(!miss.status.success());

    // Matching lockfile -> `graft lock --check` passes offline
    let matching_lock = r#"{
  "version": 1,
  "environments": {
    "primary": {
      "domain": "debian:trixie:x86_64",
      "provider": "debian",
      "release": "trixie",
      "arch": "x86_64",
      "roots": ["bash", "jq"],
      "packages": []
    }
  }
}"#;
    fs::write(&lock_file, matching_lock).unwrap();
    let ok = Command::new(graft_bin())
        .args(["lock", "graft.graft", "--check", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "lock --check should pass: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK:"));

    // Outdated lockfile -> `graft lock --check` fails cleanly
    fs::write(
        &graft_file,
        r#"
import debian from registry.debian { release = "trixie", arch = "x86_64" }
let default = shell {
    env = compose debian.{ bash, jq, curl },
}
"#,
    )
    .unwrap();
    let stale = Command::new(graft_bin())
        .args(["lock", "graft.graft", "--check", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("out of date"));

    // Profile self-install + remove + diff works offline
    let si = Command::new(graft_bin())
        .arg("self-install")
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(si.status.success(), "{}", String::from_utf8_lossy(&si.stderr));

    let rm = Command::new(graft_bin())
        .args(["remove", "graft"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(rm.status.success(), "{}", String::from_utf8_lossy(&rm.stderr));

    let diff = Command::new(graft_bin())
        .args(["profile", "diff", "1", "2"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        diff.status.success(),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_out = String::from_utf8_lossy(&diff.stdout);
    assert!(diff_out.contains("- graft"), "{}", diff_out);

    // `graft gc --keep-generations 1` prunes generation #1 and reclaims the removed `graft` binary
    let gc = Command::new(graft_bin())
        .args(["gc", "--keep-generations", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(gc.status.success(), "{}", String::from_utf8_lossy(&gc.stderr));
    let gc_out = String::from_utf8_lossy(&gc.stdout);
    assert!(gc_out.contains("Pruned profile generation(s): [1]"), "{}", gc_out);
    assert!(gc_out.contains("Removed packages : 1"), "{}", gc_out);

    // Offline mode refuses network fetches immediately and `store clean-cache` clears indices only
    let offline_search = Command::new(graft_bin())
        .args(["search", "jq"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(!offline_search.status.success());
    let off_err = String::from_utf8_lossy(&offline_search.stderr);
    assert!(off_err.contains("offline mode"), "{}", off_err);

    fs::create_dir_all(store.join("indices")).unwrap();
    fs::write(store.join("indices/fake-index.gz"), b"dummy-cache-bytes").unwrap();
    let clean = Command::new(graft_bin())
        .args(["store", "clean-cache"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));
    assert!(String::from_utf8_lossy(&clean.stdout).contains("Cleared 1 cached index file(s)"));
    assert!(!store.join("indices/fake-index.gz").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_json_outputs_are_valid_and_structured() {
    let root = manifest_dir();
    let tmp = temp_dir("json");
    let store = tmp.join("store");

    let eval_out = Command::new(graft_bin())
        .args(["eval", "--json"])
        .arg(root.join("examples/override.graft"))
        .output()
        .unwrap();
    assert!(
        eval_out.status.success(),
        "{}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    let eval_json: serde_json::Value = serde_json::from_slice(&eval_out.stdout).unwrap();
    assert_eq!(eval_json["updatedTag"], "ripgrep-15.0.0");

    let eval_hashes = Command::new(graft_bin())
        .args(["eval", "--json", "--hashes"])
        .arg(root.join("examples/override.graft"))
        .output()
        .unwrap();
    assert!(eval_hashes.status.success());
    let hashes_json: serde_json::Value = serde_json::from_slice(&eval_hashes.stdout).unwrap();
    assert!(hashes_json["updatedTag"]["ast_hash"].is_string());
    assert_eq!(hashes_json["updatedTag"]["value"], "ripgrep-15.0.0");

    for (args, expected_key) in [
        (vec!["doctor", "--json"], "active_backend"),
        (vec!["store", "--json"], "package_count"),
        (vec!["profile", "list", "--json"], "generations"),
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
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            v.get(expected_key).is_some(),
            "missing '{}' in {:?}",
            expected_key,
            v
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_home_switch_diff_rollback_and_prune_work_offline() {
    let tmp = temp_dir("home-cli");
    let store = tmp.join("store");
    let home_dir = tmp.join("fake-home");
    fs::create_dir_all(&home_dir).unwrap();
    // Pre-existing unmanaged dotfile to verify safe automatic backup
    fs::write(home_dir.join(".bashrc"), "# original user bashrc\n").unwrap();

    let cfg = tmp.join("home.graft");
    fs::write(
        &cfg,
        format!(
            r#"
let default = home {{
  username = "tester",
  home_dir = "{}",
  files = {{
    ".bashrc" = """
      # managed gen 1
      export MY_SHELL=graft
    """,
  }},
  vars = {{
    EDITOR = "vi",
  }},
}}
"#,
            home_dir.display()
        ),
    )
    .unwrap();

    // Dry-run does not touch fake-home
    let dry = Command::new(graft_bin())
        .args(["home", "switch", "--dry-run"])
        .arg(&cfg)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    assert!(!home_dir.join(".bashrc.graft-backup").exists());

    // Switch generation #1
    let sw1 = Command::new(graft_bin())
        .args(["home", "switch"])
        .arg(&cfg)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(sw1.status.success(), "{}", String::from_utf8_lossy(&sw1.stderr));
    assert!(home_dir.join(".bashrc.graft-backup").exists());
    assert!(fs::read_to_string(home_dir.join(".bashrc"))
        .unwrap()
        .contains("managed gen 1"));

    // Update config & switch generation #2
    fs::write(
        &cfg,
        format!(
            r#"
let default = home {{
  username = "tester",
  home_dir = "{}",
  files = {{
    ".bashrc" = """
      # managed gen 2
      export MY_SHELL=graft-v2
    """,
  }},
  vars = {{
    EDITOR = "nvim",
  }},
}}
"#,
            home_dir.display()
        ),
    )
    .unwrap();
    let sw2 = Command::new(graft_bin())
        .args(["home", "switch"])
        .arg(&cfg)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(sw2.status.success(), "{}", String::from_utf8_lossy(&sw2.stderr));
    assert!(fs::read_to_string(home_dir.join(".bashrc"))
        .unwrap()
        .contains("managed gen 2"));

    // Diff 1 -> 2 shows both file & env var change
    let diff = Command::new(graft_bin())
        .args(["home", "diff", "1", "2"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(diff.status.success(), "{}", String::from_utf8_lossy(&diff.stderr));
    let diff_out = String::from_utf8_lossy(&diff.stdout);
    assert!(diff_out.contains("EDITOR"), "{}", diff_out);
    assert!(diff_out.contains(".bashrc"), "{}", diff_out);

    // Rollback to #1 restores gen 1 dotfile
    let rb = Command::new(graft_bin())
        .args(["home", "rollback", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(rb.status.success(), "{}", String::from_utf8_lossy(&rb.stderr));
    assert!(fs::read_to_string(home_dir.join(".bashrc"))
        .unwrap()
        .contains("managed gen 1"));

    // Prune keeping 1 while active=#1 preserves BOTH active (#1) and newest (#2)!
    let pr1 = Command::new(graft_bin())
        .args(["home", "prune", "--keep", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(pr1.status.success(), "{}", String::from_utf8_lossy(&pr1.stderr));
    assert!(String::from_utf8_lossy(&pr1.stdout).contains("No old home generations"));

    // Switch back to #2 and prune keeping 1 -> removes #1 cleanly
    let rb2 = Command::new(graft_bin())
        .args(["home", "rollback", "2"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(rb2.status.success());
    let pr2 = Command::new(graft_bin())
        .args(["home", "prune", "--keep", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(pr2.status.success(), "{}", String::from_utf8_lossy(&pr2.stderr));
    assert!(String::from_utf8_lossy(&pr2.stdout).contains("Pruned 1 home generation(s): [1]"));

    // Lock `home.graft`, verify `--check`, and replay `home switch --locked` 100% offline!
    let lock_path = tmp.join("graft.lock");
    let lk = Command::new(graft_bin())
        .arg("lock")
        .arg(&cfg)
        .arg("-o")
        .arg(&lock_path)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(lk.status.success(), "{}", String::from_utf8_lossy(&lk.stderr));
    let lkc = Command::new(graft_bin())
        .args(["lock", "--check"])
        .arg(&cfg)
        .arg("-o")
        .arg(&lock_path)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(lkc.status.success(), "{}", String::from_utf8_lossy(&lkc.stderr));
    let sw_locked = Command::new(graft_bin())
        .args(["home", "switch", "--locked"])
        .arg(&cfg)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        sw_locked.status.success(),
        "{}",
        String::from_utf8_lossy(&sw_locked.stderr)
    );
    let hg_json = Command::new(graft_bin())
        .args(["home", "generations", "--json"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(hg_json.status.success());
    let parsed_hg: serde_json::Value = serde_json::from_slice(&hg_json.stdout).unwrap();
    assert_eq!(parsed_hg["current_generation"], 3);

    // Verify `graft completions` for bash, zsh, fish and error on unknown shell
    for sh in ["bash", "zsh", "fish"] {
        let comp = Command::new(graft_bin())
            .args(["completions", sh])
            .output()
            .unwrap();
        assert!(comp.status.success(), "completions {} failed", sh);
        let out = String::from_utf8_lossy(&comp.stdout);
        assert!(out.contains("develop") && out.contains("upgrade"), "{}", out);
    }
    let bad_comp = Command::new(graft_bin())
        .args(["completions", "tcsh"])
        .output()
        .unwrap();
    assert!(!bad_comp.status.success());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_check_emits_json_and_github_annotations() {
    let dir = temp_dir("check-format");
    let bad = dir.join("bad.graft");
    fs::write(&bad, "let ok = 1\nlet a = fitler(\\x -> true, [1])\n").unwrap();
    let good = manifest_dir().join("examples/override.graft");

    let out = Command::new(graft_bin())
        .args(["check", "--format", "json"])
        .arg(&bad)
        .arg(&good)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert_eq!(v["errors"], 1);
    let d = &v["files"][0]["diagnostics"][0];
    assert_eq!(d["line"], 2);
    assert_eq!(d["column"], 9);
    assert_eq!(d["end_column"], 15);
    assert_eq!(d["message"], "undefined variable 'fitler'");
    assert_eq!(d["help"], "did you mean 'filter'?");
    assert_eq!(v["files"][1]["ok"], true);
    assert!(v["files"][1]["types"]["basePkg"].is_string());

    let out = Command::new(graft_bin())
        .args(["check", "--format", "github"])
        .arg(&bad)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("::error file=") && stdout.contains(",line=2,col=9,endLine=2,endColumn=15,title=graft type error::undefined variable 'fitler'%0Ahelp: did you mean 'filter'?"),
        "{}",
        stdout
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Every ```ml block in docs/language.md must type-check and evaluate.
#[test]
fn language_reference_examples_evaluate() {
    let doc = fs::read_to_string(manifest_dir().join("docs/language.md")).unwrap();
    let dir = temp_dir("doc-examples");
    fs::copy(manifest_dir().join("examples/common.graft"), dir.join("common.graft")).unwrap();
    // The `repos` example references a vendor key relative to the file.
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::copy(manifest_dir().join("examples/keys/docker.asc"), dir.join("keys/docker.asc")).unwrap();
    let mut count = 0;
    for (i, block) in doc.split("```ml\n").skip(1).enumerate() {
        let code = block.split("```").next().unwrap();
        let file = dir.join(format!("block{}.graft", i));
        fs::write(&file, code).unwrap();
        let out = Command::new(graft_bin()).arg("eval").arg(&file).output().unwrap();
        assert!(
            out.status.success(),
            "docs/language.md block {} failed:\n{}\n{}",
            i,
            code,
            String::from_utf8_lossy(&out.stderr)
        );
        count += 1;
    }
    assert!(count >= 5, "expected the reference to contain examples");
    let _ = fs::remove_dir_all(&dir);
}
