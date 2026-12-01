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
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(String::from_utf8_lossy(&init.stdout).contains("Python Debian Trixie"));

    // `graft check` with no args defaults to `./graft.graft` (matching `graft init` instructions!)
    let check = Command::new(graft_bin())
        .arg("check")
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );

    // `graft eval --json` with no args also defaults to `./graft.graft`
    let eval_default = Command::new(graft_bin())
        .args(["eval", "--json"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        eval_default.status.success(),
        "{}",
        String::from_utf8_lossy(&eval_default.stderr)
    );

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
    assert!(
        si.status.success(),
        "{}",
        String::from_utf8_lossy(&si.stderr)
    );

    let rm = Command::new(graft_bin())
        .args(["remove", "graft"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        rm.status.success(),
        "{}",
        String::from_utf8_lossy(&rm.stderr)
    );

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
    assert!(
        gc.status.success(),
        "{}",
        String::from_utf8_lossy(&gc.stderr)
    );
    let gc_out = String::from_utf8_lossy(&gc.stdout);
    assert!(
        gc_out.contains("Pruned profile generation(s): [1]"),
        "{}",
        gc_out
    );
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
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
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
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(!home_dir.join(".bashrc.graft-backup").exists());

    // Switch generation #1
    let sw1 = Command::new(graft_bin())
        .args(["home", "switch"])
        .arg(&cfg)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        sw1.status.success(),
        "{}",
        String::from_utf8_lossy(&sw1.stderr)
    );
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
    assert!(
        sw2.status.success(),
        "{}",
        String::from_utf8_lossy(&sw2.stderr)
    );
    assert!(fs::read_to_string(home_dir.join(".bashrc"))
        .unwrap()
        .contains("managed gen 2"));

    // Diff 1 -> 2 shows both file & env var change
    let diff = Command::new(graft_bin())
        .args(["home", "diff", "1", "2"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        diff.status.success(),
        "{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let diff_out = String::from_utf8_lossy(&diff.stdout);
    assert!(diff_out.contains("EDITOR"), "{}", diff_out);
    assert!(diff_out.contains(".bashrc"), "{}", diff_out);

    // Rollback to #1 restores gen 1 dotfile
    let rb = Command::new(graft_bin())
        .args(["home", "rollback", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        rb.status.success(),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    assert!(fs::read_to_string(home_dir.join(".bashrc"))
        .unwrap()
        .contains("managed gen 1"));

    // Prune keeping 1 while active=#1 preserves BOTH active (#1) and newest (#2)!
    let pr1 = Command::new(graft_bin())
        .args(["home", "prune", "--keep", "1"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        pr1.status.success(),
        "{}",
        String::from_utf8_lossy(&pr1.stderr)
    );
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
    assert!(
        pr2.status.success(),
        "{}",
        String::from_utf8_lossy(&pr2.stderr)
    );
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
    assert!(
        lk.status.success(),
        "{}",
        String::from_utf8_lossy(&lk.stderr)
    );
    let lkc = Command::new(graft_bin())
        .args(["lock", "--check"])
        .arg(&cfg)
        .arg("-o")
        .arg(&lock_path)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        lkc.status.success(),
        "{}",
        String::from_utf8_lossy(&lkc.stderr)
    );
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
        assert!(
            out.contains("develop") && out.contains("upgrade"),
            "{}",
            out
        );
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
    fs::copy(
        manifest_dir().join("examples/common.graft"),
        dir.join("common.graft"),
    )
    .unwrap();
    // The `repos` example references a vendor key relative to the file.
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::copy(
        manifest_dir().join("examples/keys/docker.asc"),
        dir.join("keys/docker.asc"),
    )
    .unwrap();
    let mut count = 0;
    for (i, block) in doc.split("```ml\n").skip(1).enumerate() {
        let code = block.split("```").next().unwrap();
        let file = dir.join(format!("block{}.graft", i));
        fs::write(&file, code).unwrap();
        let out = Command::new(graft_bin())
            .arg("eval")
            .arg(&file)
            .output()
            .unwrap();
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

fn make_targz(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    {
        let mut tar = tar::Builder::new(&mut enc);
        for (path, mode, body) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            h.set_mode(*mode);
            h.set_cksum();
            tar.append_data(&mut h, path, *body).unwrap();
        }
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

/// End-to-end lifecycle test against a local loopback mock Alpine HTTP mirror:
/// `graft lock` (pooled HTTP + streaming download/extraction) -> `graft lock --check` ->
/// `graft store verify` -> offline `GRAFT_OFFLINE=1` `graft tree --why` ->
/// offline `graft install --locked` -> `graft profile list --json` -> `graft gc`.
#[test]
fn cli_mock_http_e2e_lock_verify_offline_install_and_gc() {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let base_apk = make_targz(&[
        ("usr/bin/base-tool", 0o755, b"#!/bin/sh\necho base-ok\n"),
        ("bin/sh", 0o755, b"\x7fELF-static-sh-stub"),
        (
            "lib/ld-musl-x86_64.so.1",
            0o755,
            b"\x7fELF-musl-loader-stub",
        ),
    ]);
    let app_apk = make_targz(&[("usr/bin/app-tool", 0o755, b"#!/bin/sh\necho app-ok\n")]);

    let main_index_text = format!(
        "C:Q1base==\nP:base-tool\nV:1.0-r0\nA:x86_64\nS:{}\nI:4096\nT:Base helper tool\nL:MIT\n\n\
         C:Q1app==\nP:app-tool\nV:2.0-r0\nA:x86_64\nS:{}\nI:4096\nT:App depending on base\nL:MIT\nD:base-tool\n\n",
        base_apk.len(),
        app_apk.len()
    );
    let main_index_gz = make_targz(&[("APKINDEX", 0o644, main_index_text.as_bytes())]);
    let community_index_gz = make_targz(&[("APKINDEX", 0o644, b"")]);

    let mut routes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    routes.insert(
        "/v3.21/main/x86_64/APKINDEX.tar.gz".to_string(),
        main_index_gz,
    );
    routes.insert(
        "/v3.21/community/x86_64/APKINDEX.tar.gz".to_string(),
        community_index_gz,
    );
    routes.insert(
        "/v3.21/main/x86_64/base-tool-1.0-r0.apk".to_string(),
        base_apk,
    );
    routes.insert(
        "/v3.21/main/x86_64/app-tool-2.0-r0.apk".to_string(),
        app_apk,
    );

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("skipping mock-http test (cannot bind loopback: {})", e);
            return;
        }
    };
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let routes = Arc::new(routes);
    let routes_srv = Arc::clone(&routes);

    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let routes = Arc::clone(&routes_srv);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let Ok(mut writer) = stream.try_clone() else {
                            return;
                        };
                        let mut reader = BufReader::new(stream);
                        // Handle multiple keep-alive requests on one connection.
                        loop {
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                            loop {
                                let mut hdr = String::new();
                                match reader.read_line(&mut hdr) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                    Ok(_) => {}
                                }
                            }
                            if let Some(body) = routes.get(&path) {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    body.len()
                                );
                                if writer.write_all(head.as_bytes()).is_err()
                                    || writer.write_all(body).is_err()
                                    || writer.flush().is_err()
                                {
                                    break;
                                }
                            } else {
                                let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = writer.write_all(head.as_bytes());
                                let _ = writer.flush();
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = temp_dir("mock-http-e2e");
    let store = tmp.join("store");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();

    let graft_file = proj.join("graft.graft");
    fs::write(
        &graft_file,
        "import alpine from registry.alpine { release = \"3.21\", arch = \"x86_64\" }\n\
         let default = alpine.app-tool\n",
    )
    .unwrap();
    let lock_file = proj.join("graft.lock");
    let mirror_url = format!("http://{}", addr);

    // 1. `graft lock` fetches indices + streams both .apk packages into CAS
    let lock_out = Command::new(graft_bin())
        .args(["lock", "graft.graft", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_ALPINE_MIRROR", &mirror_url)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "graft lock failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lock_out.stdout),
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(lock_file.is_file());

    // Shut down mock server — everything from here runs 100% offline!
    stop.store(true, Ordering::Relaxed);
    let _ = server.join();

    // 2. `graft lock --check` succeeds offline
    let check_out = Command::new(graft_bin())
        .args(["lock", "graft.graft", "--check", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "graft lock --check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 3. `graft store verify` verifies every streamed CAS blob on disk
    let verify_out = Command::new(graft_bin())
        .args(["store", "verify"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "graft store verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("Corrupted objects : 0")
            && !verify_stdout.contains("Objects checked   : 0"),
        "{}",
        verify_stdout
    );

    // 4. `graft tree --why base-tool` works offline from cached index
    let tree_out = Command::new(graft_bin())
        .args(["tree", "graft.graft", "--why", "base-tool"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_ALPINE_MIRROR", &mirror_url)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        tree_out.status.success(),
        "graft tree --why failed: {}",
        String::from_utf8_lossy(&tree_out.stderr)
    );
    let tree_stdout = String::from_utf8_lossy(&tree_out.stdout);
    assert!(
        tree_stdout.contains("app-tool") && tree_stdout.contains("base-tool"),
        "{}",
        tree_stdout
    );

    // 5. `graft install --locked` installs from CAS completely offline
    let inst_out = Command::new(graft_bin())
        .args(["install", "graft.graft", "--locked"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "graft install --locked failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inst_out.stdout),
        String::from_utf8_lossy(&inst_out.stderr)
    );

    // 6. `graft profile list --json` records the installed package and `graft gc` preserves it
    let plist = Command::new(graft_bin())
        .args(["profile", "list", "--json"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(plist.status.success());
    let plist_json: serde_json::Value = serde_json::from_slice(&plist.stdout).unwrap();
    assert_eq!(plist_json["current_generation"], 1);

    let gc_out = Command::new(graft_bin())
        .args(["gc"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(gc_out.status.success());
    let gc_stdout = String::from_utf8_lossy(&gc_out.stdout);
    assert!(gc_stdout.contains("Removed packages : 0"), "{}", gc_stdout);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_mock_http_e2e_fedora_opensuse_and_void() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let make_cpio_entry = |name: &str, mode: u32, ino: u32, data: &[u8]| -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let namesize = name_bytes.len() + 1;
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            ino,
            mode,
            0u32,
            0u32,
            1u32,
            0u32,
            data.len() as u32,
            1u32,
            1u32,
            0u32,
            0u32,
            namesize as u32,
            0u32
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    };

    let make_rpm = |bin_name: &str, content: &[u8]| -> Vec<u8> {
        let mut cpio = Vec::new();
        cpio.extend(make_cpio_entry("./usr/bin", 0o040755, 1, &[]));
        cpio.extend(make_cpio_entry(
            &format!("./usr/bin/{}", bin_name),
            0o100755,
            2,
            content,
        ));
        cpio.extend(make_cpio_entry("TRAILER!!!", 0, 0, &[]));

        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        // Signature header (0 entries, 0 bytes)
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        rpm.extend_from_slice(&0u32.to_be_bytes());
        rpm.extend_from_slice(&0u32.to_be_bytes());
        // Main header (0 entries, 0 bytes)
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        rpm.extend_from_slice(&0u32.to_be_bytes());
        rpm.extend_from_slice(&0u32.to_be_bytes());

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&cpio).unwrap();
        rpm.extend_from_slice(&gz.finish().unwrap());
        rpm
    };

    let make_targz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                builder.append_data(&mut hdr, path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    };

    let gzip_bytes = |data: &[u8]| -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    };

    let sha256_hex = |data: &[u8]| -> String { hex::encode(Sha256::digest(data)) };

    // 1. Fedora synthetic repo (releases/42/Everything/x86_64/os)
    let fed_rpm = make_rpm("fed-hello", b"#!/bin/sh\necho fedora\n");
    let fed_rpm_sha = sha256_hex(&fed_rpm);
    let fed_primary_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>fed-hello</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="1.0.0" rel="1.fc42"/>
    <checksum type="sha256" pkgid="YES">{sha}</checksum>
    <summary>Fedora test tool</summary>
    <size package="{sz}" installed="{sz}"/>
    <location href="Packages/f/fed-hello-1.0.0-1.fc42.x86_64.rpm"/>
    <format>
      <rpm:license>MIT</rpm:license>
      <rpm:sourcerpm>fed-hello-1.0.0-1.fc42.src.rpm</rpm:sourcerpm>
    </format>
  </package>
</metadata>"#,
        sha = fed_rpm_sha,
        sz = fed_rpm.len()
    );
    let fed_primary_gz = gzip_bytes(fed_primary_xml.as_bytes());
    let fed_primary_sha = sha256_hex(&fed_primary_gz);
    let fed_repomd = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="primary">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/primary.xml.gz"/>
  </data>
</repomd>"#,
        fed_primary_sha
    );

    // 2. openSUSE synthetic repo (tumbleweed/repo/oss)
    let suse_rpm = make_rpm("suse-tool", b"#!/bin/sh\necho opensuse\n");
    let suse_rpm_sha = sha256_hex(&suse_rpm);
    let suse_primary_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>suse-tool</name>
    <arch>x86_64</arch>
    <version epoch="0" ver="2.3.4" rel="1.1"/>
    <checksum type="sha256" pkgid="YES">{sha}</checksum>
    <summary>openSUSE test tool</summary>
    <size package="{sz}" installed="{sz}"/>
    <location href="x86_64/suse-tool-2.3.4-1.1.x86_64.rpm"/>
    <format>
      <rpm:license>Apache-2.0</rpm:license>
      <rpm:sourcerpm>suse-tool-2.3.4-1.1.src.rpm</rpm:sourcerpm>
    </format>
  </package>
</metadata>"#,
        sha = suse_rpm_sha,
        sz = suse_rpm.len()
    );
    let suse_primary_gz = gzip_bytes(suse_primary_xml.as_bytes());
    let suse_primary_sha = sha256_hex(&suse_primary_gz);
    let suse_repomd = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="primary">
    <checksum type="sha256">{}</checksum>
    <location href="repodata/primary.xml.gz"/>
  </data>
</repomd>"#,
        suse_primary_sha
    );

    // 3. Void Linux synthetic repo (current/x86_64-repodata + .xbps)
    let void_xbps = make_targz(&[
        ("props.plist", b"<plist/>"),
        ("usr/bin/void-tool", b"#!/bin/sh\necho void\n"),
    ]);
    let void_xbps_sha = sha256_hex(&void_xbps);
    let void_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>void-tool</key>
  <dict>
    <key>architecture</key>
    <string>x86_64</string>
    <key>filename-sha256</key>
    <string>{sha}</string>
    <key>filename-size</key>
    <integer>{sz}</integer>
    <key>installed_size</key>
    <integer>{sz}</integer>
    <key>license</key>
    <string>MIT</string>
    <key>pkgver</key>
    <string>void-tool-3.1.0_1</string>
    <key>short_desc</key>
    <string>Void test tool</string>
  </dict>
</dict>
</plist>"#,
        sha = void_xbps_sha,
        sz = void_xbps.len()
    );
    let void_repodata = make_targz(&[("index.plist", void_plist.as_bytes())]);

    let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
    routes.insert(
        "/archive/releases/42/Everything/x86_64/os/repodata/repomd.xml".into(),
        fed_repomd.into_bytes(),
    );
    routes.insert(
        "/archive/releases/42/Everything/x86_64/os/repodata/primary.xml.gz".into(),
        fed_primary_gz,
    );
    routes.insert(
        "/archive/releases/42/Everything/x86_64/os/Packages/f/fed-hello-1.0.0-1.fc42.x86_64.rpm"
            .into(),
        fed_rpm,
    );
    routes.insert(
        "/tumbleweed/repo/oss/repodata/repomd.xml".into(),
        suse_repomd.into_bytes(),
    );
    routes.insert(
        "/tumbleweed/repo/oss/repodata/primary.xml.gz".into(),
        suse_primary_gz,
    );
    routes.insert(
        "/tumbleweed/repo/oss/x86_64/suse-tool-2.3.4-1.1.x86_64.rpm".into(),
        suse_rpm,
    );
    routes.insert("/current/x86_64-repodata".into(), void_repodata);
    // Sign the .xbps like Void does (`.sig2`: RSA over SHA-256) with a throwaway key.
    let void_pubkey = tmp_sign_dir().and_then(|dir| {
        let openssl = which("openssl")?;
        let key = dir.join("void.key");
        let pubkey = dir.join("void.pub.pem");
        let pkg = dir.join("void-tool.xbps");
        let sig = dir.join("void-tool.xbps.sig2");
        fs::write(&pkg, &void_xbps).ok()?;
        let ok = |args: &[&std::ffi::OsStr]| {
            Command::new(&openssl)
                .args(args)
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        let signed = ok(&[
            "genpkey".as_ref(),
            "-algorithm".as_ref(),
            "RSA".as_ref(),
            "-pkeyopt".as_ref(),
            "rsa_keygen_bits:2048".as_ref(),
            "-out".as_ref(),
            key.as_os_str(),
        ]) && ok(&[
            "pkey".as_ref(),
            "-in".as_ref(),
            key.as_os_str(),
            "-pubout".as_ref(),
            "-out".as_ref(),
            pubkey.as_os_str(),
        ]) && ok(&[
            "dgst".as_ref(),
            "-sha256".as_ref(),
            "-sign".as_ref(),
            key.as_os_str(),
            "-out".as_ref(),
            sig.as_os_str(),
            pkg.as_os_str(),
        ]);
        signed.then(|| (pubkey, fs::read(&sig).unwrap()))
    });
    if let Some((_, sig)) = &void_pubkey {
        routes.insert(
            "/current/void-tool-3.1.0_1.x86_64.xbps.sig2".into(),
            sig.clone(),
        );
    }
    routes.insert("/current/void-tool-3.1.0_1.x86_64.xbps".into(), void_xbps);

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("skipping mock-http test (cannot bind loopback: {})", e);
            return;
        }
    };
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let routes = Arc::new(routes);
    let routes_srv = Arc::clone(&routes);

    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let routes = Arc::clone(&routes_srv);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let Ok(mut writer) = stream.try_clone() else {
                            return;
                        };
                        let mut reader = BufReader::new(stream);
                        loop {
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                            loop {
                                let mut hdr = String::new();
                                match reader.read_line(&mut hdr) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                    Ok(_) => {}
                                }
                            }
                            if let Some(body) = routes.get(&path) {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    body.len()
                                );
                                if writer.write_all(head.as_bytes()).is_err()
                                    || writer.write_all(body).is_err()
                                    || writer.flush().is_err()
                                {
                                    break;
                                }
                            } else {
                                let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = writer.write_all(head.as_bytes());
                                let _ = writer.flush();
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = temp_dir("mock-fedora-suse-void");
    let store = tmp.join("store");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();

    fs::write(
        proj.join("graft.graft"),
        r#"
import fedora from registry.fedora { release = "42", arch = "x86_64" }
import suse from registry.opensuse { release = "tumbleweed", arch = "x86_64" }
import void from registry.void { release = "glibc", arch = "x86_64" }

let default = shell {
  env = compose [ fedora.fed-hello ],
  tools = [ isolate suse.suse-tool, isolate void.void-tool ],
}
"#,
    )
    .unwrap();

    let mirror_url = format!("http://{}", addr);
    let mut lock_cmd = Command::new(graft_bin());
    lock_cmd
        .args(["lock", "graft.graft", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        // Fedora 42 only exists on the archive mirror: exercises the end-of-life fallback.
        .env("GRAFT_FEDORA_MIRROR", &mirror_url)
        .env(
            "GRAFT_FEDORA_ARCHIVE_MIRROR",
            format!("{}/archive", mirror_url),
        )
        .env("GRAFT_OPENSUSE_MIRROR", &mirror_url)
        .env("GRAFT_VOID_MIRROR", &mirror_url);
    match &void_pubkey {
        Some((pubkey, _)) => {
            lock_cmd.env("GRAFT_VOID_PUBKEY", pubkey);
        }
        // Without openssl, graft degrades Void signature checks to a warning.
        None => eprintln!("openssl unavailable: Void signature path not exercised"),
    }
    let lock_out = lock_cmd.output().unwrap();
    let lock_stderr = String::from_utf8_lossy(&lock_out.stderr);
    assert!(
        lock_out.status.success(),
        "graft lock failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lock_out.stdout),
        lock_stderr
    );
    // A failed signature aborts `graft lock`, so success means the .sig2 verified.
    if void_pubkey.is_some() {
        assert!(
            !lock_stderr.contains("Void package signatures NOT verified"),
            "{}",
            lock_stderr
        );
    }
    assert!(
        lock_stderr.contains("/archive/releases/42/"),
        "expected the Fedora archive fallback to be used:\n{}",
        lock_stderr
    );

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();

    // Verify all 3 distros locked cleanly and check works 100% offline.
    let lock_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(proj.join("graft.lock")).unwrap()).unwrap();
    let envs = lock_json["environments"].as_object().unwrap();
    assert_eq!(
        envs.len(),
        3,
        "expected fedora + opensuse + void envs: {:?}",
        envs
    );

    let check_out = Command::new(graft_bin())
        .args(["lock", "graft.graft", "--check", "-o", "graft.lock"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "offline lock --check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    let verify_out = Command::new(graft_bin())
        .args(["store", "verify"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("Corrupted objects : 0")
            && verify_stdout.contains("Objects checked   : 3"),
        "{}",
        verify_stdout
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_task_and_env_host_overlay_work_offline() {
    let dir = temp_dir("task-and-env");
    let store = dir.join("store");
    let proj = dir.join("proj");
    fs::create_dir_all(&proj).unwrap();

    // 1. Verify `graft task` lists tasks on the repo's own `graft.graft` (picking `dev` over `default` Build)
    let list_out = Command::new(graft_bin())
        .args(["task", "--json"])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "graft task --json failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["shell"], "dev");
    assert!(list_json["tasks"]["test"]["exec"]
        .as_str()
        .unwrap()
        .contains("cargo test"));

    // 2. Verify `graft env --direnv` (default + custom file & flags)
    let direnv_out = Command::new(graft_bin())
        .args(["env", "--direnv"])
        .output()
        .unwrap();
    assert!(direnv_out.status.success());
    let direnv_str = String::from_utf8_lossy(&direnv_out.stdout);
    assert!(direnv_str.contains("watch_file graft.graft"));
    assert!(direnv_str.contains("watch_file graft.lock"));
    assert!(direnv_str.contains("graft env --shell bash"));

    let direnv_custom = Command::new(graft_bin())
        .args([
            "env",
            "--direnv",
            "examples/devshell.graft",
            "--all-bins",
            "--locked",
            "-e",
            "FOO=bar",
        ])
        .output()
        .unwrap();
    assert!(direnv_custom.status.success());
    let direnv_custom_str = String::from_utf8_lossy(&direnv_custom.stdout);
    assert!(
        direnv_custom_str.contains("watch_file examples/devshell.graft"),
        "{}",
        direnv_custom_str
    );
    assert!(
        direnv_custom_str.contains("watch_file examples/graft.lock"),
        "{}",
        direnv_custom_str
    );
    assert!(direnv_custom_str.contains("--all-bins"));
    assert!(direnv_custom_str.contains("--locked"));
    assert!(direnv_custom_str.contains("-e 'FOO=bar'"));

    // 3. Host-overlay shell (no primary `env`, pure vars + scripts + hook) works 100% offline
    fs::write(
        proj.join("graft.graft"),
        r#"
let dev = shell {
  vars = {
    PROJECT_TAG = "graft-demo",
  },
  scripts = {
    greet = {
      exec = "printf '%s:%s' \"$PROJECT_TAG\" \"$*\"",
      desc = "Print project tag and arguments",
    },
    echo-simple = "printf 'arg=%s'",
    with-env = "INLINE_VAR='two words' /usr/bin/env printenv",
  },
  hook = "export HOOK_ACTIVE=yes",
}
"#,
    )
    .unwrap();

    // `graft task greet -- hello world` executes on host overlay with vars & args
    let task_out = Command::new(graft_bin())
        .args(["task", "greet", "--", "hello", "world"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        task_out.status.success(),
        "graft task greet failed: {}",
        String::from_utf8_lossy(&task_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&task_out.stdout),
        "graft-demo:hello world"
    );

    // Simple single-command script forwards extra args automatically
    let simple_out = Command::new(graft_bin())
        .args(["task", "echo-simple", "--", "42"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(simple_out.status.success());
    assert_eq!(String::from_utf8_lossy(&simple_out.stdout), "arg=42");

    // Script with leading `VAR=val` assignment runs cleanly in POSIX `/bin/sh` and forwards args
    let env_task_out = Command::new(graft_bin())
        .args(["task", "with-env", "--", "INLINE_VAR"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        env_task_out.status.success(),
        "graft task with-env failed: {}",
        String::from_utf8_lossy(&env_task_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&env_task_out.stdout).trim_end(),
        "two words"
    );

    // `eval "$(graft env)"` activates scripts, vars, and hook in a real host `/bin/sh`
    let eval_cmd = format!(
        "eval \"$({} env)\" && printf '%s|%s|%s' \"$PROJECT_TAG\" \"$HOOK_ACTIVE\" \"$(greet ok)\"",
        graft_bin().display()
    );
    let sh_out = Command::new("/bin/sh")
        .args(["-c", &eval_cmd])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        sh_out.status.success(),
        "eval graft env failed: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&sh_out.stdout),
        "graft-demo|yes|graft-demo:ok"
    );

    // `graft env --shell json` and `--shell fish` emit valid structured output
    let json_env_out = Command::new(graft_bin())
        .args(["env", "--shell", "json"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(json_env_out.status.success());
    let env_json: serde_json::Value = serde_json::from_slice(&json_env_out.stdout).unwrap();
    assert_eq!(env_json["shell"], "dev");
    assert_eq!(env_json["vars"]["PROJECT_TAG"], "graft-demo");
    assert_eq!(
        env_json["scripts"]["greet"]["desc"],
        "Print project tag and arguments"
    );

    let fish_out = Command::new(graft_bin())
        .args(["env", "--shell", "fish"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(fish_out.status.success());
    let fish_str = String::from_utf8_lossy(&fish_out.stdout);
    assert!(fish_str.contains("fish_add_path --prepend --move"));
    assert!(fish_str.contains("set -gx PROJECT_TAG 'graft-demo'"));
    assert!(
        fish_str.contains("set -gx HOOK_ACTIVE 'yes'"),
        "simple POSIX export in hook should convert to fish `set -gx`: {}",
        fish_str
    );

    // `graft develop -c greet hi` works on a host-overlay shell too, even with `--locked`,
    // and never creates a stray empty `graft.lock`.
    let dev_out = Command::new(graft_bin())
        .args(["develop", "-q", "--locked", "-c", "greet", "hi"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        dev_out.status.success(),
        "graft develop host-overlay failed: {}",
        String::from_utf8_lossy(&dev_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&dev_out.stdout), "graft-demo:hi");
    assert!(
        !proj.join("graft.lock").exists(),
        "host-overlay shell without env/tools must not create a stray graft.lock"
    );

    // Invalid env variable names in `graft env` are rejected safely
    let bad_env = Command::new(graft_bin())
        .args(["env", "-e", "BAD-NAME=1"])
        .current_dir(&proj)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        !bad_env.status.success(),
        "invalid shell var name must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_mock_http_failure_paths_and_signatures() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256, Sha512};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let make_targz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                builder.append_data(&mut hdr, path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    };
    let gzip_bytes = |data: &[u8]| -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    };
    let sha256_hex = |data: &[u8]| -> String { hex::encode(Sha256::digest(data)) };
    let sha512_hex = |data: &[u8]| -> String { hex::encode(Sha512::digest(data)) };

    let make_cpio_entry = |name: &str, mode: u32, ino: u32, data: &[u8]| -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let namesize = name_bytes.len() + 1;
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            ino,
            mode,
            0u32,
            0u32,
            1u32,
            0u32,
            data.len() as u32,
            1u32,
            1u32,
            0u32,
            0u32,
            namesize as u32,
            0u32
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(name_bytes);
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    };
    let build_rpm_header = |entries: &[(u32, u32, &[u8], u32)]| -> Vec<u8> {
        let mut store = Vec::new();
        let mut idx = Vec::new();
        for &(tag, dtype, bytes, count) in entries {
            if dtype == 4 {
                while store.len() % 4 != 0 {
                    store.push(0);
                }
            }
            let offset = store.len() as u32;
            store.extend_from_slice(bytes);
            idx.extend_from_slice(&tag.to_be_bytes());
            idx.extend_from_slice(&dtype.to_be_bytes());
            idx.extend_from_slice(&offset.to_be_bytes());
            idx.extend_from_slice(&count.to_be_bytes());
        }
        let mut hdr = Vec::with_capacity(16 + idx.len() + store.len());
        hdr.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
        hdr.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&(store.len() as u32).to_be_bytes());
        hdr.extend_from_slice(&idx);
        hdr.extend_from_slice(&store);
        hdr
    };
    let assemble_rpm = |sig_hdr: &[u8], main_hdr: &[u8], payload: &[u8]| -> Vec<u8> {
        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        rpm.extend_from_slice(sig_hdr);
        let pad = (8 - ((sig_hdr.len() - 16) % 8)) % 8;
        rpm.extend(std::iter::repeat_n(0u8, pad));
        rpm.extend_from_slice(main_hdr);
        rpm.extend_from_slice(payload);
        rpm
    };

    let tmp = temp_dir("mock-failure-paths");
    fs::create_dir_all(&tmp).unwrap();

    // Generate RSA keypair for Void `.sig2` tests (when openssl is available).
    let openssl = which("openssl");
    let void_keys = openssl.as_ref().and_then(|ossl| {
        let key = tmp.join("void.key");
        let pubkey = tmp.join("void.pub.pem");
        let ok = |args: &[&std::ffi::OsStr]| {
            Command::new(ossl)
                .args(args)
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        let generated = ok(&[
            "genpkey".as_ref(),
            "-algorithm".as_ref(),
            "RSA".as_ref(),
            "-pkeyopt".as_ref(),
            "rsa_keygen_bits:2048".as_ref(),
            "-out".as_ref(),
            key.as_os_str(),
        ]) && ok(&[
            "pkey".as_ref(),
            "-in".as_ref(),
            key.as_os_str(),
            "-pubout".as_ref(),
            "-out".as_ref(),
            pubkey.as_os_str(),
        ]);
        generated.then_some((ossl.clone(), key, pubkey))
    });
    let sign_void = |bytes: &[u8], name: &str| -> Option<Vec<u8>> {
        let (ossl, key, _) = void_keys.as_ref()?;
        let p = tmp.join(format!("{}.xbps", name));
        let s = tmp.join(format!("{}.sig2", name));
        fs::write(&p, bytes).ok()?;
        let ok = Command::new(ossl)
            .args(["dgst", "-sha256", "-sign"])
            .arg(key)
            .arg("-out")
            .arg(&s)
            .arg(&p)
            .stderr(std::process::Stdio::null())
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        ok.then(|| fs::read(&s).unwrap())
    };

    // Generate GPG keypair for RPM + repomd.xml.asc tests (when gpg & gpgv are available).
    let gpg_tools = which("gpg").zip(which("gpgv")).and_then(|(gpg, _gpgv)| {
        let gnupg = tmp.join("gnupg");
        fs::create_dir_all(&gnupg).ok()?;
        fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700)).ok()?;
        let ok = Command::new(&gpg)
            .env("GNUPGHOME", &gnupg)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Graft Integration <it@graft.invalid>",
                "rsa2048",
                "sign",
                "never",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return None;
        }
        let pub_asc = tmp.join("rpm-pub.asc");
        let exp = Command::new(&gpg)
            .env("GNUPGHOME", &gnupg)
            .args(["--batch", "--armor", "--export", "--output"])
            .arg(&pub_asc)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        exp.then_some((gpg, gnupg, pub_asc))
    });
    let sign_gpg = |data: &[u8], tag: &str| -> Option<Vec<u8>> {
        let (gpg, gnupg, _) = gpg_tools.as_ref()?;
        let inp = tmp.join(format!("gpg-in-{}.bin", tag));
        let outp = tmp.join(format!("gpg-out-{}.sig", tag));
        fs::write(&inp, data).ok()?;
        let ok = Command::new(gpg)
            .env("GNUPGHOME", gnupg)
            .args([
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--detach-sign",
                "--output",
            ])
            .arg(&outp)
            .arg(&inp)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        ok.then(|| fs::read(&outp).unwrap())
    };

    let mut routes: HashMap<String, Vec<u8>> = HashMap::new();

    // --- Void fixtures: missing .sig2, wrong .sig2, and valid signed pkg with `alternatives` ---
    let void_pkg = make_targz(&[("usr/bin/my-dash", b"#!/bin/sh\necho dash\n")]);
    let void_pkg_sha = sha256_hex(&void_pkg);
    let void_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>missing-sig</key><dict>
    <key>architecture</key><string>x86_64</string>
    <key>filename-sha256</key><string>{sha}</string>
    <key>pkgver</key><string>missing-sig-1.0_1</string>
  </dict>
  <key>bad-sig</key><dict>
    <key>architecture</key><string>x86_64</string>
    <key>filename-sha256</key><string>{sha}</string>
    <key>pkgver</key><string>bad-sig-1.0_1</string>
  </dict>
  <key>good-dash</key><dict>
    <key>architecture</key><string>x86_64</string>
    <key>filename-sha256</key><string>{sha}</string>
    <key>pkgver</key><string>good-dash-1.0_1</string>
    <key>sourcepkg</key><string>dash</string>
    <key>alternatives</key><dict>
      <key>sh</key><array><string>sh:/usr/bin/my-dash</string></array>
    </dict>
  </dict>
</dict></plist>"#,
        sha = void_pkg_sha
    );
    routes.insert(
        "/void/current/x86_64-repodata".into(),
        make_targz(&[("index.plist", void_plist.as_bytes())]),
    );
    routes.insert(
        "/void/current/missing-sig-1.0_1.x86_64.xbps".into(),
        void_pkg.clone(),
    );
    routes.insert(
        "/void/current/bad-sig-1.0_1.x86_64.xbps".into(),
        void_pkg.clone(),
    );
    routes.insert(
        "/void/current/bad-sig-1.0_1.x86_64.xbps.sig2".into(),
        b"definitely-not-a-valid-rsa-signature".to_vec(),
    );
    routes.insert(
        "/void/current/good-dash-1.0_1.x86_64.xbps".into(),
        void_pkg.clone(),
    );
    if let Some(sig) = sign_void(&void_pkg, "good-dash") {
        routes.insert(
            "/void/current/good-dash-1.0_1.x86_64.xbps.sig2".into(),
            sig.clone(),
        );
        // Overlay Void repo with same package (signed and bad-sig variants).
        let overlay_plist = format!(
            r#"<plist version="1.0"><dict>
  <key>overlay-good</key><dict>
    <key>architecture</key><string>x86_64</string>
    <key>filename-sha256</key><string>{sha}</string>
    <key>pkgver</key><string>overlay-good-1.0_1</string>
  </dict>
  <key>overlay-bad</key><dict>
    <key>architecture</key><string>x86_64</string>
    <key>filename-sha256</key><string>{sha}</string>
    <key>pkgver</key><string>overlay-bad-1.0_1</string>
  </dict>
</dict></plist>"#,
            sha = void_pkg_sha
        );
        routes.insert(
            "/void-overlay/x86_64-repodata".into(),
            make_targz(&[("index.plist", overlay_plist.as_bytes())]),
        );
        routes.insert(
            "/void-overlay/overlay-good-1.0_1.x86_64.xbps".into(),
            void_pkg.clone(),
        );
        routes.insert(
            "/void-overlay/overlay-good-1.0_1.x86_64.xbps.sig2".into(),
            sig,
        );
        routes.insert(
            "/void-overlay/overlay-bad-1.0_1.x86_64.xbps".into(),
            void_pkg.clone(),
        );
        routes.insert(
            "/void-overlay/overlay-bad-1.0_1.x86_64.xbps.sig2".into(),
            b"corrupt-overlay-sig".to_vec(),
        );
    }

    // --- RPM digest mismatch fixtures (sha256 and sha512) ---
    let dummy_primary_gz = gzip_bytes(b"<metadata></metadata>");
    let bad_sha256_repomd = format!(
        r#"<repomd><data type="primary">
  <checksum type="sha256">{}</checksum>
  <location href="repodata/primary.xml.gz"/>
</data></repomd>"#,
        "0".repeat(64)
    );
    routes.insert(
        "/bad-sha256/tumbleweed/repo/oss/repodata/repomd.xml".into(),
        bad_sha256_repomd.into_bytes(),
    );
    routes.insert(
        "/bad-sha256/tumbleweed/repo/oss/repodata/primary.xml.gz".into(),
        dummy_primary_gz.clone(),
    );

    let bad_sha512_repomd = format!(
        r#"<repomd><data type="primary">
  <checksum type="sha512">{}</checksum>
  <location href="repodata/primary.xml.gz"/>
</data></repomd>"#,
        "0".repeat(128)
    );
    routes.insert(
        "/bad-sha512/tumbleweed/repo/oss/repodata/repomd.xml".into(),
        bad_sha512_repomd.into_bytes(),
    );
    routes.insert(
        "/bad-sha512/tumbleweed/repo/oss/repodata/primary.xml.gz".into(),
        dummy_primary_gz.clone(),
    );

    // --- openSUSE bad repomd.xml.asc fixture ---
    let good_primary_sha512 = sha512_hex(&dummy_primary_gz);
    let bad_asc_repomd = format!(
        r#"<repomd><data type="primary">
  <checksum type="sha512">{}</checksum>
  <location href="repodata/primary.xml.gz"/>
</data></repomd>"#,
        good_primary_sha512
    );
    routes.insert(
        "/bad-asc/tumbleweed/repo/oss/repodata/repomd.xml".into(),
        bad_asc_repomd.into_bytes(),
    );
    routes.insert(
        "/bad-asc/tumbleweed/repo/oss/repodata/repomd.xml.asc".into(),
        b"-----BEGIN PGP SIGNATURE-----\nBADSIG\n-----END PGP SIGNATURE-----\n".to_vec(),
    );
    routes.insert(
        "/bad-asc/tumbleweed/repo/oss/repodata/primary.xml.gz".into(),
        dummy_primary_gz,
    );

    // --- Signed Fedora RPM fixture (valid + tampered payload) ---
    let mut cpio = Vec::new();
    cpio.extend(make_cpio_entry("./usr/bin", 0o040755, 1, &[]));
    cpio.extend(make_cpio_entry(
        "./usr/bin/fed-signed",
        0o100755,
        2,
        b"#!/bin/sh\necho signed\n",
    ));
    cpio.extend(make_cpio_entry("TRAILER!!!", 0, 0, &[]));
    let cpio_gz = gzip_bytes(&cpio);
    let payload_digest_z = format!("{}\0", sha256_hex(&cpio_gz));
    let main_hdr = build_rpm_header(&[
        (5092, 8, payload_digest_z.as_bytes(), 1),
        (5093, 4, &8u32.to_be_bytes(), 1),
    ]);
    let fed_sig_hdr = sign_gpg(&main_hdr, "fed-rpm")
        .map(|s| build_rpm_header(&[(268, 7, &s, s.len() as u32)]))
        .unwrap_or_else(|| build_rpm_header(&[]));
    let fed_signed_rpm = assemble_rpm(&fed_sig_hdr, &main_hdr, &cpio_gz);
    let fed_tampered_rpm = assemble_rpm(&fed_sig_hdr, &main_hdr, &gzip_bytes(b"swapped payload"));
    let fed_primary_xml = format!(
        r#"<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <package type="rpm">
    <name>fed-signed</name><arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.fc44"/>
    <checksum type="sha256">{good_sha}</checksum>
    <size package="{good_sz}" installed="{good_sz}"/>
    <location href="Packages/f/fed-signed-1.0-1.fc44.x86_64.rpm"/>
  </package>
  <package type="rpm">
    <name>fed-tampered</name><arch>x86_64</arch>
    <version epoch="0" ver="1.0" rel="1.fc44"/>
    <checksum type="sha256">{bad_sha}</checksum>
    <size package="{bad_sz}" installed="{bad_sz}"/>
    <location href="Packages/f/fed-tampered-1.0-1.fc44.x86_64.rpm"/>
  </package>
</metadata>"#,
        good_sha = sha256_hex(&fed_signed_rpm),
        good_sz = fed_signed_rpm.len(),
        bad_sha = sha256_hex(&fed_tampered_rpm),
        bad_sz = fed_tampered_rpm.len()
    );
    let fed_primary_gz = gzip_bytes(fed_primary_xml.as_bytes());
    let fed_repomd = format!(
        r#"<repomd><data type="primary">
  <checksum type="sha256">{}</checksum>
  <location href="repodata/primary.xml.gz"/>
</data></repomd>"#,
        sha256_hex(&fed_primary_gz)
    );
    routes.insert(
        "/fedora/releases/44/Everything/x86_64/os/repodata/repomd.xml".into(),
        fed_repomd.into_bytes(),
    );
    routes.insert(
        "/fedora/releases/44/Everything/x86_64/os/repodata/primary.xml.gz".into(),
        fed_primary_gz,
    );
    routes.insert(
        "/fedora/releases/44/Everything/x86_64/os/Packages/f/fed-signed-1.0-1.fc44.x86_64.rpm"
            .into(),
        fed_signed_rpm,
    );
    routes.insert(
        "/fedora/releases/44/Everything/x86_64/os/Packages/f/fed-tampered-1.0-1.fc44.x86_64.rpm"
            .into(),
        fed_tampered_rpm,
    );

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("skipping mock-http test (cannot bind loopback: {})", e);
            let _ = fs::remove_dir_all(&tmp);
            return;
        }
    };
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let routes = Arc::new(routes);
    let routes_srv = Arc::clone(&routes);

    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let routes = Arc::clone(&routes_srv);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let Ok(mut writer) = stream.try_clone() else {
                            return;
                        };
                        let mut reader = BufReader::new(stream);
                        loop {
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                            loop {
                                let mut hdr = String::new();
                                match reader.read_line(&mut hdr) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                                    Ok(_) => {}
                                }
                            }
                            if let Some(body) = routes.get(&path) {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    body.len()
                                );
                                if writer.write_all(head.as_bytes()).is_err()
                                    || writer.write_all(body).is_err()
                                    || writer.flush().is_err()
                                {
                                    break;
                                }
                            } else {
                                let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = writer.write_all(head.as_bytes());
                                let _ = writer.flush();
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let base_url = format!("http://{}", addr);

    // 1. Primary digest mismatch (SHA-256 and SHA-512) must fail `graft lock`.
    for (tag, algo) in [("bad-sha256", "sha256"), ("bad-sha512", "sha512")] {
        let proj = tmp.join(tag);
        let store = tmp.join(format!("store-{}", tag));
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("graft.graft"),
            "import suse from registry.opensuse { release = \"tumbleweed\", arch = \"x86_64\" }\nlet default = compose [ suse.any ]\n",
        )
        .unwrap();
        let out = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj)
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OPENSUSE_MIRROR", format!("{}/{}", base_url, tag))
            .output()
            .unwrap();
        assert!(!out.status.success(), "{} mismatch must fail", algo);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("{} mismatch", algo)),
            "expected {} mismatch, got:\n{}",
            algo,
            stderr
        );
    }

    // 2. Void missing .sig2, wrong .sig2, overlay key verification, and end-to-end alternatives.
    if let Some((_, _, ref void_pub)) = void_keys {
        for (pkg, expected_err) in [
            ("missing-sig", "missing Void package signature"),
            ("bad-sig", "signature verification FAILED"),
        ] {
            let proj = tmp.join(format!("void-{}", pkg));
            let store = tmp.join(format!("store-void-{}", pkg));
            fs::create_dir_all(&proj).unwrap();
            fs::write(
                proj.join("graft.graft"),
                format!(
                    "import v from registry.void {{ release = \"glibc\", arch = \"x86_64\" }}\nlet default = compose [ v.{} ]\n",
                    pkg
                ),
            )
            .unwrap();
            let out = Command::new(graft_bin())
                .args(["lock", "graft.graft", "-o", "graft.lock"])
                .current_dir(&proj)
                .env("GRAFT_STORE", &store)
                .env("GRAFT_VOID_MIRROR", format!("{}/void", base_url))
                .env("GRAFT_VOID_PUBKEY", void_pub)
                .output()
                .unwrap();
            assert!(!out.status.success(), "void {} must fail", pkg);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(expected_err),
                "expected '{}', got:\n{}",
                expected_err,
                stderr
            );
        }

        // Valid Void package with `alternatives`: locks and materializes `/usr/bin/sh -> /usr/bin/my-dash`.
        let proj = tmp.join("void-alts");
        let store = tmp.join("store-void-alts");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("graft.graft"),
            "import v from registry.void { release = \"glibc\", arch = \"x86_64\" }\nlet default = v.good-dash\n",
        )
        .unwrap();
        let lock_out = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj)
            .env("GRAFT_STORE", &store)
            .env("GRAFT_VOID_MIRROR", format!("{}/void", base_url))
            .env("GRAFT_VOID_PUBKEY", void_pub)
            .output()
            .unwrap();
        assert!(
            lock_out.status.success(),
            "void good-dash lock failed: {}",
            String::from_utf8_lossy(&lock_out.stderr)
        );
        let lock_text = fs::read_to_string(proj.join("graft.lock")).unwrap();
        assert!(
            lock_text.contains("sh:/usr/bin/my-dash"),
            "expected alternatives in graft.lock:\n{}",
            lock_text
        );
        // Install offline and confirm `/usr/bin/sh` symlink exists in materialized env rootfs!
        let inst_out = Command::new(graft_bin())
            .args(["install", "graft.graft", "--locked"])
            .current_dir(&proj)
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            inst_out.status.success(),
            "void install --locked failed: {}",
            String::from_utf8_lossy(&inst_out.stderr)
        );
        let env_dir = fs::read_dir(store.join("envs"))
            .unwrap()
            .flatten()
            .find(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .expect("materialized env dir");
        assert_eq!(
            fs::read_link(env_dir.path().join("rootfs/usr/bin/sh")).unwrap(),
            std::path::Path::new("/usr/bin/my-dash")
        );

        // Void overlay repo with explicit `key`: accepts valid `.sig2` and rejects corrupt `.sig2`.
        let proj_ov = tmp.join("void-ov-ok");
        let store_ov = tmp.join("store-void-ov-ok");
        fs::create_dir_all(&proj_ov).unwrap();
        fs::write(
            proj_ov.join("graft.graft"),
            format!(
                "import v from registry.void {{\n  release = \"glibc\",\n  arch = \"x86_64\",\n  repos = [{{ name = \"extra\", url = \"{}/void-overlay\", key = \"{}\" }}],\n}}\nlet default = compose [ v.overlay-good ]\n",
                base_url,
                void_pub.display()
            ),
        )
        .unwrap();
        let ov_ok = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj_ov)
            .env("GRAFT_STORE", &store_ov)
            .env("GRAFT_VOID_MIRROR", format!("{}/void", base_url))
            .env("GRAFT_VOID_PUBKEY", void_pub)
            .output()
            .unwrap();
        assert!(
            ov_ok.status.success(),
            "signed Void overlay repo should succeed: {}",
            String::from_utf8_lossy(&ov_ok.stderr)
        );

        let proj_ov_bad = tmp.join("void-ov-bad");
        let store_ov_bad = tmp.join("store-void-ov-bad");
        fs::create_dir_all(&proj_ov_bad).unwrap();
        fs::write(
            proj_ov_bad.join("graft.graft"),
            format!(
                "import v from registry.void {{\n  release = \"glibc\",\n  arch = \"x86_64\",\n  repos = [{{ name = \"extra\", url = \"{}/void-overlay\", key = \"{}\" }}],\n}}\nlet default = compose [ v.overlay-bad ]\n",
                base_url,
                void_pub.display()
            ),
        )
        .unwrap();
        let ov_bad = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj_ov_bad)
            .env("GRAFT_STORE", &store_ov_bad)
            .env("GRAFT_VOID_MIRROR", format!("{}/void", base_url))
            .env("GRAFT_VOID_PUBKEY", void_pub)
            .output()
            .unwrap();
        assert!(
            !ov_bad.status.success(),
            "corrupt Void overlay sig2 must fail"
        );
        assert!(
            String::from_utf8_lossy(&ov_bad.stderr).contains("signature verification FAILED"),
            "{}",
            String::from_utf8_lossy(&ov_bad.stderr)
        );
    }

    // 3. Fedora under GRAFT_REQUIRE_SIGNATURES=1 + openSUSE bad repomd.xml.asc.
    let proj_fed_nosig = tmp.join("fed-require-nosig");
    let store_fed_nosig = tmp.join("store-fed-nosig");
    fs::create_dir_all(&proj_fed_nosig).unwrap();
    fs::write(
        proj_fed_nosig.join("graft.graft"),
        "import f from registry.fedora { release = \"44\", arch = \"x86_64\" }\nlet default = compose [ f.fed-signed ]\n",
    )
    .unwrap();
    let fed_nosig = Command::new(graft_bin())
        .args(["lock", "graft.graft", "-o", "graft.lock"])
        .current_dir(&proj_fed_nosig)
        .env("GRAFT_STORE", &store_fed_nosig)
        .env("GRAFT_FEDORA_MIRROR", format!("{}/fedora", base_url))
        .env("GRAFT_REQUIRE_SIGNATURES", "1")
        .env_remove("GRAFT_FEDORA_KEYRING")
        .output()
        .unwrap();
    assert!(
        !fed_nosig.status.success(),
        "Fedora with GRAFT_REQUIRE_SIGNATURES=1 and no keyring must fail"
    );
    assert!(
        String::from_utf8_lossy(&fed_nosig.stderr).contains("GRAFT_REQUIRE_SIGNATURES=1"),
        "{}",
        String::from_utf8_lossy(&fed_nosig.stderr)
    );

    if let Some((_, _, ref rpm_pub)) = gpg_tools {
        // Bad repomd.xml.asc with configured openSUSE keyring must fail.
        let proj_asc = tmp.join("suse-bad-asc");
        let store_asc = tmp.join("store-suse-bad-asc");
        fs::create_dir_all(&proj_asc).unwrap();
        fs::write(
            proj_asc.join("graft.graft"),
            "import s from registry.opensuse { release = \"tumbleweed\", arch = \"x86_64\" }\nlet default = compose [ s.any ]\n",
        )
        .unwrap();
        let asc_out = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj_asc)
            .env("GRAFT_STORE", &store_asc)
            .env("GRAFT_OPENSUSE_MIRROR", format!("{}/bad-asc", base_url))
            .env("GRAFT_OPENSUSE_KEYRING", rpm_pub)
            .output()
            .unwrap();
        assert!(!asc_out.status.success(), "bad repomd.xml.asc must fail");
        assert!(
            String::from_utf8_lossy(&asc_out.stderr).contains("signature verification FAILED"),
            "{}",
            String::from_utf8_lossy(&asc_out.stderr)
        );

        // Fedora with GRAFT_REQUIRE_SIGNATURES=1 + GRAFT_FEDORA_KEYRING + validly signed RPM succeeds!
        let proj_fed_ok = tmp.join("fed-signed-ok");
        let store_fed_ok = tmp.join("store-fed-signed-ok");
        fs::create_dir_all(&proj_fed_ok).unwrap();
        fs::write(
            proj_fed_ok.join("graft.graft"),
            "import f from registry.fedora { release = \"44\", arch = \"x86_64\" }\nlet default = compose [ f.fed-signed ]\n",
        )
        .unwrap();
        let fed_ok = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj_fed_ok)
            .env("GRAFT_STORE", &store_fed_ok)
            .env("GRAFT_FEDORA_MIRROR", format!("{}/fedora", base_url))
            .env("GRAFT_REQUIRE_SIGNATURES", "1")
            .env("GRAFT_FEDORA_KEYRING", rpm_pub)
            .output()
            .unwrap();
        assert!(
            fed_ok.status.success(),
            "Fedora with GRAFT_REQUIRE_SIGNATURES=1 and signed RPM must succeed:\n{}",
            String::from_utf8_lossy(&fed_ok.stderr)
        );

        // Fedora with GRAFT_FEDORA_KEYRING + swapped payload under valid header signature MUST fail!
        let proj_fed_bad = tmp.join("fed-tampered");
        let store_fed_bad = tmp.join("store-fed-tampered");
        fs::create_dir_all(&proj_fed_bad).unwrap();
        fs::write(
            proj_fed_bad.join("graft.graft"),
            "import f from registry.fedora { release = \"44\", arch = \"x86_64\" }\nlet default = compose [ f.fed-tampered ]\n",
        )
        .unwrap();
        let fed_bad = Command::new(graft_bin())
            .args(["lock", "graft.graft", "-o", "graft.lock"])
            .current_dir(&proj_fed_bad)
            .env("GRAFT_STORE", &store_fed_bad)
            .env("GRAFT_FEDORA_MIRROR", format!("{}/fedora", base_url))
            .env("GRAFT_REQUIRE_SIGNATURES", "1")
            .env("GRAFT_FEDORA_KEYRING", rpm_pub)
            .output()
            .unwrap();
        assert!(
            !fed_bad.status.success(),
            "tampered RPM payload under signed header must fail PAYLOADDIGEST check"
        );
        assert!(
            String::from_utf8_lossy(&fed_bad.stderr).contains("PAYLOADDIGEST mismatch"),
            "{}",
            String::from_utf8_lossy(&fed_bad.stderr)
        );
    }

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();
    let _ = fs::remove_dir_all(&tmp);
}

/// Absolute path of `bin` on `PATH`, if installed.
fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
    })
}

/// A fresh scratch directory for signing fixtures.
fn tmp_sign_dir() -> Option<PathBuf> {
    let dir = temp_dir("mock-void-signing");
    fs::create_dir_all(&dir).ok()?;
    Some(dir)
}
