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
        "examples/github_release.graft",
        "examples/llvm_shared.graft",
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

    // Reinstalling the identical binary is a no-op, not a new generation.
    let si_again = Command::new(graft_bin())
        .arg("self-install")
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(si_again.status.success());
    assert!(
        String::from_utf8_lossy(&si_again.stdout).contains("already installed and up to date"),
        "{}",
        String::from_utf8_lossy(&si_again.stdout)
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
    // The install is recorded in the world file of this store, not in the user's own.
    let world = fs::read_to_string(store.join("world.graft")).expect("world.graft in the store");
    assert!(world.contains("graft.graft"), "{}", world);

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

/// Shared fixtures for the mock-HTTP failure-path and signature tests below.
///
/// Each test builds only the routes it needs and starts its own loopback server, so a failure
/// points at one scenario instead of a single 800-line test.
mod mock_http {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256, Sha512};
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    pub type Routes = HashMap<String, Vec<u8>>;

    pub fn make_targz(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
        gzip_bytes(&tar_buf)
    }

    pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    }

    pub fn sha256_hex(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    pub fn sha512_hex(data: &[u8]) -> String {
        hex::encode(Sha512::digest(data))
    }

    pub fn make_cpio_entry(name: &str, mode: u32, ino: u32, data: &[u8]) -> Vec<u8> {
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
    }

    /// Builds an RPM header from `(tag, type, bytes, count)` entries.
    pub fn build_rpm_header(entries: &[(u32, u32, &[u8], u32)]) -> Vec<u8> {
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
    }

    pub fn assemble_rpm(sig_hdr: &[u8], main_hdr: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut rpm = vec![0u8; 96];
        rpm[0..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
        rpm.extend_from_slice(sig_hdr);
        let pad = (8 - ((sig_hdr.len() - 16) % 8)) % 8;
        rpm.extend(std::iter::repeat_n(0u8, pad));
        rpm.extend_from_slice(main_hdr);
        rpm.extend_from_slice(payload);
        rpm
    }

    /// An RSA keypair for Void `.sig2` signatures (needs host `openssl`).
    pub struct VoidKeys {
        openssl: PathBuf,
        key: PathBuf,
        pub pubkey: PathBuf,
        dir: PathBuf,
    }

    impl VoidKeys {
        pub fn generate(dir: &Path) -> Option<Self> {
            let openssl = super::which("openssl")?;
            let key = dir.join("void.key");
            let pubkey = dir.join("void.pub.pem");
            let ok = |args: &[&OsStr]| {
                Command::new(&openssl)
                    .args(args)
                    .stderr(Stdio::null())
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
            generated.then(|| Self {
                openssl: openssl.clone(),
                key,
                pubkey,
                dir: dir.to_path_buf(),
            })
        }

        pub fn sign(&self, bytes: &[u8], name: &str) -> Vec<u8> {
            let p = self.dir.join(format!("{}.xbps", name));
            let s = self.dir.join(format!("{}.sig2", name));
            fs::write(&p, bytes).unwrap();
            let ok = Command::new(&self.openssl)
                .args(["dgst", "-sha256", "-sign"])
                .arg(&self.key)
                .arg("-out")
                .arg(&s)
                .arg(&p)
                .stderr(Stdio::null())
                .status()
                .map(|st| st.success())
                .unwrap_or(false);
            assert!(ok, "openssl failed to sign {}", name);
            fs::read(&s).unwrap()
        }
    }

    /// A GnuPG signing key for RPM header and `repomd.xml.asc` signatures (needs `gpg` + `gpgv`).
    pub struct GpgKeys {
        gpg: PathBuf,
        home: PathBuf,
        pub pub_asc: PathBuf,
        dir: PathBuf,
    }

    impl GpgKeys {
        pub fn generate(dir: &Path) -> Option<Self> {
            let gpg = super::which("gpg")?;
            super::which("gpgv")?;
            let home = dir.join("gnupg");
            fs::create_dir_all(&home).ok()?;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).ok()?;
            let ok = Command::new(&gpg)
                .env("GNUPGHOME", &home)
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
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return None;
            }
            let pub_asc = dir.join("rpm-pub.asc");
            let exported = Command::new(&gpg)
                .env("GNUPGHOME", &home)
                .args(["--batch", "--armor", "--export", "--output"])
                .arg(&pub_asc)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            exported.then(|| Self {
                gpg,
                home,
                pub_asc,
                dir: dir.to_path_buf(),
            })
        }

        pub fn sign(&self, data: &[u8], tag: &str) -> Vec<u8> {
            let inp = self.dir.join(format!("gpg-in-{}.bin", tag));
            let outp = self.dir.join(format!("gpg-out-{}.sig", tag));
            fs::write(&inp, data).unwrap();
            let ok = Command::new(&self.gpg)
                .env("GNUPGHOME", &self.home)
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
            assert!(ok, "gpg failed to sign {}", tag);
            fs::read(&outp).unwrap()
        }
    }

    /// A keep-alive HTTP/1.1 loopback server serving `routes` (404 otherwise); stops on drop.
    pub struct MockServer {
        pub base_url: String,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        /// Returns `None` (and the caller skips) when loopback sockets are unavailable.
        pub fn start(routes: Routes) -> Option<Self> {
            let listener = match TcpListener::bind("127.0.0.1:0") {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("skipping mock-http test (cannot bind loopback: {})", e);
                    return None;
                }
            };
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let routes = Arc::new(routes);
            let handle = std::thread::spawn(move || {
                while !stop_srv.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let routes = Arc::clone(&routes);
                            std::thread::spawn(move || serve_connection(stream, &routes));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            Some(Self {
                base_url: format!("http://{}", addr),
                stop,
                handle: Some(handle),
            })
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn serve_connection(stream: std::net::TcpStream, routes: &Routes) {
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
                let head =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = writer.write_all(head.as_bytes());
                let _ = writer.flush();
                break;
            }
        }
    }

    /// Writes `src` to `<tmp>/<name>/graft.graft` and runs `graft <args>` there with store
    /// `<tmp>/store-<store>` and the given environment (`None` removes the variable).
    pub fn run_graft(
        tmp: &Path,
        name: &str,
        store: &str,
        src: &str,
        args: &[&str],
        envs: &[(&str, Option<&OsStr>)],
    ) -> Output {
        let proj = tmp.join(name);
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("graft.graft"), src).unwrap();
        let mut cmd = Command::new(super::graft_bin());
        cmd.args(args)
            .current_dir(&proj)
            .env("GRAFT_STORE", tmp.join(format!("store-{}", store)));
        for (k, v) in envs {
            match v {
                Some(v) => cmd.env(k, v),
                None => cmd.env_remove(k),
            };
        }
        cmd.output().unwrap()
    }

    /// `graft lock graft.graft -o graft.lock` in a fresh project `<tmp>/<name>`.
    pub fn run_lock(tmp: &Path, name: &str, src: &str, envs: &[(&str, Option<&OsStr>)]) -> Output {
        run_graft(
            tmp,
            name,
            name,
            src,
            &["lock", "graft.graft", "-o", "graft.lock"],
            envs,
        )
    }

    pub fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Asserts `out` failed with `needle` in stderr.
    pub fn assert_fails_with(out: &Output, needle: &str, what: &str) {
        let err = stderr(out);
        assert!(
            !out.status.success(),
            "{} must fail; stderr:\n{}",
            what,
            err
        );
        assert!(
            err.contains(needle),
            "{}: expected '{}' in stderr:\n{}",
            what,
            needle,
            err
        );
    }

    /// Asserts `out` succeeded.
    pub fn assert_succeeds(out: &Output, what: &str) {
        assert!(
            out.status.success(),
            "{} must succeed; stderr:\n{}",
            what,
            stderr(out)
        );
    }

    /// One package in the Void repo fixture: payload, optional `.sig2`, optional alternatives.
    pub struct VoidFixturePkg<'a> {
        pub name: &'a str,
        pub sig2: Option<Vec<u8>>,
        pub alternatives: Option<&'a str>,
    }

    /// Adds an XBPS repo at `prefix` (repodata + packages) sharing one `payload` to `routes`.
    pub fn add_void_repo(
        routes: &mut Routes,
        prefix: &str,
        payload: &[u8],
        pkgs: &[VoidFixturePkg<'_>],
    ) {
        let sha = sha256_hex(payload);
        let mut plist = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n",
        );
        for p in pkgs {
            plist.push_str(&format!(
                "  <key>{n}</key><dict>\n    <key>architecture</key><string>x86_64</string>\n    \
                 <key>filename-sha256</key><string>{sha}</string>\n    \
                 <key>pkgver</key><string>{n}-1.0_1</string>\n",
                n = p.name,
                sha = sha
            ));
            if let Some(alts) = p.alternatives {
                plist.push_str(&format!("    <key>alternatives</key>{}\n", alts));
            }
            plist.push_str("  </dict>\n");
            let pkg_path = format!("{}/{}-1.0_1.x86_64.xbps", prefix, p.name);
            if let Some(sig) = &p.sig2 {
                routes.insert(format!("{}.sig2", pkg_path), sig.clone());
            }
            routes.insert(pkg_path, payload.to_vec());
        }
        plist.push_str("</dict></plist>");
        routes.insert(
            format!("{}/x86_64-repodata", prefix),
            make_targz(&[("index.plist", plist.as_bytes())]),
        );
    }

    pub fn void_payload() -> Vec<u8> {
        make_targz(&[("usr/bin/my-dash", b"#!/bin/sh\necho dash\n")])
    }

    /// A Void overlay `graft.graft` importing `pkg` from repo `extra` at `url` pinned to `key`.
    pub fn void_overlay_src(url: &str, key: &Path, pkg: &str) -> String {
        format!(
            "import v from registry.void {{\n  release = \"glibc\",\n  arch = \"x86_64\",\n  \
             repos = [{{ name = \"extra\", url = \"{}\", key = \"{}\" }}],\n}}\n\
             let default = v.{}\n",
            url,
            key.display(),
            pkg
        )
    }

    pub const FEDORA_44_PREFIX: &str = "/fedora/releases/44/Everything/x86_64/os";

    /// Adds a Fedora 44 repo with `fed-signed` (valid header signature + PAYLOADDIGEST) and
    /// `fed-tampered` (same signed header, swapped payload). `sign` signs the main header.
    pub fn add_fedora_signed_repo(routes: &mut Routes, sign: impl Fn(&[u8]) -> Vec<u8>) {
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
        let s = sign(&main_hdr);
        let sig_hdr = build_rpm_header(&[(268, 7, &s, s.len() as u32)]);
        let signed = assemble_rpm(&sig_hdr, &main_hdr, &cpio_gz);
        let tampered = assemble_rpm(&sig_hdr, &main_hdr, &gzip_bytes(b"swapped payload"));

        let mut primary = String::from(
            "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" \
             xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n",
        );
        for (name, rpm) in [("fed-signed", &signed), ("fed-tampered", &tampered)] {
            primary.push_str(&format!(
                "  <package type=\"rpm\">\n    <name>{n}</name><arch>x86_64</arch>\n    \
                 <version epoch=\"0\" ver=\"1.0\" rel=\"1.fc44\"/>\n    \
                 <checksum type=\"sha256\">{sha}</checksum>\n    \
                 <size package=\"{sz}\" installed=\"{sz}\"/>\n    \
                 <location href=\"Packages/f/{n}-1.0-1.fc44.x86_64.rpm\"/>\n  </package>\n",
                n = name,
                sha = sha256_hex(rpm),
                sz = rpm.len()
            ));
            routes.insert(
                format!(
                    "{}/Packages/f/{}-1.0-1.fc44.x86_64.rpm",
                    FEDORA_44_PREFIX, name
                ),
                rpm.clone(),
            );
        }
        primary.push_str("</metadata>");
        let primary_gz = gzip_bytes(primary.as_bytes());
        routes.insert(
            format!("{}/repodata/repomd.xml", FEDORA_44_PREFIX),
            repomd("sha256", &sha256_hex(&primary_gz)).into_bytes(),
        );
        routes.insert(
            format!("{}/repodata/primary.xml.gz", FEDORA_44_PREFIX),
            primary_gz,
        );
    }

    /// A minimal `repomd.xml` whose primary checksum is `digest` of type `algo`.
    pub fn repomd(algo: &str, digest: &str) -> String {
        format!(
            "<repomd><data type=\"primary\">\n  <checksum type=\"{}\">{}</checksum>\n  \
             <location href=\"repodata/primary.xml.gz\"/>\n</data></repomd>",
            algo, digest
        )
    }

    pub fn fedora_src(pkg: &str) -> String {
        format!(
            "import f from registry.fedora {{ release = \"44\", arch = \"x86_64\" }}\n\
             let default = compose [ f.{} ]\n",
            pkg
        )
    }

    pub const SUSE_ANY_SRC: &str = "import s from registry.opensuse { release = \"tumbleweed\", arch = \"x86_64\" }\nlet default = compose [ s.any ]\n";
}

#[test]
fn mock_rpm_primary_digest_mismatch_fails_lock() {
    use mock_http::*;
    let tmp = temp_dir("mock-rpm-digest");
    let primary_gz = gzip_bytes(b"<metadata></metadata>");
    let mut routes = Routes::new();
    for (tag, algo, len) in [("bad-sha256", "sha256", 64), ("bad-sha512", "sha512", 128)] {
        let prefix = format!("/{}/tumbleweed/repo/oss/repodata", tag);
        routes.insert(
            format!("{}/repomd.xml", prefix),
            repomd(algo, &"0".repeat(len)).into_bytes(),
        );
        routes.insert(format!("{}/primary.xml.gz", prefix), primary_gz.clone());
    }
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    for (tag, algo) in [("bad-sha256", "sha256"), ("bad-sha512", "sha512")] {
        let mirror = format!("{}/{}", srv.base_url, tag);
        let out = run_lock(
            &tmp,
            tag,
            SUSE_ANY_SRC,
            &[("GRAFT_OPENSUSE_MIRROR", Some(mirror.as_ref()))],
        );
        assert_fails_with(&out, &format!("{} mismatch", algo), tag);
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_void_missing_or_bad_sig2_fails_lock() {
    use mock_http::*;
    let tmp = temp_dir("mock-void-badsig");
    let Some(keys) = VoidKeys::generate(&tmp) else {
        eprintln!("skipping: openssl not available");
        return;
    };
    let mut routes = Routes::new();
    add_void_repo(
        &mut routes,
        "/void/current",
        &void_payload(),
        &[
            VoidFixturePkg {
                name: "missing-sig",
                sig2: None,
                alternatives: None,
            },
            VoidFixturePkg {
                name: "bad-sig",
                sig2: Some(b"definitely-not-a-valid-rsa-signature".to_vec()),
                alternatives: None,
            },
        ],
    );
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/void", srv.base_url);
    for (pkg, expected) in [
        ("missing-sig", "missing Void package signature"),
        ("bad-sig", "signature verification FAILED"),
    ] {
        let src = format!(
            "import v from registry.void {{ release = \"glibc\", arch = \"x86_64\" }}\nlet default = compose [ v.{} ]\n",
            pkg
        );
        let out = run_lock(
            &tmp,
            &format!("void-{}", pkg),
            &src,
            &[
                ("GRAFT_VOID_MIRROR", Some(mirror.as_ref())),
                ("GRAFT_VOID_PUBKEY", Some(keys.pubkey.as_os_str())),
            ],
        );
        assert_fails_with(&out, expected, pkg);
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_void_alternatives_lock_and_install_locked_offline() {
    use mock_http::*;
    let tmp = temp_dir("mock-void-alts");
    let Some(keys) = VoidKeys::generate(&tmp) else {
        eprintln!("skipping: openssl not available");
        return;
    };
    let payload = void_payload();
    let mut routes = Routes::new();
    add_void_repo(
        &mut routes,
        "/void/current",
        &payload,
        &[VoidFixturePkg {
            name: "good-dash",
            sig2: Some(keys.sign(&payload, "good-dash")),
            alternatives: Some(
                "<dict><key>sh</key><array><string>sh:/usr/bin/my-dash</string></array></dict>",
            ),
        }],
    );
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/void", srv.base_url);
    let src = "import v from registry.void { release = \"glibc\", arch = \"x86_64\" }\nlet default = v.good-dash\n";
    let lock = run_lock(
        &tmp,
        "void-alts",
        src,
        &[
            ("GRAFT_VOID_MIRROR", Some(mirror.as_ref())),
            ("GRAFT_VOID_PUBKEY", Some(keys.pubkey.as_os_str())),
        ],
    );
    assert_succeeds(&lock, "void good-dash lock");
    let lock_text = fs::read_to_string(tmp.join("void-alts/graft.lock")).unwrap();
    assert!(
        lock_text.contains("sh:/usr/bin/my-dash"),
        "expected alternatives in graft.lock:\n{}",
        lock_text
    );

    // Install offline and confirm the `/usr/bin/sh` symlink exists in the materialized rootfs.
    let inst = run_graft(
        &tmp,
        "void-alts",
        "void-alts",
        src,
        &["install", "graft.graft", "--locked"],
        &[("GRAFT_OFFLINE", Some("1".as_ref()))],
    );
    assert_succeeds(&inst, "void install --locked");
    let env_dir = fs::read_dir(tmp.join("store-void-alts/envs"))
        .unwrap()
        .flatten()
        .find(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .expect("materialized env dir");
    assert_eq!(
        fs::read_link(env_dir.path().join("rootfs/usr/bin/sh")).unwrap(),
        std::path::Path::new("/usr/bin/my-dash")
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_void_overlay_key_accepts_valid_and_rejects_corrupt_sig2() {
    use mock_http::*;
    let tmp = temp_dir("mock-void-overlay");
    let Some(keys) = VoidKeys::generate(&tmp) else {
        eprintln!("skipping: openssl not available");
        return;
    };
    // `install` shims the root package's own binary; a static-ELF stub needs no interpreter in
    // the rootfs (a `#!/bin/sh` script would, and this fixture ships no `sh`).
    let mut elf_stub = b"\x7fELF\x02\x01\x01".to_vec();
    elf_stub.resize(64, 0);
    let payload = make_targz(&[("usr/bin/overlay-good", &elf_stub)]);
    let mut routes = Routes::new();
    add_void_repo(&mut routes, "/void/current", &payload, &[]);
    add_void_repo(
        &mut routes,
        "/void-overlay",
        &payload,
        &[
            VoidFixturePkg {
                name: "overlay-good",
                sig2: Some(keys.sign(&payload, "overlay-good")),
                alternatives: None,
            },
            VoidFixturePkg {
                name: "overlay-bad",
                sig2: Some(b"corrupt-overlay-sig".to_vec()),
                alternatives: None,
            },
        ],
    );
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/void", srv.base_url);
    let overlay = format!("{}/void-overlay", srv.base_url);
    let envs: &[(&str, Option<&std::ffi::OsStr>)] = &[
        ("GRAFT_VOID_MIRROR", Some(mirror.as_ref())),
        ("GRAFT_VOID_PUBKEY", Some(keys.pubkey.as_os_str())),
    ];

    let good_src = void_overlay_src(&overlay, &keys.pubkey, "overlay-good");
    let ok = run_lock(&tmp, "void-ov-ok", &good_src, envs);
    assert_succeeds(&ok, "signed Void overlay repo lock");

    let bad = run_lock(
        &tmp,
        "void-ov-bad",
        &void_overlay_src(&overlay, &keys.pubkey, "overlay-bad"),
        envs,
    );
    assert_fails_with(
        &bad,
        "signature verification FAILED",
        "corrupt overlay .sig2",
    );

    // Replaying the lockfile into a fresh store never loads the index; the overlay `key` policy
    // must still apply so strict mode verifies the package instead of rejecting it as unsigned.
    let replay = run_graft(
        &tmp,
        "void-ov-ok",
        "void-ov-replay",
        &good_src,
        &["install", "graft.graft", "--locked"],
        &[
            ("GRAFT_VOID_MIRROR", Some(mirror.as_ref())),
            ("GRAFT_VOID_PUBKEY", Some(keys.pubkey.as_os_str())),
            ("GRAFT_REQUIRE_SIGNATURES", Some("1".as_ref())),
        ],
    );
    assert_succeeds(&replay, "strict --locked replay from keyed overlay repo");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_fedora_require_signatures_without_keyring_fails() {
    use mock_http::*;
    let tmp = temp_dir("mock-fed-nokeyring");
    let mut routes = Routes::new();
    // The package is never verified in this test, so a placeholder signature suffices.
    add_fedora_signed_repo(&mut routes, |_| b"unused".to_vec());
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/fedora", srv.base_url);
    let out = run_lock(
        &tmp,
        "fed-require-nosig",
        &fedora_src("fed-signed"),
        &[
            ("GRAFT_FEDORA_MIRROR", Some(mirror.as_ref())),
            ("GRAFT_REQUIRE_SIGNATURES", Some("1".as_ref())),
            ("GRAFT_FEDORA_KEYRING", None),
        ],
    );
    assert_fails_with(
        &out,
        "GRAFT_REQUIRE_SIGNATURES=1",
        "Fedora strict mode without keyring",
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_opensuse_bad_repomd_asc_fails() {
    use mock_http::*;
    let tmp = temp_dir("mock-suse-asc");
    let Some(gpg) = GpgKeys::generate(&tmp) else {
        eprintln!("skipping: gpg/gpgv not available");
        return;
    };
    let primary_gz = gzip_bytes(b"<metadata></metadata>");
    let prefix = "/bad-asc/tumbleweed/repo/oss/repodata";
    let mut routes = Routes::new();
    routes.insert(
        format!("{}/repomd.xml", prefix),
        repomd("sha512", &sha512_hex(&primary_gz)).into_bytes(),
    );
    routes.insert(
        format!("{}/repomd.xml.asc", prefix),
        b"-----BEGIN PGP SIGNATURE-----\nBADSIG\n-----END PGP SIGNATURE-----\n".to_vec(),
    );
    routes.insert(format!("{}/primary.xml.gz", prefix), primary_gz);
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/bad-asc", srv.base_url);
    let out = run_lock(
        &tmp,
        "suse-bad-asc",
        SUSE_ANY_SRC,
        &[
            ("GRAFT_OPENSUSE_MIRROR", Some(mirror.as_ref())),
            ("GRAFT_OPENSUSE_KEYRING", Some(gpg.pub_asc.as_os_str())),
        ],
    );
    assert_fails_with(&out, "signature verification FAILED", "bad repomd.xml.asc");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mock_fedora_signed_rpm_verifies_and_tampered_payload_fails() {
    use mock_http::*;
    let tmp = temp_dir("mock-fed-signed");
    let Some(gpg) = GpgKeys::generate(&tmp) else {
        eprintln!("skipping: gpg/gpgv not available");
        return;
    };
    let mut routes = Routes::new();
    add_fedora_signed_repo(&mut routes, |hdr| gpg.sign(hdr, "fed-rpm"));
    let Some(srv) = MockServer::start(routes) else {
        return;
    };
    let mirror = format!("{}/fedora", srv.base_url);
    let envs: &[(&str, Option<&std::ffi::OsStr>)] = &[
        ("GRAFT_FEDORA_MIRROR", Some(mirror.as_ref())),
        ("GRAFT_REQUIRE_SIGNATURES", Some("1".as_ref())),
        ("GRAFT_FEDORA_KEYRING", Some(gpg.pub_asc.as_os_str())),
    ];

    let ok = run_lock(&tmp, "fed-signed-ok", &fedora_src("fed-signed"), envs);
    assert_succeeds(&ok, "Fedora strict mode with signed RPM");

    let bad = run_lock(&tmp, "fed-tampered", &fedora_src("fed-tampered"), envs);
    assert_fails_with(
        &bad,
        "PAYLOADDIGEST mismatch",
        "tampered payload under signed header",
    );
    let _ = fs::remove_dir_all(&tmp);
}

fn wrap_zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    out.push(0x00);
    out.push(0x00);
    for (i, ch) in payload.chunks(64 * 1024).enumerate() {
        let last: u32 = if (i + 1) * 64 * 1024 >= payload.len() {
            1
        } else {
            0
        };
        let hdr: u32 = ((ch.len() as u32) << 3) | last;
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(ch);
    }
    out
}

#[test]
fn cli_archive_rejects_malformed_sha256_of_any_arch_before_fetching() {
    let tmp = temp_dir("archive-bad-sha");
    let recipe = tmp.join("graft.graft");
    // One character too many in the entry for the architecture this machine does not use: the
    // error must name it, and nothing is fetched (the URL does not exist).
    let good = "a".repeat(64);
    let bad = "b".repeat(65);
    let (x86, arm) = if std::env::consts::ARCH == "aarch64" {
        (bad.as_str(), good.as_str())
    } else {
        (good.as_str(), bad.as_str())
    };
    let other = if std::env::consts::ARCH == "aarch64" {
        "x86_64"
    } else {
        "aarch64"
    };
    fs::write(
        &recipe,
        format!(
            r#"
let tool = archive {{
  url = "file://{missing}/tool-$arch.tar.zst",
  sha256 = {{ x86_64 = "{x86}", aarch64 = "{arm}" }},
}}
let default = shell {{
  env = compose [tool],
}}
"#,
            missing = tmp.join("missing").display()
        ),
    )
    .unwrap();
    let out = Command::new(graft_bin())
        .arg("lock")
        .arg(&recipe)
        .env("GRAFT_STORE", tmp.join("store"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("sha256.{} must be 64 hex characters", other)),
        "expected the malformed {} hash to be reported, got:\n{}",
        other,
        stderr
    );
}

#[test]
fn cli_github_release_and_archive_local_file_offline_replay_build_and_sig() {
    use sha2::{Digest, Sha256};

    let tmp = temp_dir("github-release");
    let store = tmp.join("store");
    let dist = tmp.join("dist");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Build a small local `.tar.zst` release archive with a single top-level dir (`strip = 1`).
    let mut tar_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_bytes);
        let add = |b: &mut tar::Builder<&mut Vec<u8>>, path: &str, data: &[u8], mode: u32| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_cksum();
            b.append_data(&mut hdr, path, data).unwrap();
        };
        add(
            &mut b,
            "LLVM-23.1.3-Linux-X64/bin/fake-clang",
            b"#!/bin/sh\necho \"fake-clang-23\"\nread -r line < \"$JIHOO_LLVM\"\necho \"$line\"\n",
            0o755,
        );
        add(
            &mut b,
            "LLVM-23.1.3-Linux-X64/bin/sh",
            b"#!/bin/sh\nexec /bin/sh \"$@\"\n",
            0o755,
        );
        add(
            &mut b,
            "LLVM-23.1.3-Linux-X64/lib/libLLVM.so.23.1",
            b"FAKE-LLVM-SO-23.1\n",
            0o644,
        );
        b.finish().unwrap();
    }
    let zst_bytes = wrap_zstd_raw_frame(&tar_bytes);
    let actual_sha = hex::encode(Sha256::digest(&zst_bytes));

    let rel_dir = dist.join("llvm/llvm-project/releases/download/llvmorg-23.1.3");
    fs::create_dir_all(&rel_dir).unwrap();
    let arch = std::env::consts::ARCH;
    let asset_name = if arch == "aarch64" {
        "LLVM-23.1.3-Linux-ARM64.tar.zst"
    } else {
        "LLVM-23.1.3-Linux-X64.tar.zst"
    };
    let archive_file = rel_dir.join(asset_name);
    fs::write(&archive_file, &zst_bytes).unwrap();

    // 1. Empty sha256 refuses to unpack and prints the actual sha256 to paste.
    let unpinned = proj.join("unpinned.graft");
    fs::write(
        &unpinned,
        format!(
            r#"
let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  base_url = "file://{dist}",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = "",
  strip = 1,
}}
let default = shell {{
  env = compose [llvm],
}}
"#,
            dist = dist.display()
        ),
    )
    .unwrap();
    let lock_unpinned = Command::new(graft_bin())
        .args(["lock"])
        .arg(&unpinned)
        .arg("-o")
        .arg(proj.join("unpinned.lock"))
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(!lock_unpinned.status.success());
    let stderr = String::from_utf8_lossy(&lock_unpinned.stderr);
    assert!(
        stderr.contains(&actual_sha),
        "expected actual sha256 in error output, got:\n{}",
        stderr
    );

    // 2. Pinned recipe with shell + build targets locks cleanly.
    let recipe = proj.join("graft.graft");
    fs::write(
        &recipe,
        format!(
            r#"
let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  base_url = "file://{dist}",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = {{
    x86_64 = "{sha}",
    aarch64 = "{sha}",
  }},
  strip = 1,
}}

let dev = shell {{
  env = compose [llvm],
  vars = {{
    JIHOO_LLVM = "${{llvm}}/lib/libLLVM.so.23.1",
  }},
}}

let default = build {{
  name = "llvm-check",
  toolchain = compose [llvm],
  vars = {{
    JIHOO_LLVM = "${{llvm}}/lib/libLLVM.so.23.1",
  }},
  run = cmd "fake-clang > \"$OUT/report.txt\"",
}}
"#,
            dist = dist.display(),
            sha = actual_sha
        ),
    )
    .unwrap();

    // Lock the shell target (`dev`) and verify lockfile contents + `--check`.
    let lock_file = proj.join("graft.lock");
    let lock_out = Command::new(graft_bin())
        .args(["lock"])
        .arg(&recipe)
        .args(["--target", "dev", "-o"])
        .arg(&lock_file)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "graft lock failed:\n{}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    let lock_text = fs::read_to_string(&lock_file).unwrap();
    assert!(lock_text.contains("\"strip\": 1"), "{}", lock_text);
    assert!(
        lock_text.contains(&format!("/graft/pkg/llvm-{}", &actual_sha[..12])),
        "{}",
        lock_text
    );

    let check_lock = Command::new(graft_bin())
        .args(["lock"])
        .arg(&recipe)
        .args(["--target", "dev", "--check", "-o"])
        .arg(&lock_file)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        check_lock.status.success(),
        "graft lock --check failed:\n{}",
        String::from_utf8_lossy(&check_lock.stderr)
    );

    // 3. Delete the original archive file and verify 100% offline replay from CAS + graft.lock!
    fs::remove_file(&archive_file).unwrap();

    // `graft env --locked --shell json` exposes `fake-clang` and resolves `JIHOO_LLVM` to a real host file.
    let env_out = Command::new(graft_bin())
        .args(["env"])
        .arg(&recipe)
        .args(["--target", "dev", "--locked", "--shell", "json"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        env_out.status.success(),
        "graft env failed:\n{}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let env_json: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();
    let llvm_so_path = env_json["vars"]["JIHOO_LLVM"].as_str().unwrap();
    assert!(
        std::path::Path::new(llvm_so_path).is_file(),
        "JIHOO_LLVM should resolve to an existing file on host, got {}",
        llvm_so_path
    );
    assert_eq!(
        fs::read_to_string(llvm_so_path).unwrap(),
        "FAKE-LLVM-SO-23.1\n"
    );

    // `graft develop --locked --backend loader -c fake-clang` executes bin/ and reads $JIHOO_LLVM offline!
    let dev_out = Command::new(graft_bin())
        .args(["develop"])
        .arg(&recipe)
        .args([
            "--target",
            "dev",
            "--locked",
            "--backend",
            "loader",
            "-c",
            "fake-clang",
        ])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        dev_out.status.success(),
        "graft develop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dev_out.stdout),
        String::from_utf8_lossy(&dev_out.stderr)
    );
    let dev_stdout = String::from_utf8_lossy(&dev_out.stdout);
    assert!(dev_stdout.contains("fake-clang-23"), "{}", dev_stdout);
    assert!(dev_stdout.contains("FAKE-LLVM-SO-23.1"), "{}", dev_stdout);

    // `graft build --locked --backend loader` runs with the archive in `build.toolchain` offline!
    let build_out = Command::new(graft_bin())
        .args(["build"])
        .arg(&recipe)
        .args([
            "--target",
            "default",
            "--locked",
            "--backend",
            "loader",
            "-o",
        ])
        .arg(proj.join("result"))
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "graft build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    let report = fs::read_to_string(proj.join("result/report.txt")).unwrap();
    assert!(report.contains("fake-clang-23"), "{}", report);
    assert!(report.contains("FAKE-LLVM-SO-23.1"), "{}", report);

    // 4. Detached OpenPGP `.sig` verification via `gpgv` (valid passes, tampered fails).
    if let Some(gpg) = mock_http::GpgKeys::generate(&tmp) {
        fs::write(&archive_file, &zst_bytes).unwrap();
        let sig_bytes = gpg.sign(&zst_bytes, "llvm-zst");
        let sig_file = rel_dir.join(format!("{}.sig", asset_name));
        fs::write(&sig_file, &sig_bytes).unwrap();
        let key_dst = proj.join("llvm-pub.asc");
        fs::copy(&gpg.pub_asc, &key_dst).unwrap();

        let signed_recipe = proj.join("signed.graft");
        fs::write(
            &signed_recipe,
            format!(
                r#"
let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  base_url = "file://{dist}",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = "{sha}",
  strip = 1,
  key = ./llvm-pub.asc,
}}
let default = shell {{ env = compose [llvm] }}
"#,
                dist = dist.display(),
                sha = actual_sha
            ),
        )
        .unwrap();

        let store_sig_ok = tmp.join("store-sig-ok");
        let sig_ok = Command::new(graft_bin())
            .args(["lock"])
            .arg(&signed_recipe)
            .arg("-o")
            .arg(proj.join("signed.lock"))
            .env("GRAFT_STORE", &store_sig_ok)
            .output()
            .unwrap();
        assert!(
            sig_ok.status.success(),
            "signed archive lock failed:\n{}",
            String::from_utf8_lossy(&sig_ok.stderr)
        );
        let signed_lock_text = fs::read_to_string(proj.join("signed.lock")).unwrap();
        assert!(
            signed_lock_text.contains(".tar.zst.sig"),
            "{}",
            signed_lock_text
        );

        // Tamper with the `.sig` file and lock into a fresh store -> must reject!
        fs::write(&sig_file, b"corrupted-signature").unwrap();
        let store_sig_bad = tmp.join("store-sig-bad");
        let sig_bad = Command::new(graft_bin())
            .args(["lock"])
            .arg(&signed_recipe)
            .arg("-o")
            .arg(proj.join("signed-bad.lock"))
            .env("GRAFT_STORE", &store_sig_bad)
            .output()
            .unwrap();
        assert!(!sig_bad.status.success());
        let bad_err = String::from_utf8_lossy(&sig_bad.stderr);
        assert!(
            bad_err.contains("signature verification FAILED"),
            "expected signature verification failure, got:\n{}",
            bad_err
        );
    }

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

fn unshare_backend_available() -> bool {
    let (Some(unshare), Some(_mount)) = (which("unshare"), which("mount")) else {
        return false;
    };
    Command::new(unshare)
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn bwrap_backend_available() -> bool {
    let Some(bwrap) = which("bwrap") else {
        return false;
    };
    Command::new(bwrap)
        .args(["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Builds a self-contained mock `.apk` containing host `/bin/sh` and its `ldd` shared libraries
/// so `unshare`/`bwrap` chroot tests can execute `#!/bin/sh` scripts offline on any Linux host.
fn build_host_sh_mock_apk() -> Option<Vec<u8>> {
    let sh_bytes = fs::read("/bin/sh").ok()?;
    let mut entries: Vec<(String, u32, Vec<u8>)> = vec![("bin/sh".to_string(), 0o755, sh_bytes)];
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    seen.insert("bin/sh".to_string());

    // Collect shared library dependencies of `/bin/sh` if it is dynamically linked.
    if let Some(ldd) = which("ldd") {
        if let Ok(out) = Command::new(ldd).arg("/bin/sh").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let path_tok = if let Some((_, rhs)) = line.split_once("=>") {
                    rhs.split_whitespace().next()
                } else {
                    line.split_whitespace().next()
                };
                let Some(p) = path_tok.filter(|t| t.starts_with('/')) else {
                    continue;
                };
                let rel = p.trim_start_matches('/').to_string();
                if rel.is_empty() || !seen.insert(rel.clone()) {
                    continue;
                }
                let Ok(bytes) = fs::read(p) else {
                    return None;
                };
                entries.push((rel, 0o755, bytes));
            }
        }
    }

    let refs: Vec<(&str, u32, &[u8])> = entries
        .iter()
        .map(|(p, m, b)| (p.as_str(), *m, b.as_slice()))
        .collect();
    Some(make_targz(&refs))
}

#[test]
fn cli_archive_shell_scripts_task_develop_and_env_across_backends() {
    use sha2::{Digest, Sha256};

    let tmp = temp_dir("archive-shell-scripts");
    let store = tmp.join("store");
    let dist = tmp.join("dist");
    let proj = tmp.join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Build a local `.tar.zst` archive fixture (with `strip = 1`).
    let mut tar_bytes = Vec::new();
    {
        let mut b = tar::Builder::new(&mut tar_bytes);
        let add = |b: &mut tar::Builder<&mut Vec<u8>>, path: &str, data: &[u8], mode: u32| {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(mode);
            hdr.set_cksum();
            b.append_data(&mut hdr, path, data).unwrap();
        };
        add(
            &mut b,
            "LLVM-23.1.3-Linux-X64/bin/fake-clang",
            b"#!/bin/sh\necho \"fake-clang-23 $*\"\nread -r line < \"$JIHOO_LLVM\"\necho \"$line\"\n",
            0o755,
        );
        add(
            &mut b,
            "LLVM-23.1.3-Linux-X64/lib/libLLVM.so.23.1",
            b"FAKE-LLVM-SO-23.1\n",
            0o644,
        );
        b.finish().unwrap();
    }
    let zst_bytes = wrap_zstd_raw_frame(&tar_bytes);
    let actual_sha = hex::encode(Sha256::digest(&zst_bytes));

    let rel_dir = dist.join("llvm/llvm-project/releases/download/llvmorg-23.1.3");
    fs::create_dir_all(&rel_dir).unwrap();
    let arch = std::env::consts::ARCH;
    let asset_name = if arch == "aarch64" {
        "LLVM-23.1.3-Linux-ARM64.tar.zst"
    } else {
        "LLVM-23.1.3-Linux-X64.tar.zst"
    };
    let archive_file = rel_dir.join(asset_name);
    fs::write(&archive_file, &zst_bytes).unwrap();

    // 1. Standalone archive shell WITHOUT `hook` (mirrors `examples/github_release.graft`):
    //    test `graft task` (`loader` & `--host`), `graft develop`, and `graft env` offline.
    let standalone_proj = proj.join("standalone");
    fs::create_dir_all(&standalone_proj).unwrap();
    let standalone_recipe = standalone_proj.join("graft.graft");
    fs::write(
        &standalone_recipe,
        format!(
            r#"
let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  base_url = "file://{dist}",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = {{
    x86_64 = "{sha}",
    aarch64 = "{sha}",
  }},
  strip = 1,
}}

let default = shell {{
  env = compose [llvm],
  vars = {{
    JIHOO_LLVM = "${{llvm}}/lib/libLLVM.so.23.1",
  }},
  scripts = {{
    clang-version = {{
      exec = "fake-clang --version",
      desc = "Verify fake-clang is on PATH",
    }},
    read-direct = {{
      exec = "read -r line < \"${{llvm}}/lib/libLLVM.so.23.1\" && echo \"DIRECT:$line\"",
      desc = "Verify direct archive interpolation inside script exec",
    }},
  }},
}}
"#,
            dist = dist.display(),
            sha = actual_sha,
        ),
    )
    .unwrap();

    let lock_out = Command::new(graft_bin())
        .args(["lock"])
        .arg(&standalone_recipe)
        .arg("-o")
        .arg(standalone_proj.join("graft.lock"))
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "standalone archive lock failed:\n{}",
        String::from_utf8_lossy(&lock_out.stderr)
    );

    // Run `graft task` on `--backend loader` and `--host` (both tasks, 100% offline).
    for (label, flag) in [
        ("loader", &["--backend", "loader"][..]),
        ("host", &["--host"][..]),
    ] {
        let out = Command::new(graft_bin())
            .args(["task", "-f"])
            .arg(&standalone_recipe)
            .arg("--locked")
            .args(flag)
            .arg("clang-version")
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "graft task clang-version ({label}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("fake-clang-23 --version"),
            "{label}: {stdout}"
        );
        assert!(stdout.contains("FAKE-LLVM-SO-23.1"), "{label}: {stdout}");

        let direct = Command::new(graft_bin())
            .args(["task", "-f"])
            .arg(&standalone_recipe)
            .arg("--locked")
            .args(flag)
            .arg("read-direct")
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            direct.status.success(),
            "graft task read-direct ({label}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&direct.stdout),
            String::from_utf8_lossy(&direct.stderr)
        );
        assert!(
            String::from_utf8_lossy(&direct.stdout).contains("DIRECT:FAKE-LLVM-SO-23.1"),
            "{label}: {}",
            String::from_utf8_lossy(&direct.stdout)
        );
    }

    // `graft develop --backend loader -c <task>` and `graft env` work with the same shell.
    for task_cmd in ["clang-version", "/graft-scripts/clang-version"] {
        let dev_out = Command::new(graft_bin())
            .args(["develop"])
            .arg(&standalone_recipe)
            .args(["--locked", "--backend", "loader", "-c", task_cmd])
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            dev_out.status.success(),
            "graft develop -c {task_cmd} (loader) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&dev_out.stdout),
            String::from_utf8_lossy(&dev_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&dev_out.stdout);
        assert!(stdout.contains("fake-clang-23 --version"), "{stdout}");
        assert!(stdout.contains("FAKE-LLVM-SO-23.1"), "{stdout}");
    }

    let env_out = Command::new(graft_bin())
        .args(["env"])
        .arg(&standalone_recipe)
        .args(["--locked", "--shell", "json"])
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        env_out.status.success(),
        "graft env failed:\n{}",
        String::from_utf8_lossy(&env_out.stderr)
    );
    let env_json: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();
    let llvm_so = env_json["vars"]["JIHOO_LLVM"].as_str().unwrap();
    assert!(
        std::path::Path::new(llvm_so).is_file(),
        "JIHOO_LLVM missing: {llvm_so}"
    );
    let direct_exec = env_json["scripts"]["read-direct"]["exec"].as_str().unwrap();
    assert!(
        !direct_exec.contains("\"/graft/pkg/"),
        "graft env should rewrite /graft/pkg/ in scripts: {direct_exec}"
    );
    let scripts_path_dir = env_json["path"][0].as_str().unwrap();
    assert!(
        std::path::Path::new(scripts_path_dir)
            .join("clang-version")
            .is_file(),
        "graft env should put materialized scripts first on PATH: {scripts_path_dir}"
    );

    // 2. Composed distro + archive shell (like `examples/github_release.graft`) on `unshare`
    //    (and `bwrap` when installed) + `loader`, testing `graft task`, `graft develop`, and `graft env`.
    let has_unshare = unshare_backend_available();
    let has_bwrap = bwrap_backend_available();
    if !has_unshare && !has_bwrap {
        eprintln!("skipping unshare/bwrap archive-script check (neither backend available)");
        let _ = fs::remove_dir_all(&tmp);
        return;
    }

    let Some(base_sh_apk) = build_host_sh_mock_apk() else {
        eprintln!("skipping unshare/bwrap archive-script check (could not package host /bin/sh)");
        let _ = fs::remove_dir_all(&tmp);
        return;
    };

    let main_index_text = format!(
        "C:Q1basesh==\nP:base-sh\nV:1.0-r0\nA:{arch}\nS:{}\nI:4096\nT:Minimal POSIX sh\nL:MIT\n\n",
        base_sh_apk.len()
    );
    let main_index_gz = make_targz(&[("APKINDEX", 0o644, main_index_text.as_bytes())]);
    let community_index_gz = make_targz(&[("APKINDEX", 0o644, b"")]);
    let mut routes = mock_http::Routes::new();
    routes.insert(format!("/v3.21/main/{arch}/APKINDEX.tar.gz"), main_index_gz);
    routes.insert(
        format!("/v3.21/community/{arch}/APKINDEX.tar.gz"),
        community_index_gz,
    );
    routes.insert(
        format!("/v3.21/main/{arch}/base-sh-1.0-r0.apk"),
        base_sh_apk,
    );
    let Some(server) = mock_http::MockServer::start(routes) else {
        let _ = fs::remove_dir_all(&tmp);
        return;
    };

    let composed_proj = proj.join("composed");
    fs::create_dir_all(&composed_proj).unwrap();
    let composed_recipe = composed_proj.join("graft.graft");
    fs::write(
        &composed_recipe,
        format!(
            r#"
import alpine from registry.alpine {{ release = "3.21", arch = "{arch}" }}

let llvm = github {{
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  base_url = "file://{dist}",
  asset = {{
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  }},
  sha256 = {{
    x86_64 = "{sha}",
    aarch64 = "{sha}",
  }},
  strip = 1,
  domain = alpine,
}}

let default = shell {{
  env = compose(alpine.{{ base-sh }} ++ [llvm]),
  vars = {{
    JIHOO_LLVM = "${{llvm}}/lib/libLLVM.so.23.1",
  }},
  scripts = {{
    clang-version = {{
      exec = "fake-clang --version",
      desc = "Verify fake-clang is on PATH",
    }},
    read-direct = {{
      exec = "read -r line < \"${{llvm}}/lib/libLLVM.so.23.1\" && echo \"DIRECT:$line\"",
      desc = "Verify direct archive interpolation inside script exec",
    }},
  }},
}}
"#,
            arch = arch,
            dist = dist.display(),
            sha = actual_sha,
        ),
    )
    .unwrap();

    let composed_lock = Command::new(graft_bin())
        .args(["lock"])
        .arg(&composed_recipe)
        .arg("-o")
        .arg(composed_proj.join("graft.lock"))
        .env("GRAFT_STORE", &store)
        .env("GRAFT_ALPINE_MIRROR", &server.base_url)
        .output()
        .unwrap();
    assert!(
        composed_lock.status.success(),
        "composed archive lock failed:\n{}",
        String::from_utf8_lossy(&composed_lock.stderr)
    );
    drop(server);
    fs::remove_file(&archive_file).unwrap();

    let mut backends: Vec<&str> = vec!["loader"];
    if has_unshare {
        backends.push("unshare");
    }
    if has_bwrap {
        backends.push("bwrap");
    }

    for backend in backends {
        let task_out = Command::new(graft_bin())
            .args(["task", "-f"])
            .arg(&composed_recipe)
            .args(["--locked", "--backend", backend, "clang-version"])
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            task_out.status.success(),
            "graft task clang-version ({backend}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&task_out.stdout),
            String::from_utf8_lossy(&task_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&task_out.stdout);
        assert!(
            stdout.contains("fake-clang-23 --version"),
            "{backend}: {stdout}"
        );
        assert!(stdout.contains("FAKE-LLVM-SO-23.1"), "{backend}: {stdout}");

        let direct_out = Command::new(graft_bin())
            .args(["task", "-f"])
            .arg(&composed_recipe)
            .args(["--locked", "--backend", backend, "read-direct"])
            .env("GRAFT_STORE", &store)
            .env("GRAFT_OFFLINE", "1")
            .output()
            .unwrap();
        assert!(
            direct_out.status.success(),
            "graft task read-direct ({backend}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&direct_out.stdout),
            String::from_utf8_lossy(&direct_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&direct_out.stdout).contains("DIRECT:FAKE-LLVM-SO-23.1"),
            "{backend}: {}",
            String::from_utf8_lossy(&direct_out.stdout)
        );

        for dev_cmd in ["clang-version", "/graft-scripts/read-direct"] {
            let dev_out = Command::new(graft_bin())
                .args(["develop"])
                .arg(&composed_recipe)
                .args(["--locked", "--backend", backend, "-c", dev_cmd])
                .env("GRAFT_STORE", &store)
                .env("GRAFT_OFFLINE", "1")
                .output()
                .unwrap();
            assert!(
                dev_out.status.success(),
                "graft develop -c {dev_cmd} ({backend}) failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&dev_out.stdout),
                String::from_utf8_lossy(&dev_out.stderr)
            );
            let dev_stdout = String::from_utf8_lossy(&dev_out.stdout);
            assert!(
                dev_stdout.contains("FAKE-LLVM-SO-23.1"),
                "{backend} ({dev_cmd}): {dev_stdout}"
            );
        }

        // Non-pure unshare devshells map namespace root back to the caller's uid (#4) and use the
        // host's `/etc/passwd`, so tools like Bundler do not see root. Only sh builtins here.
        if backend == "unshare" {
            let host_uid = host_uid();
            let id_out = Command::new(graft_bin())
                .args(["develop"])
                .arg(&composed_recipe)
                .args(["--locked", "--backend", backend, "-c", "/bin/sh", "-c"])
                .arg(
                    "while read -r k v rest; do [ \"$k\" = Uid: ] && echo \"UID:$v\"; done < /proc/self/status; \
                     while read -r l; do echo \"PW:$l\"; done < /etc/passwd",
                )
                .env("GRAFT_STORE", &store)
                .env("GRAFT_OFFLINE", "1")
                .output()
                .unwrap();
            let id_stdout = String::from_utf8_lossy(&id_out.stdout);
            assert!(
                id_out.status.success(),
                "unshare identity probe failed:\n{id_stdout}\n{}",
                String::from_utf8_lossy(&id_out.stderr)
            );
            if host_uid != 0 && unshare_supports_map_user() {
                assert!(
                    id_stdout.contains(&format!("UID:{host_uid}\n")),
                    "expected caller uid {host_uid}: {id_stdout}"
                );
                let host_has_entry = fs::read_to_string("/etc/passwd")
                    .unwrap_or_default()
                    .lines()
                    .any(|l| l.split(':').nth(2) == Some(&host_uid.to_string()));
                if host_has_entry {
                    assert!(
                        id_stdout.lines().any(|l| l.starts_with("PW:")
                            && l.split(':').nth(3) == Some(&host_uid.to_string())),
                        "expected the host passwd entry for {host_uid}: {id_stdout}"
                    );
                }

                // Commands the env lacks (only `sh` is installed) run on the host (`uname`),
                // in the host's view of the working directory.
                let pass_out = Command::new(graft_bin())
                    .args(["develop"])
                    .arg(&composed_recipe)
                    .args(["--locked", "--backend", backend, "-c", "/bin/sh", "-c"])
                    .arg("uname -s && pwd")
                    .current_dir(&proj)
                    .env("GRAFT_STORE", &store)
                    .env("GRAFT_OFFLINE", "1")
                    .output()
                    .unwrap();
                let pass_stdout = String::from_utf8_lossy(&pass_out.stdout);
                assert!(
                    pass_out.status.success() && pass_stdout.starts_with("Linux\n"),
                    "host passthrough failed:\n{pass_stdout}\n{}",
                    String::from_utf8_lossy(&pass_out.stderr)
                );
            } else {
                assert!(id_stdout.contains("UID:0\n"), "{id_stdout}");
            }

            // `--pure` stays fully isolated: no host fallback.
            let pure_out = Command::new(graft_bin())
                .args(["develop"])
                .arg(&composed_recipe)
                .args([
                    "--locked",
                    "--pure",
                    "--backend",
                    backend,
                    "-c",
                    "/bin/sh",
                    "-c",
                ])
                .arg("uname -s")
                .env("GRAFT_STORE", &store)
                .env("GRAFT_OFFLINE", "1")
                .output()
                .unwrap();
            assert!(
                !pure_out.status.success(),
                "{}",
                String::from_utf8_lossy(&pure_out.stdout)
            );
        }

        // Ergonomic bwrap: a command in the caller's `~/.local/bin` (#2) and a host-only command
        // run inside the devshell (host fallback after the env's own `/usr/bin`, or, without
        // host passthrough, the inherited `$HOME` PATH entry).
        if backend == "bwrap" {
            let fake_home = tmp.join("home");
            let user_bin = fake_home.join(".local/bin");
            fs::create_dir_all(&user_bin).unwrap();
            let hello = user_bin.join("hello-graft");
            fs::write(&hello, b"#!/bin/sh\necho HELLO-USER\n").unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hello, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let path_out = Command::new(graft_bin())
                .args(["develop"])
                .arg(&composed_recipe)
                .args(["--locked", "--backend", backend, "-c", "/bin/sh", "-c"])
                .arg("echo \"PATH=$PATH\"; hello-graft; uname -s || echo NO-HOST")
                .env("GRAFT_STORE", &store)
                .env("GRAFT_OFFLINE", "1")
                .env("HOME", &fake_home)
                .env(
                    "PATH",
                    format!("{}:{}", user_bin.display(), std::env::var("PATH").unwrap()),
                )
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&path_out.stdout);
            let err = String::from_utf8_lossy(&path_out.stderr);
            let path_line = out
                .lines()
                .find_map(|l| l.strip_prefix("PATH="))
                .unwrap_or_default();
            let entries: Vec<&str> = path_line.split(':').collect();
            let usr_bin_pos = entries.iter().position(|e| *e == "/usr/bin");
            let host_bin_pos = entries
                .iter()
                .position(|e| e.starts_with("/graft-host/") && e.contains("/host-bin/"));
            let user_pos = entries
                .iter()
                .position(|e| *e == user_bin.to_str().unwrap());
            let fallback_pos = host_bin_pos.or(user_pos);
            assert!(
                matches!((fallback_pos, usr_bin_pos), (Some(f), Some(b)) if f > b),
                "host fallback should follow /usr/bin: {path_line}"
            );
            assert!(out.contains("HELLO-USER\n"), "{out}\n{err}");
            if host_bin_pos.is_some() {
                assert!(
                    out.contains("Linux\n"),
                    "host `uname` via fallback: {out}\n{err}"
                );
            }
        }
    }

    // `--host` keeps the caller's shell and host programs (absent from the FHS env) next to the
    // env's scripts and vars (#5).
    let host_out = Command::new(graft_bin())
        .args(["develop", "--host"])
        .arg(&composed_recipe)
        .args(["--locked", "-c", "sh", "-c"])
        .arg("uname -s && clang-version && echo \"DEV:$GRAFT_DEV_SHELL\"")
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    let host_stdout = String::from_utf8_lossy(&host_out.stdout);
    assert!(
        host_out.status.success(),
        "graft develop --host failed:\n{host_stdout}\n{}",
        String::from_utf8_lossy(&host_out.stderr)
    );
    assert!(host_stdout.starts_with("Linux\n"), "{host_stdout}");
    assert!(host_stdout.contains("FAKE-LLVM-SO-23.1"), "{host_stdout}");
    assert!(host_stdout.contains("DEV:default"), "{host_stdout}");

    let conflict = Command::new(graft_bin())
        .args(["develop", "--host", "--pure"])
        .arg(&composed_recipe)
        .args(["--locked", "-c", "true"])
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    let _ = fs::remove_dir_all(&tmp);
}

fn host_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").unwrap().uid()
}

fn unshare_supports_map_user() -> bool {
    which("unshare")
        .and_then(|u| Command::new(u).arg("--help").output().ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("--map-user"))
        .unwrap_or(false)
}

/// A fresh scratch directory for signing fixtures.
fn tmp_sign_dir() -> Option<PathBuf> {
    let dir = temp_dir("mock-void-signing");
    fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

#[test]
fn test_lock_defaults_to_recipe_dir_and_commands_find_it() {
    let tmp = temp_dir("lock-default-dir");
    let store = tmp.join("store");
    let dist = tmp.join("dist");
    let recipes_dir = tmp.join("recipes/sub");
    let work_cwd = tmp.join("other-cwd");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&dist).unwrap();
    fs::create_dir_all(&recipes_dir).unwrap();
    fs::create_dir_all(&work_cwd).unwrap();

    let script = b"#!/bin/sh\necho \"LOCK-PATH-OK\"\n";
    let tgz_bytes = make_targz(&[("demo-1.0/bin/demo", 0o755, script)]);
    let sha = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&tgz_bytes))
    };
    let archive_path = dist.join("demo-1.0.tar.gz");
    fs::write(&archive_path, &tgz_bytes).unwrap();

    let recipe_path = recipes_dir.join("demo.graft");
    fs::write(
        &recipe_path,
        format!(
            r#"
let demo = archive {{
  name = "demo",
  url = "file://{archive}",
  sha256 = "{sha}",
  strip = 1,
}}

let default = shell {{
  tools = [isolate demo],
  vars = {{
    DEMO_BIN = "${{demo}}/bin/demo",
  }},
  scripts = {{
    greet = "demo",
  }},
}}
"#,
            archive = archive_path.display(),
            sha = sha,
        ),
    )
    .unwrap();

    let rel_recipe = "../recipes/sub/demo.graft";
    let expected_lock = recipes_dir.join("graft.lock");
    let stray_cwd_lock = work_cwd.join("graft.lock");

    // 1. `graft lock <sub/recipe.graft>` from another cwd writes `<sub/graft.lock>`, NOT `./graft.lock`.
    let lock_out = Command::new(graft_bin())
        .args(["lock", rel_recipe])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        lock_out.status.success(),
        "graft lock failed:\n{}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(
        expected_lock.is_file(),
        "expected lockfile next to recipe at {}",
        expected_lock.display()
    );
    assert!(
        !stray_cwd_lock.exists(),
        "graft lock must not write stray lockfile into cwd ({})",
        stray_cwd_lock.display()
    );

    // 2. `graft lock --check` without `-o` checks `<sub/graft.lock>`.
    let check_out = Command::new(graft_bin())
        .args(["lock", rel_recipe, "--check"])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        check_out.status.success(),
        "graft lock --check failed:\n{}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 3. Explicit `-o` still wins.
    let explicit_lock = work_cwd.join("custom.lock");
    let custom_out = Command::new(graft_bin())
        .args(["lock", rel_recipe, "-o", "custom.lock"])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .output()
        .unwrap();
    assert!(
        custom_out.status.success(),
        "graft lock -o custom.lock failed:\n{}",
        String::from_utf8_lossy(&custom_out.stderr)
    );
    assert!(explicit_lock.is_file(), "explicit -o lockfile should exist");

    // Remove source archive to ensure `--locked` replays strictly from CAS + recipe-dir lockfile.
    fs::remove_file(&archive_path).unwrap();

    // 4. `graft task -f <sub/recipe.graft> --locked` finds `<sub/graft.lock>` from another cwd.
    let task_out = Command::new(graft_bin())
        .args(["task", "-f", rel_recipe, "--locked", "greet"])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        task_out.status.success(),
        "graft task --locked failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&task_out.stdout),
        String::from_utf8_lossy(&task_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&task_out.stdout).contains("LOCK-PATH-OK"),
        "unexpected task stdout: {}",
        String::from_utf8_lossy(&task_out.stdout)
    );

    // 5. `graft env <sub/recipe.graft> --locked` finds `<sub/graft.lock>` from another cwd.
    let env_out = Command::new(graft_bin())
        .args(["env", rel_recipe, "--locked"])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        env_out.status.success(),
        "graft env --locked failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&env_out.stdout),
        String::from_utf8_lossy(&env_out.stderr)
    );
    let env_stdout = String::from_utf8_lossy(&env_out.stdout);
    assert!(
        env_stdout.contains("DEMO_BIN="),
        "expected DEMO_BIN in graft env output:\n{}",
        env_stdout
    );

    // 6. `graft audit <sub/recipe.graft>` also picks up `<sub/graft.lock>`.
    let audit_out = Command::new(graft_bin())
        .args(["audit", rel_recipe])
        .current_dir(&work_cwd)
        .env("GRAFT_STORE", &store)
        .env("GRAFT_OFFLINE", "1")
        .output()
        .unwrap();
    assert!(
        audit_out.status.success(),
        "graft audit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&audit_out.stdout),
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let audit_stderr = String::from_utf8_lossy(&audit_out.stderr);
    assert!(
        audit_stderr.contains("../recipes/sub/graft.lock"),
        "expected audit to load ../recipes/sub/graft.lock, got stderr:\n{}",
        audit_stderr
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_home_track_sync_clean_restore_and_world_files_offline() {
    let root = temp_dir("home-files");
    let home = root.join("home");
    fs::create_dir_all(home.join(".config/nvim")).unwrap();
    fs::create_dir_all(home.join(".config/gh")).unwrap();
    fs::create_dir_all(home.join(".docker")).unwrap();
    fs::write(home.join(".config/nvim/init.lua"), "vim.o.number = true\n").unwrap();
    fs::write(home.join(".config/gh/hosts.yml"), "oauth_token: x\n").unwrap();
    fs::write(home.join(".gitconfig"), "[user]\n").unwrap();
    fs::write(home.join(".docker/config.json"), "{}\n").unwrap();

    let run = |args: &[&str]| {
        let out = Command::new(graft_bin())
            .args(args)
            .env("HOME", &home)
            .env_remove("GRAFT_STORE")
            .env_remove("GRAFT_WORLD")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env("GRAFT_OFFLINE", "1")
            .output()
            .expect("run graft");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string()
                + &String::from_utf8_lossy(&out.stderr),
        )
    };
    let repo = home.join(".config/graft/dotfiles");

    // track: the content moves into the repository and a symlink stays behind
    let (ok, out) = run(&["home", "track", "~/.config/nvim", "~/.gitconfig"]);
    assert!(ok, "{}", out);
    assert_eq!(
        fs::read_link(home.join(".gitconfig")).unwrap(),
        repo.join(".gitconfig")
    );
    assert_eq!(
        fs::read_to_string(home.join(".config/nvim/init.lua")).unwrap(),
        "vim.o.number = true\n"
    );
    let world = fs::read_to_string(home.join(".config/graft/world.graft")).unwrap();
    assert!(world.contains("\"~/.gitconfig\""), "{}", world);
    let (ok, out) = run(&[
        "check",
        home.join(".config/graft/world.graft").to_str().unwrap(),
    ]);
    assert!(ok, "world.graft must type-check: {}", out);

    // credentials and graft's own directories are refused
    let (ok, out) = run(&["home", "track", "~/.config/gh"]);
    assert!(!ok && out.contains("hosts.yml"), "{}", out);
    let (ok, _) = run(&["home", "track", "~/.config/graft"]);
    assert!(!ok);

    // a program replaces the link with a regular file: sync takes the new content back
    fs::remove_file(home.join(".gitconfig")).unwrap();
    fs::write(
        home.join(".gitconfig"),
        "[user]\n  email = me@example.invalid\n",
    )
    .unwrap();
    let (_, out) = run(&["home", "status", "--no-size"]);
    assert!(out.contains("drifted"), "{}", out);
    let (ok, out) = run(&["home", "sync"]);
    assert!(ok, "{}", out);
    assert!(fs::symlink_metadata(home.join(".gitconfig"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::read_to_string(repo.join(".gitconfig"))
        .unwrap()
        .contains("email"));

    // untrack puts a regular directory back
    let (ok, out) = run(&["home", "untrack", "~/.config/nvim"]);
    assert!(ok, "{}", out);
    assert!(fs::symlink_metadata(home.join(".config/nvim"))
        .unwrap()
        .is_dir());
    assert!(!repo.join(".config/nvim").exists());

    // claim, then clean orphans to the trash and restore them
    let (ok, out) = run(&["home", "claim", "~/.config/gh", "keep"]);
    assert!(ok, "{}", out);
    let (ok, out) = run(&["home", "clean", "--yes"]);
    assert!(ok, "{}", out);
    if out.contains("~/.docker") {
        // Docker is not installed on this host: ~/.docker was an orphan.
        assert!(!home.join(".docker").exists());
        let (ok, out) = run(&["home", "restore"]);
        assert!(ok, "{}", out);
        assert!(home.join(".docker/config.json").exists());
    }
    let (ok, out) = run(&["home", "clean", "--yes", "~/.config"]);
    assert!(!ok && out.contains("refusing"), "{}", out);
    let (ok, out) = run(&["home", "empty-trash", "--yes"]);
    assert!(ok, "{}", out);

    let _ = fs::remove_dir_all(&root);
}
