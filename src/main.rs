mod cli;
mod commands;
mod inspect;

pub(crate) use commands::{eval_target_with_priority, TargetMode};

use clap::Parser as ClapParser;
use cli::{parse_env_overrides, Cli, Commands};
use commands::{exec, install, lang_tools, resolve, world};
use graft_core::profile::ProfileManager;
use graft_core::runtime;
use graft_core::store::Store;
use inspect::{render_completions, run_doctor, run_info, run_init, run_search, run_tree};
use std::collections::BTreeMap;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{}", commands::annotate_current_source_error(msg));
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Check { files, format } => lang_tools::cmd_check(files, format),
        Commands::Eval { file, hashes, json } => lang_tools::cmd_eval(file, hashes, json),
        Commands::Lock {
            file,
            target,
            output,
            refresh,
            recommends,
            check,
            arch,
        } => resolve::cmd_lock(file, target, arch, output, refresh, recommends, check),
        Commands::Develop {
            installable,
            target,
            backend,
            locked,
            refresh,
            pure,
            host,
            quiet,
            shell,
            env_vars,
            command,
        } => {
            let cli_env = parse_env_overrides(&env_vars)?;
            exec::run_develop(
                installable.as_deref(),
                target.as_deref(),
                backend.as_deref(),
                locked,
                refresh,
                pure,
                host,
                quiet,
                shell.as_deref(),
                &cli_env,
                &command,
            )
        }
        Commands::Env {
            installable,
            target,
            shell,
            locked,
            refresh,
            all_bins,
            direnv,
            env_vars,
        } => {
            let cli_env = parse_env_overrides(&env_vars)?;
            exec::run_env(
                installable.as_deref(),
                target.as_deref(),
                shell,
                locked,
                refresh,
                all_bins,
                direnv,
                &cli_env,
            )
        }
        Commands::Task {
            name,
            file,
            target,
            backend,
            locked,
            refresh,
            pure,
            host,
            json,
            args,
        } => exec::run_task(
            name.as_deref(),
            file.as_deref(),
            target.as_deref(),
            backend.as_deref(),
            locked,
            refresh,
            pure,
            host,
            json,
            &args,
        ),
        Commands::Run {
            installable,
            target,
            program,
            backend,
            locked,
            refresh,
            env_vars,
            args,
        } => {
            let cli_env = parse_env_overrides(&env_vars)?;
            exec::run_installable(
                installable.as_deref(),
                target.as_deref(),
                program.as_deref(),
                backend.as_deref(),
                locked,
                refresh,
                &cli_env,
                &args,
            )
        }
        Commands::Shell {
            installable,
            target,
            backend,
            locked,
            pure,
        } => exec::run_develop(
            installable.as_deref(),
            target.as_deref(),
            backend.as_deref(),
            locked,
            false,
            pure,
            false,
            false,
            None,
            &[],
            &[],
        ),
        Commands::Build {
            file,
            target,
            backend,
            locked,
            refresh,
            rebuild,
            out_link,
        } => exec::cmd_build(file, target, backend, locked, refresh, rebuild, out_link),
        Commands::Install {
            installable,
            target,
            locked,
            refresh,
        } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            let before = profile.load_current_manifest();
            install::install_installable(
                installable.as_deref(),
                target.as_deref(),
                locked,
                refresh,
                false,
                &store,
                &profile,
            )?;
            world::record_profile_install(&before);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } if name.as_deref() == Some("apt") => {
            world::cmd_upgrade_apt(None)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } if name.as_deref().is_some_and(|n| n.starts_with("apt:")) => {
            world::cmd_upgrade_apt(name.as_deref().and_then(|n| n.strip_prefix("apt:")))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } if name.as_deref() == Some("dnf") => {
            world::cmd_upgrade_dnf(None)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } if name.as_deref().is_some_and(|n| n.starts_with("dnf:")) => {
            world::cmd_upgrade_dnf(name.as_deref().and_then(|n| n.strip_prefix("dnf:")))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Upgrade { name } => {
            let world_only = name
                .as_deref()
                .is_some_and(|n| n == "node" || n.starts_with("npm:"));
            if !world_only {
                let store = Store::open(Store::default_root())?;
                let profile = ProfileManager::open(&store)?;
                install::run_upgrade(name.as_deref(), &store, &profile)?;
            }
            if world_only || name.is_none() {
                world::cmd_upgrade_world(name.as_deref())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Remove { name, yes, purge } if world::remove_targets_world(&name) => {
            world::cmd_remove(&name, yes, purge)
        }
        Commands::Remove { name, .. } => {
            let store = Store::open(Store::default_root())?;
            let profile = ProfileManager::open(&store)?;
            let origin = profile
                .load_current_manifest()
                .installed
                .get(&name)
                .and_then(|e| e.origin.clone());
            let (gen, bins) = profile.remove_package(&name)?;
            world::forget_profile_origin(origin.as_deref());
            println!(
                "REMOVED '{}' -> profile generation #{} (removed bins: {:?})",
                name, gen, bins
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Status { json } => world::cmd_status(json),
        Commands::Ui { port, no_open } => commands::ui::cmd_ui(port, no_open),
        Commands::Add { specs } => world::cmd_add(&specs),
        Commands::Adopt {
            specs,
            all,
            installer,
            uninstall,
            owns,
            data,
        } => world::cmd_adopt(
            &specs,
            all,
            world::AdoptOpts {
                installer,
                uninstall,
                owns,
                data,
            },
        ),
        Commands::Forget { specs } => world::cmd_forget(&specs),
        Commands::Apply { dry_run, yes } => world::cmd_apply(dry_run, yes),
        Commands::NpmGlobal { args } => world::cmd_npm_global(&args),
        Commands::Yolo {
            yes,
            dry_run,
            json,
            only,
        } => commands::yolo::cmd_yolo(yes, dry_run, json, only),
        Commands::Search {
            query,
            registry: reg_spec,
            limit,
            refresh,
            json,
        } => {
            run_search(&query, &reg_spec, limit, refresh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Info {
            installable,
            refresh,
            json,
        } => {
            run_info(&installable, refresh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor { json } => {
            run_doctor(json)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Init { force } => {
            run_init(force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Audit {
            installable,
            target,
            lock,
            min_severity,
            fail_on,
            strict,
            fixable,
            refresh,
            json,
        } => inspect::run_audit(&inspect::AuditArgs {
            installable,
            target,
            lock,
            min_severity,
            fail_on,
            strict,
            fixable,
            refresh,
            json,
        }),
        Commands::Tree {
            installable,
            target,
            refresh,
            recommends,
            why,
            json,
        } => {
            run_tree(
                installable.as_deref(),
                target.as_deref(),
                refresh,
                recommends,
                why.as_deref(),
                json,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::SelfInstall { release } => install::cmd_self_install(release),
        Commands::Profile { action } => install::cmd_profile(action),
        Commands::Home { action } => install::cmd_home(action),
        Commands::Gc {
            dry_run,
            keep_generations,
        } => install::cmd_gc(dry_run, keep_generations),
        Commands::Pkgbuild { action } => lang_tools::run_pkgbuild_command(action),
        Commands::Store { action, json } => install::cmd_store(action, json),
        Commands::Repl { file } => lang_tools::run_repl(file),
        Commands::Fmt {
            files,
            check,
            stdout,
            diff,
        } => lang_tools::cmd_fmt(files, check, stdout, diff),
        Commands::Completions { shell } => {
            print!("{}", render_completions(&shell)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::HostExec { argv } => Ok(ExitCode::from(
            graft_core::runtime::hostexec::client_main(&argv) as u8,
        )),
        Commands::ExecRootfs {
            rootfs,
            program,
            args,
        } => {
            let status =
                runtime::exec_in_rootfs(&rootfs, &program, &args, &BTreeMap::new(), None, None)?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{
        default_shell_pkg_for, parse_installable, parse_registry_spec, InstallableRef,
    };
    use crate::commands::create_out_link;
    use crate::commands::exec::resolve_build_binary;
    use crate::commands::resolve::lockfile_matches_value;
    use crate::inspect::generate_init_template;
    use graft_core::lang;
    use graft_core::lang::eval::Value;
    use graft_core::lang::types::{default_arch, AbiDomain, Type};
    use graft_core::registry;
    use graft_core::registry::solver;
    use graft_core::store::lockfile::{LockedEnv, Lockfile};
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn test_system_spec_and_string_record_keys() {
        let src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseSys = system {
                hostname = "graftbox",
                kernel = debian.linux-image-cloud-amd64,
                base = compose debian.{ bash, coreutils },
                apps = [ isolate alpine.jq ],
                files = {
                    "/etc/motd" = "Welcome to GraftOS!\n",
                },
                services = {
                    networking = {
                        description = "Bring up loopback",
                        exec = cmd "/bin/sh -c 'ip link set lo up'",
                        restart = "no",
                        after = [],
                    },
                    syslog = {
                        description = "System logger",
                        exec = cmd "/bin/busybox syslogd -n",
                        restart = "always",
                        after = ["networking"],
                    },
                },
            }

            let customSys = baseSys & {
                hostname = "devstation",
                files = {
                    "/etc/profile.d/hi.sh" = "export HI=1\n",
                },
                services = {
                    syslog = { enabled = false },
                },
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("system spec should eval");
        assert_eq!(types.get("customSys"), Some(&Type::System));
        match eval.bindings.get("customSys") {
            Some(Value::System(s)) => {
                assert_eq!(s.hostname, "devstation");
                assert_eq!(s.apps.len(), 1);
                assert_eq!(s.files.len(), 2);
                assert_eq!(s.files["/etc/motd"], "Welcome to GraftOS!\n");
                assert_eq!(s.files["/etc/profile.d/hi.sh"], "export HI=1\n");
                assert_eq!(s.services.len(), 2);
                assert!(s.services["networking"].enabled);
                assert!(!s.services["syslog"].enabled);
                assert_eq!(s.services["syslog"].restart, "always");
            }
            other => panic!("expected System, got {:?}", other),
        }
    }

    #[test]
    fn test_self_referential_open_record_override() {
        let src = r#"
            let base = {
                name = "ripgrep",
                version = "14.1.0",
                url = "https://example.com/${self.name}-${self.version}.tar.gz",
            }
            let bumped = base & {
                version = "15.0.0",
            }
            let out = bumped.url
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        match eval.bindings.get("out") {
            Some(Value::Str(s)) => assert_eq!(s, "https://example.com/ripgrep-15.0.0.tar.gz"),
            other => panic!("unexpected value: {:?}", other),
        }
    }

    #[test]
    fn test_super_override_in_merge() {
        let src = r#"
            let base = {
                flags = ["-O2"],
            }
            let debug = base & {
                flags = super.flags ++ ["-g"],
            }
            let res = debug.flags
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        assert_eq!(format!("{}", eval.bindings["res"]), "[\"-O2\", \"-g\"]");
    }

    #[test]
    fn test_pattern_matching() {
        let src = r#"
            let classify = fn(profile: String) -> match profile {
                "release" -> "-O3",
                "debug"   -> "-O0 -g",
                other     -> "-O1-" ++ other,
            }
            let a = classify("release")
            let b = classify("custom")
        "#;
        let (_, eval) = lang::check_and_eval(src).expect("should eval");
        assert_eq!(format!("{}", eval.bindings["a"]), "\"-O3\"");
        assert_eq!(format!("{}", eval.bindings["b"]), "\"-O1-custom\"");
    }

    #[test]
    fn test_abi_domain_mismatch_is_compile_time_type_error() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
            import debian from registry.debian { release = "bookworm", arch = "x86_64" }

            let bad = compose [ alpine.jq, debian.gcc ]
        "#;
        let err = lang::check_only(src).expect_err("must reject cross-distro compose");
        assert!(
            err.message.contains("ABI domain mismatch"),
            "unexpected error: {}",
            err.message
        );
    }

    #[test]
    fn test_cross_distro_mixing_via_isolate_passes_typecheck() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
            import debian from registry.debian { release = "bookworm", arch = "x86_64" }

            let good = shell {
                env = compose alpine.{ busybox, jq },
                tools = [
                    isolate debian.mawk,
                    isolate alpine.curl,
                ],
                vars = { LANG = "C.UTF-8" },
            }
        "#;
        let types = lang::check_only(src).expect("isolated cross-distro shell should typecheck");
        assert_eq!(types.get("good"), Some(&Type::Shell));
    }

    #[test]
    fn test_unison_style_canonical_ast_hash_ignores_comments_and_param_names() {
        let src1 = r#"
            -- first version with x and y
            let f1 = fn(x: Int, y: Int) -> x + y * 2
            /* renamed params & different whitespace */
            let f2 = fn(a: Int,   b: Int) -> a + b * 2
        "#;
        let (_, eval) = lang::check_and_eval(src1).expect("should eval");
        assert_eq!(
            eval.ast_hashes["f1"], eval.ast_hashes["f2"],
            "canonical AST hash must be invariant under alpha-renaming and comments!"
        );
    }

    #[test]
    fn test_apkindex_parser_and_provides_solver() {
        let fake_index = "\
C:Q1abc=
P:musl
V:1.2.5-r0
A:x86_64
S:400000
I:600000
T:the musl c library
L:MIT
p:so:libc.musl-x86_64.so.1=1.2.5

C:Q1def=
P:oniguruma
V:6.9.9-r0
A:x86_64
S:150000
I:500000
T:regular expressions library
L:BSD-2-Clause
D:so:libc.musl-x86_64.so.1
p:so:libonig.so.5=5.4.0

C:Q1ghi=
P:jq
V:1.7.1-r0
A:x86_64
S:120000
I:250000
T:lightweight JSON processor
L:MIT
D:so:libc.musl-x86_64.so.1 so:libonig.so.5
p:cmd:jq=1.7.1-r0
";
        let domain = AbiDomain {
            provider: "alpine".into(),
            release: "3.21".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = registry::RegistryIndex::new(domain);
        registry::alpine::parse_apkindex(fake_index, "https://example.com", &mut idx);

        let graph = solver::resolve(&idx, &["jq".to_string()]).expect("should resolve jq");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["jq", "musl", "oniguruma"]);
    }

    #[test]
    fn test_debian_packages_parser_with_or_depends() {
        let fake_deb = "\
Package: libc6
Version: 2.36-9
Architecture: amd64
Size: 2700000
SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Filename: pool/main/g/glibc/libc6_2.36-9_amd64.deb
Description: GNU C Library

Package: mawk
Version: 1.3.4.20200120-3.1
Architecture: amd64
Depends: libc6 (>= 2.34) | nonexistent-libc
Size: 100000
SHA256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
Filename: pool/main/m/mawk/mawk_1.3.4_amd64.deb
Description: Pattern scanning and text processing language
";
        let domain = AbiDomain {
            provider: "debian".into(),
            release: "bookworm".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
        };
        let mut idx = registry::RegistryIndex::new(domain);
        registry::debian::parse_debian_packages(
            fake_deb,
            "https://deb.debian.org/debian",
            &mut idx,
        );

        let graph = solver::resolve(&idx, &["mawk".to_string()]).expect("should resolve mawk");
        let names: Vec<&str> = graph.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["libc6", "mawk"]);
    }

    #[test]
    fn test_arch_desc_parser() {
        let desc = "\
%FILENAME%
jq-1.7.1-2-x86_64.pkg.tar.zst

%NAME%
jq

%VERSION%
1.7.1-2

%DESC%
Command-line JSON processor

%CSIZE%
245000

%ISIZE%
700000

%SHA256SUM%
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc

%ARCH%
x86_64

%DEPENDS%
glibc
oniguruma
";
        let pkg = registry::arch::parse_arch_desc(
            desc,
            "https://geo.mirror.pkgbuild.com/extra/os/x86_64",
        )
        .expect("should parse arch desc");
        assert_eq!(pkg.name, "jq");
        assert_eq!(pkg.version, "1.7.1-2");
        assert_eq!(pkg.depends, vec!["glibc", "oniguruma"]);
    }

    #[test]
    fn test_shell_hook_and_merge() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseShell = shell {
                env = compose alpine.{ busybox, jq },
                vars = { GREETING = "hello" },
                hook = "export BASE_HOOK=1",
            }

            let devShell = baseShell & {
                vars = { EXTRA = "yes" },
                shellHook = "export EXTRA_HOOK=2",
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("shell with hook should eval");
        assert_eq!(types.get("devShell"), Some(&Type::Shell));
        match eval.bindings.get("devShell") {
            Some(Value::Shell(sh)) => {
                assert_eq!(sh.vars.get("GREETING").map(String::as_str), Some("hello"));
                assert_eq!(sh.vars.get("EXTRA").map(String::as_str), Some("yes"));
                assert_eq!(
                    sh.hook.as_deref(),
                    Some("export BASE_HOOK=1\nexport EXTRA_HOOK=2")
                );
            }
            other => panic!("expected Shell, got {:?}", other),
        }
    }

    #[test]
    fn test_build_main_and_merge() {
        let src = r#"
            import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

            let baseApp = build {
                name = "hello-tool",
                toolchain = compose alpine.{ busybox },
                run = cmd "mkdir -p $OUT/bin",
                main = "hello",
            }

            let customApp = baseApp & {
                main = "hello-v2",
            }
        "#;
        let (types, eval) = lang::check_and_eval(src).expect("build with main should eval");
        assert_eq!(types.get("customApp"), Some(&Type::Build));
        match eval.bindings.get("customApp") {
            Some(Value::Build(b)) => {
                assert_eq!(b.name, "hello-tool");
                assert_eq!(b.main.as_deref(), Some("hello-v2"));
            }
            other => panic!("expected Build, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_installable_refs() {
        // Default `.` resolves to `./graft.graft`
        assert_eq!(
            parse_installable(None, None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("./graft.graft"),
                target: None,
            }
        );

        // Flake-style `.#dev`
        assert_eq!(
            parse_installable(Some(".#dev"), None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("./graft.graft"),
                target: Some("dev".into()),
            }
        );

        // File path with `#target`
        assert_eq!(
            parse_installable(Some("examples/devshell.graft#custom"), None).unwrap(),
            InstallableRef::File {
                path: PathBuf::from("examples/devshell.graft"),
                target: Some("custom".into()),
            }
        );

        // Default Debian installable (`debian#jq`) uses Trixie + bash
        assert_eq!(
            parse_installable(Some("debian#jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "debian".into(),
                    release: "trixie".into(),
                    arch: default_arch().into(),
                    repos: Default::default(),
                },
                packages: vec!["jq".into()],
            }
        );
        assert_eq!(default_shell_pkg_for("debian"), "bash");

        // Ad-hoc registry package (`alpine#jq`)
        assert_eq!(
            parse_installable(Some("alpine#jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "alpine".into(),
                    release: "3.21".into(),
                    arch: default_arch().into(),
                    repos: Default::default(),
                },
                packages: vec!["jq".into()],
            }
        );

        // Registry with explicit release, arch, and multiple packages
        assert_eq!(
            parse_installable(Some("debian:trixie:aarch64#mawk,jq"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "debian".into(),
                    release: "trixie".into(),
                    arch: "aarch64".into(),
                    repos: Default::default(),
                },
                packages: vec!["mawk".into(), "jq".into()],
            }
        );

        // Arch registry
        assert_eq!(
            parse_installable(Some("arch#ripgrep"), None).unwrap(),
            InstallableRef::Registry {
                domain: AbiDomain {
                    provider: "arch".into(),
                    release: "latest".into(),
                    arch: default_arch().into(),
                    repos: Default::default(),
                },
                packages: vec!["ripgrep".into()],
            }
        );

        // Conflict between `#target` and `--target`
        assert!(parse_installable(Some("examples/devshell.graft#a"), Some("b")).is_err());
        assert!(parse_installable(Some("alpine#jq"), Some("b")).is_err());
        assert!(parse_installable(Some("alpine#"), None).is_err());
    }

    #[test]
    fn test_resolve_build_binary_and_elf_interp() {
        let tmp = std::env::temp_dir().join(format!("graft-test-bin-{}", std::process::id()));
        let bin_dir = tmp.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("rg"), "#!/bin/sh\necho hi\n").unwrap();

        // Single binary auto-discovered even when build name differs (`ripgrep` -> `rg`)
        assert_eq!(
            resolve_build_binary(&tmp, None, None, "ripgrep").unwrap(),
            "rg"
        );
        // Explicit `main` overrides
        fs::write(bin_dir.join("helper"), "#!/bin/sh\necho helper\n").unwrap();
        assert_eq!(
            resolve_build_binary(&tmp, None, Some("helper"), "ripgrep").unwrap(),
            "helper"
        );
        // Multiple binaries without `main` or `--program` returns helpful error
        let err = resolve_build_binary(&tmp, None, None, "ripgrep").unwrap_err();
        assert!(err.contains("multiple binaries"), "unexpected err: {}", err);
        // `--program` selects explicitly
        assert_eq!(
            resolve_build_binary(&tmp, Some("rg"), None, "ripgrep").unwrap(),
            "rg"
        );

        let _ = fs::remove_dir_all(&tmp);

        // Minimal synthetic ELF64 header with PT_INTERP (p_type = 3)
        let mut elf = vec![0u8; 64 + 56];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        elf[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert!(runtime::elf_has_interp(&elf));

        // Change p_type to PT_LOAD (1) -> no PT_INTERP (static)
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        assert!(!runtime::elf_has_interp(&elf));
    }

    #[test]
    fn test_cli_definition_and_develop_run_parsing() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        // Verify `graft develop` parses with `-c` and hyphenated args
        let cli = Cli::try_parse_from([
            "graft",
            "develop",
            "examples/devshell.graft",
            "-c",
            "sh",
            "-c",
            "echo hi",
        ])
        .expect("develop -c should parse");
        match cli.command {
            Commands::Develop {
                installable,
                command,
                ..
            } => {
                assert_eq!(installable.as_deref(), Some("examples/devshell.graft"));
                assert_eq!(command, vec!["sh", "-c", "echo hi"]);
            }
            _ => panic!("expected Develop"),
        }

        // Verify `graft run` parses ad-hoc registry installable + forwarded args
        let cli = Cli::try_parse_from(["graft", "run", "alpine#jq", "--", "--version"])
            .expect("run alpine#jq should parse");
        match cli.command {
            Commands::Run {
                installable, args, ..
            } => {
                assert_eq!(installable.as_deref(), Some("alpine#jq"));
                assert_eq!(args, vec!["--version"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn test_extended_nixos_replacement_system_and_home_specs() {
        let src = r#"
            import debian from registry.debian { release = "trixie", arch = "x86_64" }
            import arch from registry.arch { release = "latest", arch = "x86_64" }

            let myTool = build {
                name = "mytool",
                toolchain = compose debian.{ bash, coreutils },
                run = cmd "mkdir -p $OUT/bin && echo hi > $OUT/bin/mytool",
                vars = { CC = "gcc" },
            }

            let base = system {
                hostname = "nixos",
                timezone = "Asia/Seoul",
                locale = {
                    default = "en_US.UTF-8",
                    extra = { LC_TIME = "ko_KR.UTF-8" },
                },
                bootloader = {
                    kind = "systemd-boot",
                    efi_can_touch_variables = true,
                    kernel_params = ["quiet"],
                },
                kernel_modules = {
                    initrd = ["nvme", "btrfs"],
                    boot = ["kvm-amd"],
                },
                kernel = debian.linux-image-amd64,
                firmware = compose debian.{ amd64-microcode, firmware-linux-nonfree },
                base = compose debian.{ systemd, bash, coreutils },
                filesystems = {
                    "/" = { device = "/dev/disk/by-uuid/1111", fsType = "btrfs", options = ["subvol=@"] },
                    "/boot" = { device = "/dev/disk/by-uuid/2222", fsType = "vfat", options = ["fmask=0077"] },
                },
                swap = [ "/dev/disk/by-uuid/3333" ],
                users = {
                    jihoo = {
                        uid = 1000,
                        description = "jihoo",
                        groups = ["wheel", "networkmanager"],
                    },
                },
            }

            let merged = base & {
                extra_packages = debian.{ vim, git },
                builds = [ myTool ],
                apps = [ isolate arch.ghostty ],
            }

            let myHome = home {
                username = "jihoo",
                home_dir = "/tmp/graft-home-test",
                packages = [ isolate arch.ripgrep ],
                builds = [ myTool ],
                files = {
                    ".gitconfig" = "[user]\n\tname = jihoo\n",
                },
                vars = {
                    EDITOR = "nvim",
                },
            }
        "#;

        let (types, eval) = lang::check_and_eval(src).expect("extended system+home must eval");
        assert_eq!(types.get("merged"), Some(&Type::System));
        assert_eq!(types.get("myHome"), Some(&Type::Home));

        match eval.bindings.get("merged") {
            Some(Value::System(s)) => {
                assert_eq!(s.timezone.as_deref(), Some("Asia/Seoul"));
                assert_eq!(s.locale.as_ref().unwrap().default, "en_US.UTF-8");
                assert_eq!(s.locale.as_ref().unwrap().extra["LC_TIME"], "ko_KR.UTF-8");
                assert_eq!(s.bootloader.as_ref().unwrap().kind, "systemd-boot");
                assert_eq!(s.kernel_modules.initrd, vec!["nvme", "btrfs"]);
                assert_eq!(s.kernel_modules.boot, vec!["kvm-amd"]);
                assert_eq!(s.base.packages.len(), 5); // systemd, bash, coreutils + vim, git
                assert_eq!(s.builds.len(), 1);
                assert_eq!(s.apps.len(), 1);
                assert_eq!(s.filesystems.len(), 2);
                assert_eq!(s.swap, vec!["/dev/disk/by-uuid/3333"]);
                assert_eq!(s.users["jihoo"].uid, Some(1000));
            }
            other => panic!("expected System, got {:?}", other),
        }

        match eval.bindings.get("myHome") {
            Some(Value::Home(h)) => {
                assert_eq!(h.username, "jihoo");
                assert_eq!(h.packages.len(), 1);
                assert_eq!(h.builds.len(), 1);
                assert_eq!(h.files[".gitconfig"], "[user]\n\tname = jihoo\n".into());
                assert_eq!(h.vars["EDITOR"], "nvim");
            }
            other => panic!("expected Home, got {:?}", other),
        }
    }

    #[test]
    fn test_lockfile_matches_value() {
        let (_, eval) = lang::check_and_eval(
            r#"
                import debian from registry.debian { release = "trixie", arch = "x86_64" }
                let dev = shell {
                    env = compose debian.{ bash, jq },
                }
            "#,
        )
        .unwrap();
        let val = eval.bindings.get("dev").unwrap();
        let mut lf = Lockfile::new();
        lf.environments.insert(
            "primary".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["jq".into(), "bash".into()],
                packages: vec![],
                variant: None,
            },
        );
        assert!(lockfile_matches_value(&lf, val));

        // Changing a package invalidates the match
        lf.environments
            .get_mut("primary")
            .unwrap()
            .roots
            .push("curl".into());
        assert!(!lockfile_matches_value(&lf, val));

        // Build DAG lockfile matching checks recursive input toolchains too
        let (_, dag_eval) = lang::check_and_eval(
            r#"
                import debian from registry.debian { release = "trixie", arch = "x86_64" }
                let gen = build {
                    name = "gen",
                    toolchain = compose debian.{ bash },
                    run = cmd "mkdir -p $OUT/bin",
                }
                let app = build {
                    name = "app",
                    toolchain = compose debian.{ bash, coreutils },
                    inputs = [ gen ],
                    run = cmd "mkdir -p $OUT/bin",
                }
            "#,
        )
        .unwrap();
        let dag_val = dag_eval.bindings.get("app").unwrap();
        let mut dag_lf = Lockfile::new();
        dag_lf.environments.insert(
            "toolchain".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["bash".into(), "coreutils".into()],
                packages: vec![],
                variant: None,
            },
        );
        // Missing upstream input toolchain -> must NOT match!
        assert!(!lockfile_matches_value(&dag_lf, dag_val));
        dag_lf.environments.insert(
            "input-0-gen".into(),
            LockedEnv {
                domain: "debian:trixie:x86_64".into(),
                provider: "debian".into(),
                release: "trixie".into(),
                arch: "x86_64".into(),
                roots: vec!["bash".into()],
                packages: vec![],
                variant: None,
            },
        );
        assert!(lockfile_matches_value(&dag_lf, dag_val));
    }

    #[test]
    fn test_parse_registry_spec_and_new_cli_commands() {
        let d = parse_registry_spec("debian").unwrap();
        assert_eq!(d.provider, "debian");
        assert_eq!(d.release, "trixie");

        let d2 = parse_registry_spec("debian:sid:aarch64").unwrap();
        assert_eq!(d2.release, "sid");
        assert_eq!(d2.arch, "aarch64");
        assert!(parse_registry_spec("unknown").is_err());

        assert!(Cli::try_parse_from(["graft", "install", "debian#jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "remove", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "search", "ripgrep", "-r", "debian"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "info", "debian#jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "doctor"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "init", "--force"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "tree", "debian#jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "lock", "graft.graft", "--check"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "profile", "diff", "1", "2"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "upgrade"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "upgrade", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "profile", "upgrade", "jq"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "build", "graft.graft", "-o", "result"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "store", "clean-cache"]).is_ok());

        // Verify atomic `create_out_link` creates, updates, and refuses to overwrite non-symlinks
        let ol_dir = std::env::temp_dir().join(format!("graft-outlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ol_dir);
        let t1 = ol_dir.join("out1");
        let t2 = ol_dir.join("out2");
        fs::create_dir_all(&t1).unwrap();
        fs::create_dir_all(&t2).unwrap();
        let link = ol_dir.join("result");
        create_out_link(&link, &t1).unwrap();
        assert_eq!(
            fs::read_link(&link).unwrap(),
            fs::canonicalize(&t1).unwrap()
        );
        create_out_link(&link, &t2).unwrap();
        assert_eq!(
            fs::read_link(&link).unwrap(),
            fs::canonicalize(&t2).unwrap()
        );
        let plain = ol_dir.join("plain-file");
        fs::write(&plain, b"keep").unwrap();
        assert!(create_out_link(&plain, &t1).is_err());
        let _ = fs::remove_dir_all(&ol_dir);
        assert!(Cli::try_parse_from([
            "graft",
            "develop",
            "graft.graft",
            "-e",
            "FOO=bar",
            "--env",
            "BAZ=1=2",
            "-c",
            "env"
        ])
        .is_ok());
        assert_eq!(
            parse_env_overrides(&["FOO=bar".into(), "A=b=c".into()]).unwrap(),
            vec![("FOO".into(), "bar".into()), ("A".into(), "b=c".into())]
        );
        assert!(parse_env_overrides(&["NOEQUALS".into()]).is_err());
        assert!(parse_env_overrides(&["=empty".into()]).is_err());
        assert!(parse_env_overrides(&["BAD-NAME=1".into()]).is_err());

        let tmp = std::env::temp_dir().join(format!("graft-init-tpl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let (kind, tpl) = generate_init_template(&tmp);
        assert_eq!(kind, "Generic");
        assert!(lang::check_only(&tpl).is_ok());
        fs::write(tmp.join("Cargo.toml"), "").unwrap();
        let (kind_rs, tpl_rs) = generate_init_template(&tmp);
        assert_eq!(kind_rs, "Rust");
        assert!(lang::check_only(&tpl_rs).is_ok());
        assert!(tpl_rs.contains("scripts ="));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_shell_scripts_eval_merge_typecheck_and_target_priority() {
        let src = r#"
import debian from registry.debian { release = "trixie", arch = "x86_64" }

let base = shell {
  env = compose debian.{ bash, coreutils },
  vars = { FOO = "1" },
  scripts = {
    test = { exec = "cargo test", desc = "Run tests" },
    hi = "echo hi",
  },
}

let extended = base & {
  scripts = {
    lint = cmd "cargo clippy",
    hi = { exec = "echo hello", desc = "Updated greeting" },
  },
}
"#;
        let (_, out) = lang::check_and_eval(src).unwrap();
        let Value::Shell(sh) = out.bindings.get("extended").unwrap() else {
            panic!("expected Shell");
        };
        assert_eq!(sh.scripts.len(), 3);
        assert_eq!(sh.scripts["test"].exec, "cargo test");
        assert_eq!(sh.scripts["test"].desc.as_deref(), Some("Run tests"));
        assert_eq!(sh.scripts["lint"].exec, "cargo clippy");
        assert_eq!(sh.scripts["hi"].exec, "echo hello");
        assert_eq!(sh.scripts["hi"].desc.as_deref(), Some("Updated greeting"));

        let j = out.bindings.get("extended").unwrap().to_json().unwrap();
        assert_eq!(j["scripts"]["test"]["exec"], "cargo test");
        assert_eq!(j["scripts"]["test"]["desc"], "Run tests");

        // Type error on invalid script type
        let bad_ty = r#"
let dev = shell {
  scripts = { bad = 42 },
}
"#;
        assert!(lang::check_only(bad_ty).is_err());

        // Type error on script record missing `exec`
        let missing_exec = r#"
let dev = shell {
  scripts = { bad = { desc = "no exec" } },
}
"#;
        assert!(lang::check_only(missing_exec).is_err());

        // Validation error on unsafe script name
        let bad_name = r#"
let dev = shell {
  scripts = { "../evil" = "echo nope" },
}
"#;
        assert!(lang::check_and_eval(bad_name).is_err());

        // Smart TargetMode::Develop priority: `dev` Shell wins over `default` Build
        let tmp = std::env::temp_dir().join(format!("graft-target-prio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("graft.graft");
        fs::write(
            &file,
            r#"
import debian from registry.debian { release = "trixie", arch = "x86_64" }
let default = build {
  name = "app",
  toolchain = compose debian.{ bash },
  run = cmd "true",
}
let dev = shell {
  env = compose debian.{ bash, coreutils },
  scripts = { check = "true" },
}
"#,
        )
        .unwrap();
        let (build_name, _) = eval_target_with_priority(&file, None, TargetMode::Build).unwrap();
        assert_eq!(build_name, "default");
        let (dev_name, dev_val) =
            eval_target_with_priority(&file, None, TargetMode::Develop).unwrap();
        assert_eq!(dev_name, "dev");
        assert!(matches!(dev_val, Value::Shell(_)));

        // New CLI flags and subcommands parse cleanly
        assert!(Cli::try_parse_from(["graft", "develop", "--pure", "--quiet"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "env", "--shell", "fish", "--all-bins"]).is_ok());
        assert!(Cli::try_parse_from(["graft", "env", "--direnv"]).is_ok());
        assert!(
            Cli::try_parse_from(["graft", "task", "test", "--host", "--", "--nocapture"]).is_ok()
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_default_lock_path_uses_recipe_dir() {
        use crate::commands::default_lock_path;
        use std::path::Path;

        assert_eq!(
            default_lock_path(Path::new("graft.graft")),
            PathBuf::from("graft.lock")
        );
        assert_eq!(
            default_lock_path(Path::new("./graft.graft")),
            PathBuf::from("./graft.lock")
        );
        assert_eq!(
            default_lock_path(Path::new("examples/x.graft")),
            PathBuf::from("examples/graft.lock")
        );
        assert_eq!(
            default_lock_path(Path::new("/tmp/proj/sub/recipe.graft")),
            PathBuf::from("/tmp/proj/sub/graft.lock")
        );
    }

    #[test]
    fn test_shell_inputs_and_build_interpolation() {
        let src = r#"
import debian from registry.debian { release = "trixie", arch = "x86_64" }

let lib = build {
  name = "llvm-shared",
  toolchain = compose debian.{ bash, coreutils },
  run = cmd "mkdir -p \"$OUT/lib\"",
}

let dev = shell {
  env = compose debian.{ bash, coreutils },
  inputs = [lib],
  vars = {
    JIHOO_LLVM = "${lib}/lib/libLLVM.so.23.1",
  },
}
"#;
        let (_, out) = lang::check_and_eval(src).unwrap();
        let Value::Shell(sh) = out.bindings.get("dev").unwrap() else {
            panic!("expected Shell");
        };
        assert_eq!(sh.inputs.len(), 1);
        assert_eq!(sh.inputs[0].name, "llvm-shared");
        assert_eq!(
            sh.vars["JIHOO_LLVM"],
            "/inputs/llvm-shared/lib/libLLVM.so.23.1"
        );

        let rewritten = runtime::rewrite_input_path_str(
            &sh.vars["JIHOO_LLVM"],
            &[("llvm-shared".to_string(), PathBuf::from("/store/out"))],
        );
        assert_eq!(rewritten, "/store/out/lib/libLLVM.so.23.1");

        // Type error if `shell.inputs` contains a non-Build
        let bad_inputs = r#"
let dev = shell {
  inputs = ["not-a-build"],
}
"#;
        assert!(lang::check_only(bad_inputs).is_err());
    }
}
