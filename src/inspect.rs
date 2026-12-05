use crate::cli::{parse_installable, parse_registry_spec, InstallableRef};
use crate::{eval_target_with_priority, TargetMode};
use graft_core::audit::{self, AuditPackage, Severity};
use graft_core::home::HomeManager;
use graft_core::lang::eval::{BuildSpec, EnvSpec, PkgRef, Value};
use graft_core::lang::types::default_arch;
use graft_core::profile::ProfileManager;
use graft_core::registry::{self, solver};
use graft_core::runtime;
use graft_core::store::Store;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn run_search(
    query: &str,
    reg_spec: &str,
    limit: usize,
    refresh: bool,
    json: bool,
) -> Result<(), String> {
    let domain = parse_registry_spec(reg_spec)?;
    if domain.provider == "nix" {
        return Err(format!(
            "registry.nix resolves nixpkgs attributes on demand and has no local search index; \
             find attribute names at https://search.nixos.org/packages?query={} and use them as \
             `nix.<attr>` (or `graft info nix#<attr>`)",
            query
        ));
    }
    let store = Store::open(Store::default_root())?;
    let index = registry::load_registry_index(&domain, &store.root, refresh)?;
    let q = query.to_lowercase();
    let mut matches: Vec<(u8, &registry::PackageMeta)> = Vec::new();
    for name in index.packages.keys() {
        let Some(meta) = index.get_latest(name) else {
            continue;
        };
        let nl = name.to_lowercase();
        let dl = meta.description.to_lowercase();
        let rank = if nl == q {
            0
        } else if nl.starts_with(&q) {
            1
        } else if nl.contains(&q) {
            2
        } else if dl.contains(&q) {
            3
        } else {
            continue;
        };
        matches.push((rank, meta));
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let total = matches.len();
    if json {
        let shown: Vec<_> = matches
            .into_iter()
            .take(limit)
            .map(|(_, m)| {
                serde_json::json!({
                    "name": m.name,
                    "version": m.version,
                    "arch": m.arch,
                    "size": m.size,
                    "description": m.description.lines().next().unwrap_or(""),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "domain": domain.to_string(),
            "query": query,
            "total_matches": total,
            "results": shown,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| format!("json serialize: {}", e))?
        );
        return Ok(());
    }
    if total == 0 {
        println!("No packages matching '{}' in {}", query, domain);
    } else {
        println!(
            "Found {} match(es) in {} (showing up to {}):",
            total,
            domain,
            limit.min(total)
        );
        for (_, m) in matches.into_iter().take(limit) {
            let desc = m.description.lines().next().unwrap_or("");
            println!("  {:<28} {:<22} {}", m.name, m.version, desc);
        }
    }
    Ok(())
}

pub fn run_info(installable: &str, refresh: bool, json: bool) -> Result<(), String> {
    let parsed = parse_installable(Some(installable), None)?;
    let InstallableRef::Registry { domain, packages } = parsed else {
        return Err(format!(
            "expected a registry package reference like `debian#jq`, got '{}'",
            installable
        ));
    };
    let store = Store::open(Store::default_root())?;
    let index = registry::load_registry_index(&domain, &store.root, refresh)?;
    let mut json_items = Vec::new();
    for pkg_name in &packages {
        let resolved_name = if index.packages.contains_key(pkg_name) {
            pkg_name.clone()
        } else {
            pkg_name.replace('_', "-")
        };
        // Nix packages are looked up lazily, so the root's metadata comes from its closure.
        let nix_graph;
        let meta = if domain.provider == "nix" {
            nix_graph = solver::resolve(&index, std::slice::from_ref(pkg_name))?;
            let root = nix_graph.roots.first().cloned().unwrap_or_default();
            nix_graph
                .packages
                .iter()
                .find(|p| p.name == root)
                .ok_or_else(|| format!("package '{}' not found in {}", pkg_name, domain))?
        } else {
            index
                .get_latest(&resolved_name)
                .ok_or_else(|| format!("package '{}' not found in {}", pkg_name, domain))?
        };
        let closure = solver::resolve(&index, std::slice::from_ref(&meta.name));
        if json {
            let closure_json = match &closure {
                Ok(g) => {
                    let total_bytes: u64 = g.packages.iter().map(|p| p.size).sum();
                    let gpu_pkgs =
                        solver::detect_gpu_abi_packages(g.packages.iter().map(|p| &p.name));
                    serde_json::json!({
                        "package_count": g.packages.len(),
                        "download_bytes": total_bytes,
                        "gpu_abi_packages": gpu_pkgs,
                    })
                }
                Err(e) => serde_json::json!({ "error": e }),
            };
            json_items.push(serde_json::json!({
                "domain": domain.to_string(),
                "name": meta.name,
                "version": meta.version,
                "arch": meta.arch,
                "size": meta.size,
                "installed_size": meta.installed_size,
                "description": meta.description,
                "depends": meta.depends,
                "recommends": meta.recommends,
                "provides": meta.provides,
                "conflicts": meta.conflicts,
                "checksum": meta.upstream_checksum,
                "closure": closure_json,
            }));
            continue;
        }
        println!("Package      : {} ({})", meta.name, domain);
        println!("Version      : {}", meta.version);
        println!("Architecture : {}", meta.arch);
        println!("Download     : {:.2} KB", meta.size as f64 / 1024.0);
        if meta.installed_size > 0 {
            println!(
                "Installed    : {:.2} KB",
                meta.installed_size as f64 / 1024.0
            );
        }
        if !meta.description.is_empty() {
            println!("Description  : {}", meta.description);
        }
        if !meta.depends.is_empty() {
            println!("Depends      : {}", meta.depends.join(", "));
        }
        if !meta.recommends.is_empty() {
            println!("Recommends   : {}", meta.recommends.join(", "));
        }
        if !meta.provides.is_empty() {
            println!("Provides     : {}", meta.provides.join(", "));
        }
        if !meta.conflicts.is_empty() {
            println!("Conflicts    : {}", meta.conflicts.join(", "));
        }
        if !meta.upstream_checksum.is_empty() {
            println!("Checksum     : {}", meta.upstream_checksum);
        }
        match closure {
            Ok(g) => {
                let total_bytes: u64 = g.packages.iter().map(|p| p.size).sum();
                println!(
                    "Closure      : {} package(s), {:.2} MB download",
                    g.packages.len(),
                    total_bytes as f64 / (1024.0 * 1024.0)
                );
                let gpu_pkgs = solver::detect_gpu_abi_packages(g.packages.iter().map(|p| &p.name));
                if !gpu_pkgs.is_empty() {
                    println!(
                        "GPU/Mesa ABI : {} (keep in primary distro ABI domain for hardware acceleration)",
                        gpu_pkgs.join(", ")
                    );
                }
            }
            Err(e) => println!("Closure      : ERROR ({})", e),
        }
    }
    if json {
        let out = if json_items.len() == 1 {
            json_items.remove(0)
        } else {
            serde_json::Value::Array(json_items)
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| format!("json serialize: {}", e))?
        );
    }
    Ok(())
}

pub fn run_doctor(json: bool) -> Result<(), String> {
    let backend = runtime::detect_backend();
    let bwrap = runtime::find_host_binary("bwrap");
    let unshare = runtime::find_host_binary("unshare");
    let gpgv = runtime::find_host_binary("gpgv");
    let keyring = std::env::var("GRAFT_DEBIAN_KEYRING")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            [
                "/usr/share/keyrings/debian-archive-keyring.gpg",
                "/usr/share/keyrings/debian-archive-keyring.pgp",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
        });

    let store = Store::open(Store::default_root())?;
    let stats = store.stats();
    let profile = ProfileManager::open(&store)?;
    let hm = HomeManager::open(&store)?;
    let profile_bin = profile.active_bin_dir();
    let on_path = std::env::var("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d == profile_bin))
        .unwrap_or(false);

    let world_checks = graft_world::doctor::run(&store, &profile);
    if json {
        let doc = serde_json::json!({
            "world": world_checks,
            "host_arch": default_arch(),
            "active_backend": backend.label(),
            "bwrap": (bwrap.is_absolute() && bwrap.exists()).then(|| bwrap.display().to_string()),
            "unshare": (unshare.is_absolute() && unshare.exists()).then(|| unshare.display().to_string()),
            "gpgv": (gpgv.is_absolute() && gpgv.exists()).then(|| gpgv.display().to_string()),
            "debian_keyring": keyring.as_ref().map(|p| p.display().to_string()),
            "offline_mode": registry::is_offline(),
            "store": {
                "root": store.root.display().to_string(),
                "package_count": stats.package_count,
                "env_count": stats.env_count,
                "build_count": stats.build_count,
                "object_count": stats.object_count,
                "objects_bytes": stats.objects_bytes,
                "index_cache_files": stats.index_cache_files,
                "index_cache_bytes": stats.index_cache_bytes,
            },
            "profile": {
                "current_generation": profile.current_generation(),
                "active_bin_dir": profile_bin.display().to_string(),
                "on_path": on_path,
            },
            "home": {
                "current_generation": hm.current_generation(),
            },
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| format!("json serialize: {}", e))?
        );
        return Ok(());
    }

    println!("Graft Doctor");
    println!("  Host arch          : {}", default_arch());
    println!("  Active backend     : {}", backend.label());
    println!(
        "  bwrap              : {}",
        if bwrap.is_absolute() && bwrap.exists() {
            bwrap.display().to_string()
        } else {
            "not found (optional when unshare works)".into()
        }
    );
    println!(
        "  unshare            : {}",
        if unshare.is_absolute() && unshare.exists() {
            unshare.display().to_string()
        } else {
            "not found".into()
        }
    );
    println!(
        "  gpgv               : {}",
        if gpgv.is_absolute() && gpgv.exists() {
            gpgv.display().to_string()
        } else {
            "not found (Debian InRelease uses TLS only)".into()
        }
    );
    println!(
        "  Debian keyring     : {}",
        keyring.map(|p| p.display().to_string()).unwrap_or_else(|| {
            "not found (set GRAFT_DEBIAN_KEYRING to enable OpenPGP verify)".into()
        })
    );
    println!(
        "  Offline mode       : {}",
        if registry::is_offline() {
            "enabled (GRAFT_OFFLINE=1)"
        } else {
            "disabled"
        }
    );
    println!(
        "  CAS store          : {} ({} pkg(s), {} env(s), {} build(s), {} blob(s), {:.2} MB; {} index file(s), {:.2} MB)",
        store.root.display(),
        stats.package_count,
        stats.env_count,
        stats.build_count,
        stats.object_count,
        stats.objects_bytes as f64 / (1024.0 * 1024.0),
        stats.index_cache_files,
        stats.index_cache_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Active profile     : {} (on PATH: {})",
        profile
            .current_generation()
            .map(|g| format!("generation #{}", g))
            .unwrap_or_else(|| "none".into()),
        if on_path { "yes" } else { "no" }
    );
    println!(
        "  Active home        : {}",
        hm.current_generation()
            .map(|g| format!("generation #{}", g))
            .unwrap_or_else(|| "none".into())
    );
    if !on_path {
        println!(
            "  Tip                : export PATH=\"{}:$PATH\"",
            profile_bin.display()
        );
    }
    if !world_checks.is_empty() {
        println!();
        println!("World");
        for c in &world_checks {
            println!(
                "  {:<18} : {} {}",
                c.name,
                if c.ok { "ok  " } else { "WARN" },
                c.detail
            );
        }
    }
    Ok(())
}

pub fn generate_init_template(dir: &Path) -> (&'static str, String) {
    let arch = default_arch();
    if dir.join("Cargo.toml").exists() {
        (
            "Rust",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Rust toolchain)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, rustc, cargo, gcc, libc6-dev, pkg-config, ca-certificates }},\n\
                   vars = {{\n\
                     RUST_BACKTRACE = \"1\",\n\
                   }},\n\
                   scripts = {{\n\
                     test = {{ exec = \"cargo test\", desc = \"Run tests\" }},\n\
                     check = {{ exec = \"cargo check --all-targets\", desc = \"Type-check workspace\" }},\n\
                   }},\n\
                 }}\n"
            ),
        )
    } else if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
        (
            "Python",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Python environment)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, python3, python3-venv, ca-certificates, git }},\n\
                   scripts = {{\n\
                     test = {{ exec = \"python3 -m unittest\", desc = \"Run Python tests\" }},\n\
                   }},\n\
                 }}\n"
            ),
        )
    } else if dir.join("package.json").exists() {
        (
            "Node.js",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" Node.js environment)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, nodejs, npm, ca-certificates, git }},\n\
                   scripts = {{\n\
                     test = {{ exec = \"npm test\", desc = \"Run test script\" }},\n\
                   }},\n\
                 }}\n"
            ),
        )
    } else {
        (
            "Generic",
            format!(
                "-- Graft project configuration (Debian 13 \"trixie\" dev shell)\n\
                 import debian from registry.debian {{ release = \"trixie\", arch = \"{arch}\" }}\n\n\
                 let default = shell {{\n\
                   env = compose debian.{{ bash, coreutils, git, curl, ca-certificates, jq }},\n\
                   vars = {{\n\
                     GREETING = \"Welcome to Graft!\",\n\
                   }},\n\
                 }}\n"
            ),
        )
    }
}

pub fn run_init(force: bool) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("getcwd: {}", e))?;
    let out = cwd.join("graft.graft");
    if out.exists() && !force {
        return Err(format!(
            "{} already exists (pass `--force` to overwrite)",
            out.display()
        ));
    }
    let (kind, content) = generate_init_template(&cwd);
    fs::write(&out, content).map_err(|e| format!("write {}: {}", out.display(), e))?;
    println!(
        "Created {} ({} Debian Trixie template).",
        out.display(),
        kind
    );
    println!("  Next: graft check && graft develop");
    Ok(())
}

pub fn collect_build_toolchains(b: &BuildSpec, key: &str, out: &mut Vec<(String, EnvSpec)>) {
    if let Some(ref tc) = b.toolchain {
        out.push((key.to_string(), tc.clone()));
    }
    for (idx, dep) in b.inputs.iter().enumerate() {
        let dep_key = format!("input-{}-{}", idx, dep.name);
        collect_build_toolchains(dep, &dep_key, out);
    }
}

/// The environments an installable (`debian#jq`, a `.graft` file and target) consists of,
/// labelled like their `graft.lock` entries.
pub fn collect_installable_envs(
    installable: Option<&str>,
    target: Option<&str>,
) -> Result<Vec<(String, EnvSpec)>, String> {
    let parsed = parse_installable(installable, target)?;
    let mut envs: Vec<(String, EnvSpec)> = Vec::new();

    match parsed {
        InstallableRef::Registry { domain, packages } => {
            envs.push((
                "primary".to_string(),
                EnvSpec {
                    domain: domain.clone(),
                    packages: packages
                        .into_iter()
                        .map(|name| PkgRef {
                            domain: domain.clone(),
                            name,
                            version_req: None,
                            archive: None,
                        })
                        .collect(),
                },
            ));
        }
        InstallableRef::File { path, target } => {
            let (_, val) =
                eval_target_with_priority(&path, target.as_deref(), TargetMode::Develop)?;
            match val {
                Value::Env(e) => envs.push(("primary".into(), e)),
                Value::App(a) => envs.push(("primary".into(), a.env)),
                Value::Pkg(p) => envs.push((
                    "primary".into(),
                    EnvSpec {
                        domain: p.domain.clone(),
                        packages: vec![p],
                    },
                )),
                Value::Build(b) => {
                    collect_build_toolchains(&b, "toolchain", &mut envs);
                }
                Value::Shell(sh) => {
                    if let Some(e) = sh.env {
                        envs.push(("primary".into(), e));
                    }
                    for (i, t) in sh.tools.into_iter().enumerate() {
                        let k = format!("tool-{}-{}", i, t.primary_pkg.as_deref().unwrap_or("app"));
                        envs.push((k, t.env));
                    }
                    for (i, b) in sh.inputs.iter().enumerate() {
                        collect_build_toolchains(b, &format!("input-{}-{}", i, b.name), &mut envs);
                    }
                }
                Value::Home(h) => {
                    if let Some(e) = h.env {
                        envs.push(("home.env".into(), e));
                    }
                    for (i, p) in h.packages.into_iter().enumerate() {
                        let k = format!(
                            "home.pkg-{}-{}",
                            i,
                            p.primary_pkg.as_deref().unwrap_or("app")
                        );
                        envs.push((k, p.env));
                    }
                }
                other => {
                    return Err(format!("cannot inspect dependency tree of {}", other));
                }
            }
        }
    }
    Ok(envs)
}

pub fn run_tree(
    installable: Option<&str>,
    target: Option<&str>,
    refresh: bool,
    recommends: bool,
    why: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let store = Store::open(Store::default_root())?;
    let envs = collect_installable_envs(installable, target)?;

    let mut index_cache: BTreeMap<String, registry::RegistryIndex> = BTreeMap::new();
    let mut json_envs = Vec::new();
    for (label, env) in envs {
        let dkey = env.domain.index_key();
        let mut distro_reqs: Vec<String> = Vec::new();
        let mut archive_pkgs: Vec<&PkgRef> = Vec::new();
        for p in &env.packages {
            if p.archive.is_some() {
                archive_pkgs.push(p);
            } else {
                distro_reqs.push(p.name.clone());
            }
        }
        let (mut resolved, scheme) = if !distro_reqs.is_empty() {
            if !index_cache.contains_key(&dkey) {
                let idx = registry::load_registry_index(&env.domain, &store.root, refresh)?;
                index_cache.insert(dkey.clone(), idx);
            }
            let idx = &index_cache[&dkey];
            let r = solver::resolve_with_options(
                idx,
                &distro_reqs,
                &solver::ResolveOptions {
                    include_recommends: recommends,
                },
            )?;
            (r, idx.scheme())
        } else {
            (
                solver::ResolvedGraph {
                    packages: Vec::new(),
                    roots: Vec::new(),
                },
                registry::version::Scheme::for_provider(&env.domain.provider),
            )
        };
        for p in archive_pkgs {
            if let Some(ref spec) = p.archive {
                if !resolved.roots.contains(&p.name) {
                    resolved.roots.push(p.name.clone());
                }
                resolved.packages.push(registry::PackageMeta {
                    name: p.name.clone(),
                    version: spec.version.clone(),
                    arch: p.domain.arch.clone(),
                    description: format!("remote archive {}", spec.url),
                    license: String::new(),
                    size: 0,
                    installed_size: 0,
                    upstream_checksum: spec.sha256.clone(),
                    download_url: spec.url.clone(),
                    depends: Vec::new(),
                    recommends: Vec::new(),
                    provides: Vec::new(),
                    provider_priority: 0,
                    conflicts: Vec::new(),
                    essential: false,
                    source: None,
                    source_version: None,
                    alternatives: BTreeMap::new(),
                });
            }
        }
        let dl_bytes: u64 = resolved.packages.iter().map(|p| p.size).sum();
        let inst_bytes: u64 = resolved.packages.iter().map(|p| p.installed_size).sum();
        let gpu_pkgs = solver::detect_gpu_abi_packages(resolved.packages.iter().map(|p| &p.name));

        if let Some(why_pkg) = why {
            let paths = solver::explain_dependency_paths(&resolved, why_pkg, 8, scheme);
            if json {
                json_envs.push(serde_json::json!({
                    "label": label,
                    "domain": dkey,
                    "why": why_pkg,
                    "paths": paths,
                }));
            } else if paths.is_empty() {
                println!(
                    "[{}] {} — '{}' is not in the resolved closure.",
                    label, dkey, why_pkg
                );
            } else {
                println!(
                    "[{}] {} — why '{}' is included ({} shortest chain(s)):",
                    label,
                    dkey,
                    why_pkg,
                    paths.len()
                );
                for chain in paths {
                    println!("  {}", chain.join(" -> "));
                }
            }
            continue;
        }

        if json {
            let pkgs_json: Vec<_> = resolved
                .packages
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "name": p.name,
                        "version": p.version,
                        "size": p.size,
                        "installed_size": p.installed_size,
                        "root": resolved.roots.contains(&p.name),
                    })
                })
                .collect();
            json_envs.push(serde_json::json!({
                "label": label,
                "domain": dkey,
                "download_bytes": dl_bytes,
                "installed_bytes": inst_bytes,
                "gpu_abi_packages": gpu_pkgs,
                "packages": pkgs_json,
            }));
            continue;
        }

        println!(
            "[{}] {} — {} package(s), {:.2} MB download, {:.2} MB installed",
            label,
            dkey,
            resolved.packages.len(),
            dl_bytes as f64 / (1024.0 * 1024.0),
            inst_bytes as f64 / (1024.0 * 1024.0)
        );
        if !gpu_pkgs.is_empty() {
            println!(
                "  [gpu/mesa] pulls driver-coupled graphics libs: {} (prefer primary ABI domain for GPU acceleration)",
                gpu_pkgs.join(", ")
            );
        }
        for pkg in &resolved.packages {
            let mark = if resolved.roots.contains(&pkg.name) {
                "*"
            } else {
                " "
            };
            println!(
                "  {} {:<30} {:<24} {:>7.1} KB",
                mark,
                pkg.name,
                pkg.version,
                pkg.size as f64 / 1024.0
            );
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json_envs)
                .map_err(|e| format!("json serialize: {}", e))?
        );
    }
    Ok(())
}

pub fn render_completions(shell: &str) -> Result<String, String> {
    match shell.to_ascii_lowercase().as_str() {
        "bash" => Ok(r#"_graft_completions() {
    local cur prev words cword
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local cmds="check eval lock develop env task run shell build install upgrade remove status add adopt forget apply yolo search info doctor init audit tree self-install profile home gc pkgbuild store fmt repl completions"
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
        return 0
    fi
    case "${COMP_WORDS[1]}" in
        profile)
            COMPREPLY=( $(compgen -W "list upgrade remove diff prune rollback" -- "$cur") )
            ;;
        home)
            COMPREPLY=( $(compgen -W "switch generations rollback diff prune" -- "$cur") )
            ;;
        store)
            COMPREPLY=( $(compgen -W "verify clean-cache --json" -- "$cur") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
            ;;
        *)
            COMPREPLY=( $(compgen -f -- "$cur") )
            ;;
    esac
}
complete -F _graft_completions graft
"#
        .to_string()),
        "zsh" => Ok(r#"#compdef graft

_graft() {
  local -a commands
  commands=(
    'check:Type-check one or more .graft files'
    'eval:Evaluate a .graft file'
    'lock:Resolve and write graft.lock'
    'develop:Enter an interactive development shell'
    'env:Export devshell PATH, vars, scripts, and hook for your host shell or direnv'
    'task:List or run project tasks declared in shell.scripts'
    'run:Run a Build, App, Pkg, or command'
    'shell:Alias for graft develop'
    'build:Execute a declarative build recipe'
    'install:Install a package or build into ~/.graft/profile/bin'
    'upgrade:Upgrade installed profile packages'
    'remove:Remove an installed profile package or world entry'
    'status:Show tracked, untracked, and missing installs'
    'add:Install and record in the world file'
    'adopt:Record something already installed'
    'forget:Drop entries from the world record'
    'apply:Install what the world record has and this machine lacks'
    'yolo:Propose everything graft would tidy up; answer y/n'
    'search:Search upstream distro registries'
    'info:Show metadata and closure size for a registry package'
    'doctor:Check local Graft environment health'
    'init:Scaffold a Debian Trixie graft.graft template'
    'tree:Inspect dependency closure without downloading'
    'self-install:Install graft itself into ~/.graft/profile/bin'
    'profile:Manage atomic profile generations'
    'home:Manage declarative home generations'
    'gc:Garbage-collect unreferenced CAS objects'
    'store:Inspect or verify the local CAS store'
    'fmt:Format .graft files (comments preserved)'
    'repl:Interactive REPL for the graft language'
    'completions:Generate shell completion scripts'
  )
  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi
  case "$words[2]" in
    profile) _values 'profile' list upgrade remove diff prune rollback ;;
    home) _values 'home' status track untrack sync claim unclaim clean trash restore empty-trash switch generations rollback diff prune ;;
    store) _values 'store' verify clean-cache ;;
    completions) _values 'shell' bash zsh fish ;;
    *) _files ;;
  esac
}

compdef _graft graft
"#
        .to_string()),
        "fish" => Ok(r#"set -l graft_cmds check eval lock develop env task run shell build install upgrade remove status add adopt forget apply yolo search info doctor init audit tree self-install profile home gc pkgbuild store fmt repl completions
complete -c graft -n "not __fish_seen_subcommand_from $graft_cmds" -a "$graft_cmds"
complete -c graft -n "__fish_seen_subcommand_from profile" -a "list upgrade remove diff prune rollback"
complete -c graft -n "__fish_seen_subcommand_from home" -a "status track untrack sync claim unclaim clean trash restore empty-trash switch generations rollback diff prune"
complete -c graft -n "__fish_seen_subcommand_from store" -a "verify clean-cache"
complete -c graft -n "__fish_seen_subcommand_from completions" -a "bash zsh fish"
"#
        .to_string()),
        other => Err(format!(
            "unsupported shell '{}' for completions (supported: bash, zsh, fish)",
            other
        )),
    }
}

pub struct AuditArgs {
    pub installable: Option<String>,
    pub target: Option<String>,
    pub lock: Option<PathBuf>,
    pub min_severity: String,
    pub fail_on: String,
    pub strict: bool,
    pub fixable: bool,
    pub refresh: bool,
    pub json: bool,
}

pub fn run_audit(args: &AuditArgs) -> Result<std::process::ExitCode, String> {
    let min =
        audit::parse_threshold("--min-severity", &args.min_severity)?.unwrap_or(Severity::Unknown);
    let fail_on = audit::parse_threshold("--fail-on", &args.fail_on)?;
    let store = Store::open(Store::default_root())?;

    let lock_path = args.lock.clone().or_else(|| match &args.installable {
        Some(i) if i.ends_with(".lock") => Some(PathBuf::from(i)),
        _ if args.target.is_none() => match parse_installable(args.installable.as_deref(), None) {
            Ok(InstallableRef::File { path, target: None }) => {
                let candidate = crate::commands::default_lock_path(&path);
                candidate.is_file().then_some(candidate)
            }
            _ => None,
        },
        _ => None,
    });
    let pkgs: Vec<AuditPackage> = if let Some(lock) = &lock_path {
        eprintln!("==> Auditing locked environments in {}", lock.display());
        let lf = graft_core::store::lockfile::Lockfile::load(lock)?;
        audit::packages_from_lockfile(&lf, &store.root, args.refresh)
    } else {
        let envs = collect_installable_envs(args.installable.as_deref(), args.target.as_deref())?;
        let mut out = Vec::new();
        let mut index_cache: BTreeMap<String, registry::RegistryIndex> = BTreeMap::new();
        for (label, env) in envs {
            if env.domain.provider == "nix" || env.domain.provider == "archive" {
                out.push(AuditPackage {
                    env: label,
                    provider: env.domain.provider.clone(),
                    release: env.domain.release.clone(),
                    name: String::new(),
                    version: String::new(),
                    source: None,
                    source_version: None,
                });
                continue;
            }
            let distro_reqs: Vec<String> = env
                .packages
                .iter()
                .filter(|p| p.archive.is_none())
                .map(|p| p.name.clone())
                .collect();
            for p in env.packages.iter().filter(|p| p.archive.is_some()) {
                out.push(AuditPackage {
                    env: label.clone(),
                    provider: "archive".into(),
                    release: "direct".into(),
                    name: p.name.clone(),
                    version: p
                        .archive
                        .as_ref()
                        .map(|a| a.version.clone())
                        .unwrap_or_default(),
                    source: None,
                    source_version: None,
                });
            }
            if distro_reqs.is_empty() {
                continue;
            }
            let key = env.domain.index_key();
            if !index_cache.contains_key(&key) {
                index_cache.insert(
                    key.clone(),
                    registry::load_registry_index(&env.domain, &store.root, args.refresh)?,
                );
            }
            let resolved = solver::resolve(&index_cache[&key], &distro_reqs)?;
            for m in resolved.packages {
                out.push(AuditPackage {
                    env: label.clone(),
                    provider: env.domain.provider.clone(),
                    release: env.domain.release.clone(),
                    name: m.name,
                    version: m.version,
                    source: m.source,
                    source_version: m.source_version,
                });
            }
        }
        out
    };

    let report = audit::audit(&pkgs, &store.root, args.refresh)?;
    let failing = audit::print_report(
        &report,
        &audit::ReportOptions {
            min_severity: min,
            fail_on,
            strict: args.strict,
            fixable_only: args.fixable,
            json: args.json,
        },
    )?;
    Ok(if failing {
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    })
}
