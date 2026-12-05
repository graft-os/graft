use crate::cli::{CheckFormat, PkgbuildAction};
use crate::commands::read_source;
use graft_core::lang;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn cmd_check(files: Vec<PathBuf>, format: CheckFormat) -> Result<ExitCode, String> {
    let targets = if files.is_empty() {
        vec![PathBuf::from("graft.graft")]
    } else {
        files
    };
    let mut total_errors = 0usize;
    let mut failed_files = 0usize;
    let mut json_files = Vec::new();
    for file in &targets {
        let src = read_source(file)?;
        let filename = file.display().to_string();
        let result = lang::check_all_file(&src, file);
        if let Err(diags) = &result {
            failed_files += 1;
            total_errors += diags.len();
        }
        match (format, result) {
            (CheckFormat::Json, result) => {
                let (types, diags) = match result {
                    Ok(t) => (t, Vec::new()),
                    Err(d) => (Default::default(), d),
                };
                json_files.push(serde_json::json!({
                    "file": filename,
                    "ok": diags.is_empty(),
                    "types": types
                        .iter()
                        .map(|(k, t)| (k.clone(), serde_json::Value::String(t.to_string())))
                        .collect::<serde_json::Map<_, _>>(),
                    "diagnostics": diags
                        .iter()
                        .map(|d| d.to_json(&filename, &src))
                        .collect::<Vec<_>>(),
                }));
            }
            (CheckFormat::Github, Err(diags)) => {
                for d in &diags {
                    println!("{}", d.to_github_annotation(&filename, &src));
                }
            }
            (CheckFormat::Github, Ok(_)) => {}
            (CheckFormat::Human, Ok(types)) => {
                println!("OK: {} passed static type check.", filename);
                for (name, ty) in types {
                    println!("  {} : {}", name, ty);
                }
            }
            (CheckFormat::Human, Err(diags)) => {
                for d in &diags {
                    eprintln!("{}", d.render(&filename, &src));
                }
            }
        }
    }
    if format == CheckFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "files": json_files,
                "errors": total_errors,
            }))
            .map_err(|e| e.to_string())?
        );
    }
    if total_errors == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "error: {} error(s) in {} of {} file(s)",
            total_errors,
            failed_files,
            targets.len()
        );
        Ok(ExitCode::FAILURE)
    }
}

pub fn cmd_eval(file: PathBuf, hashes: bool, json: bool) -> Result<ExitCode, String> {
    let src = read_source(&file)?;
    let filename = file.display().to_string();
    match lang::check_and_eval_file(&src, &file) {
        Ok((types, output)) => {
            if json {
                let mut root = serde_json::Map::new();
                for (name, val) in &output.bindings {
                    let jv = val.to_json().map_err(|d| d.render(&filename, &src))?;
                    if hashes {
                        let ty = types
                            .get(name)
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "?".into());
                        let ast_hash = output.ast_hashes.get(name).cloned();
                        root.insert(
                            name.clone(),
                            serde_json::json!({
                                "type": ty,
                                "ast_hash": ast_hash,
                                "value": jv,
                            }),
                        );
                    } else {
                        root.insert(name.clone(), jv);
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::Value::Object(root))
                        .map_err(|e| format!("json serialize: {}", e))?
                );
                return Ok(ExitCode::SUCCESS);
            }
            for (name, val) in &output.bindings {
                let ty = types
                    .get(name)
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "?".into());
                if hashes {
                    let h = output
                        .ast_hashes
                        .get(name)
                        .map(|s| format!(" [ast:{}]", &s[..12]))
                        .unwrap_or_default();
                    println!("{} : {}{} = {}", name, ty, h, val);
                } else {
                    println!("{} : {} = {}", name, ty, val);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(diag) => Err(diag.render(&filename, &src)),
    }
}

pub fn cmd_fmt(
    files: Vec<PathBuf>,
    check: bool,
    stdout: bool,
    diff: bool,
) -> Result<ExitCode, String> {
    let check = check || diff;
    let targets = if files.is_empty() {
        vec![PathBuf::from("graft.graft")]
    } else {
        files
    };
    let mut unformatted = 0usize;
    let mut errors = 0usize;
    for file in &targets {
        let from_stdin = file.as_os_str() == "-";
        let src = if from_stdin {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                .map_err(|e| format!("failed reading stdin: {}", e))?;
            s
        } else {
            read_source(file)?
        };
        let filename = if from_stdin {
            "<stdin>".to_string()
        } else {
            file.display().to_string()
        };
        let formatted = match lang::fmt::format_source(&src) {
            Ok(f) => f,
            Err(d) => {
                errors += 1;
                eprintln!("{}", d.render(&filename, &src));
                continue;
            }
        };
        if (stdout || from_stdin) && !check {
            print!("{}", formatted);
        } else if formatted != src {
            unformatted += 1;
            if diff {
                print!("{}", lang::fmt::unified_diff(&src, &formatted, &filename));
            } else if check {
                println!("would reformat {}", filename);
            } else {
                fs::write(file, &formatted)
                    .map_err(|e| format!("failed writing {}: {}", filename, e))?;
                println!("formatted {}", filename);
            }
        }
    }
    Ok(if errors > 0 || (check && unformatted > 0) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

pub fn run_pkgbuild_command(action: PkgbuildAction) -> Result<ExitCode, String> {
    use graft_core::registry::pkgbuild::{dep_names, fetch_recipe, list_recipes, RecipeSource};
    let carch = graft_core::lang::types::default_arch();
    match action {
        PkgbuildAction::Fetch {
            source,
            output,
            rev,
            force,
        } => {
            let src = RecipeSource::parse(&source)?;
            let dest = output.unwrap_or_else(|| PathBuf::from("pkgbuilds").join(src.name()));
            let info = fetch_recipe(&src, rev.as_deref(), &dest, force, carch)?;
            println!(
                "Vendored {} {} into {}",
                info.pkgbase,
                info.full_version(),
                dest.display()
            );
            println!("  depends     : {}", dep_names(&info.depends).join(", "));
            println!(
                "  makedepends : {}",
                dep_names(&info.makedepends).join(", ")
            );
            println!();
            println!(
                "Review {} before building: PKGBUILDs are shell scripts run by makepkg.",
                dest.join("PKGBUILD").display()
            );
            println!("Then add to your .graft file:");
            println!();
            println!("  import arch from registry.arch {{}}");
            println!(
                "  let {} = pkgbuild {{ src = ./{}, registry = arch }}",
                info.pkgnames[0].replace(['-', '.', '+', '@'], "_"),
                dest.display()
            );
            if matches!(src, RecipeSource::Aur(_)) {
                println!();
                println!("AUR dependencies are not in the Arch repos: vendor them as recipes too, or drop them with `exclude = [...]`.");
            }
            Ok(ExitCode::SUCCESS)
        }
        PkgbuildAction::List { dir } => {
            let root = dir.unwrap_or_else(|| PathBuf::from("pkgbuilds"));
            let recipes = list_recipes(&root, carch);
            if recipes.is_empty() {
                println!("No vendored recipes under {}", root.display());
            }
            for (name, r) in recipes {
                match r {
                    Ok(i) => println!(
                        "  {:<28} {:<20} deps: {}",
                        name,
                        i.full_version(),
                        dep_names(&i.depends)
                            .into_iter()
                            .chain(dep_names(&i.makedepends))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Err(e) => println!("  {:<28} ! {}", name, e),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn run_repl(file: Option<PathBuf>) -> Result<ExitCode, String> {
    use graft_core::lang::repl::{Outcome, Session};
    use std::io::{BufRead, IsTerminal, Write};

    let interactive = std::io::stdin().is_terminal();
    let mut session = Session::new(std::env::current_dir().ok());
    if interactive {
        println!(
            "graft repl {} — type :help for commands, :q to quit",
            env!("CARGO_PKG_VERSION")
        );
    }
    if let Some(f) = file {
        match session.submit(&format!(":load {}", f.display())) {
            Outcome::Output(o) if !o.is_empty() => println!("{}", o),
            Outcome::Error(e) => eprintln!("{}", e),
            _ => {}
        }
    }
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut buffer = String::new();
    let mut had_error = false;
    loop {
        if interactive {
            print!(
                "{}",
                if buffer.is_empty() {
                    "graft> "
                } else {
                    "  ...> "
                }
            );
            let _ = std::io::stdout().flush();
        }
        let Some(line) = lines.next() else { break };
        let line = line.map_err(|e| format!("failed reading stdin: {}", e))?;
        if !buffer.is_empty() {
            buffer.push('\n');
        }
        buffer.push_str(&line);
        match session.submit(&buffer) {
            Outcome::NeedMore => continue,
            Outcome::Output(o) => {
                if !o.is_empty() {
                    println!("{}", o);
                }
            }
            Outcome::Error(e) => {
                had_error = true;
                eprintln!("{}", e);
            }
            Outcome::Quit => {
                buffer.clear();
                break;
            }
        }
        buffer.clear();
    }
    if !buffer.trim().is_empty() {
        eprintln!("error: unexpected end of input");
        had_error = true;
    }
    // Scripted (piped) sessions report failures through the exit code.
    Ok(if had_error && !interactive {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
