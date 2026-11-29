mod hostd;
mod json;
mod namespace;

use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "graft-exec {} — FHS namespace launcher & SCM_RIGHTS host-shell bridge\n\
         \n\
         Usage:\n\
           graft-exec --spec <spec.json> [-- <app-args>...]\n\
           graft-exec --host [--socket <path>] [--sandbox-root <path>] [-- <cmd> <args>...]\n\
           graft-exec --hostd [--socket <path>]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("graft-exec {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "--spec" => {
            if args.len() < 2 {
                eprintln!("[graft-exec] --spec requires a path argument");
                return ExitCode::from(2);
            }
            let spec_path = PathBuf::from(&args[1]);
            let rest = if args.get(2).map(String::as_str) == Some("--") {
                &args[3..]
            } else {
                &args[2..]
            };
            match namespace::run_namespace_spec(&spec_path, rest) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[graft-exec] error: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        "--host" => {
            let mut i = 1usize;
            let mut socket = None::<PathBuf>;
            let mut sandbox_root = None::<String>;
            while i < args.len() {
                match args[i].as_str() {
                    "--socket" if i + 1 < args.len() => {
                        socket = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--sandbox-root" if i + 1 < args.len() => {
                        sandbox_root = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--" => {
                        i += 1;
                        break;
                    }
                    _ => break,
                }
            }
            let cmd = &args[i..];
            match hostd::run_host_client(socket.as_deref(), sandbox_root.as_deref(), cmd) {
                Ok(code) => ExitCode::from((code & 0xff) as u8),
                Err(e) => {
                    eprintln!("[graft-exec --host] error: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        "--hostd" => {
            let mut socket = None::<PathBuf>;
            if args.get(1).map(String::as_str) == Some("--socket") && args.len() >= 3 {
                socket = Some(PathBuf::from(&args[2]));
            }
            match hostd::run_host_daemon(socket.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[graft-exec --hostd] error: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("[graft-exec] unknown flag '{}'", other);
            print_usage();
            ExitCode::from(2)
        }
    }
}
