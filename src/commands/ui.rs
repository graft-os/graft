//! `graft ui`: a dashboard in the browser, served by graft itself on 127.0.0.1.
//!
//! No GUI toolkit and no web framework: a few hundred lines of HTTP over `std::net` and one
//! embedded page (`ui.html`). The page never does anything itself: every button runs this same
//! graft binary with a fixed subcommand (`graft remove apt:htop --yes`, `graft upgrade`, ...), so
//! the dashboard and the CLI cannot drift apart, and everything it does lands in the world record.
//!
//! The server can install and remove software, so it only answers requests that
//! - reach 127.0.0.1 with a `Host` of `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding), and
//! - carry the random token of this run in an `X-Graft-Token` header. The token travels in the
//!   URL's `#fragment`, which browsers never send to a server, and a custom header cannot be set
//!   by another site's page without a CORS preflight, which this server never grants.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAGE: &str = include_str!("ui.html");
const MAX_BODY: usize = 64 * 1024;
const MAX_JOB_LINES: usize = 20_000;

struct Job {
    title: String,
    lines: Vec<String>,
    /// `None` while running; the exit code (or -1 if killed by a signal) once done.
    code: Option<i32>,
}

struct Server {
    token: String,
    port: u16,
    exe: std::path::PathBuf,
    jobs: Arc<Mutex<BTreeMap<u64, Job>>>,
}

pub fn cmd_ui(port: u16, no_open: bool) -> Result<ExitCode, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("cannot listen on 127.0.0.1:{}: {}", port, e))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = random_token()?;
    let exe = std::env::current_exe().map_err(|e| format!("locating graft itself: {}", e))?;
    let server = Arc::new(Server {
        token,
        port,
        exe,
        jobs: Arc::new(Mutex::new(BTreeMap::new())),
    });

    let url = format!("http://127.0.0.1:{}/#{}", port, server.token);
    println!("graft dashboard: {}", url);
    println!("(only this address with its #token works; press Ctrl-C to stop)");
    if !no_open {
        let opened = Command::new("xdg-open")
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if !opened {
            println!("could not run xdg-open: open the address above in a browser");
        }
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let server = Arc::clone(&server);
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            if let Err(e) = handle(&server, stream) {
                eprintln!("graft ui: {}", e);
            }
        });
    }
    Ok(ExitCode::SUCCESS)
}

fn random_token() -> Result<String, String> {
    let mut buf = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("reading /dev/urandom: {}", e))?;
    Ok(hex::encode(buf))
}

// ---------------------------------------------------------------- HTTP

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Response {
    fn json(status: u16, v: &serde_json::Value) -> Response {
        Response {
            status,
            content_type: "application/json",
            body: v.to_string().into_bytes(),
        }
    }
    fn raw_json(body: Vec<u8>) -> Response {
        Response {
            status: 200,
            content_type: "application/json",
            body,
        }
    }
    fn error(status: u16, msg: &str) -> Response {
        Response::json(status, &serde_json::json!({ "error": msg }))
    }
}

/// The request on `stream`, or `None` when the browser closed the connection without sending
/// one (browsers open connections ahead of time and drop the ones they do not use).
fn read_request(stream: &TcpStream) -> Result<Option<Request>, String> {
    let mut r = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    match r.read_line(&mut line) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) if hung_up(&e) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut header_bytes = 0;
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).map_err(|e| e.to_string())?;
        header_bytes += n;
        if n == 0 || header_bytes > MAX_BODY {
            return Err("bad request headers".into());
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err("request body too large".into());
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;

    let (path, qs) = target.split_once('?').unwrap_or((&target, ""));
    Ok(Some(Request {
        method,
        path: path.to_string(),
        query: parse_query(qs),
        headers,
        body,
    }))
}

/// The browser went away (closed the tab, reloaded, dropped a request it no longer wanted):
/// nothing is wrong with the server, and there is nobody left to answer.
fn hung_up(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(e.kind(), BrokenPipe | ConnectionReset | ConnectionAborted)
}

fn parse_query(qs: &str) -> BTreeMap<String, String> {
    qs.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_response(mut stream: &TcpStream, resp: Response) -> Result<(), String> {
    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; \
         style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n\
         Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        resp.status,
        reason,
        resp.content_type,
        resp.body.len()
    );
    match stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&resp.body))
    {
        Err(e) if !hung_up(&e) => Err(e.to_string()),
        _ => Ok(()),
    }
}

fn handle(server: &Server, stream: TcpStream) -> Result<(), String> {
    let Some(req) = read_request(&stream)? else {
        return Ok(());
    };
    let resp = route(server, &req);
    write_response(&stream, resp)
}

fn host_ok(server: &Server, req: &Request) -> bool {
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    host == format!("127.0.0.1:{}", server.port) || host == format!("localhost:{}", server.port)
}

fn token_ok(server: &Server, req: &Request) -> bool {
    let given = req
        .headers
        .get("x-graft-token")
        .map(String::as_bytes)
        .unwrap_or(b"");
    let want = server.token.as_bytes();
    // Constant-time comparison.
    given.len() == want.len()
        && given
            .iter()
            .zip(want)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn route(server: &Server, req: &Request) -> Response {
    if !host_ok(server, req) {
        return Response::error(403, "unexpected Host header");
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            return Response {
                status: 200,
                content_type: "text/html",
                body: PAGE.as_bytes().to_vec(),
            }
        }
        (_, p) if !p.starts_with("/api/") => return Response::error(404, "not found"),
        _ => {}
    }
    if !token_ok(server, req) {
        return Response::error(
            403,
            "missing or wrong token: open the address graft ui printed",
        );
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/status") => graft_json(server, &["status", "--json"]),
        ("GET", "/api/updates") => Response::json(200, &upgradable()),
        ("GET", "/api/yolo") => graft_json(server, &["yolo", "--json"]),
        ("GET", "/api/search") => {
            let q = req.query.get("q").map(String::as_str).unwrap_or("");
            let reg = req.query.get("r").map(String::as_str).unwrap_or("debian");
            if !arg_ok(q) || !arg_ok(reg) {
                return Response::error(400, "invalid search query");
            }
            graft_json(server, &["search", q, "-r", reg, "-n", "40", "--json"])
        }
        ("POST", "/api/jobs") => start_job(server, &req.body),
        ("POST", "/api/terminal") => open_terminal(server, &req.body),
        ("GET", "/api/jobs") => {
            let jobs = server.jobs.lock().unwrap();
            let list: Vec<_> = jobs
                .iter()
                .rev()
                .take(20)
                .map(|(id, j)| serde_json::json!({ "id": id, "title": j.title, "code": j.code }))
                .collect();
            Response::json(200, &serde_json::json!(list))
        }
        ("GET", p) if p.starts_with("/api/jobs/") => {
            let Ok(id) = p["/api/jobs/".len()..].parse::<u64>() else {
                return Response::error(404, "no such job");
            };
            let from: usize = req
                .query
                .get("from")
                .and_then(|f| f.parse().ok())
                .unwrap_or(0);
            let jobs = server.jobs.lock().unwrap();
            match jobs.get(&id) {
                Some(j) => Response::json(
                    200,
                    &serde_json::json!({
                        "title": j.title,
                        "lines": j.lines.get(from..).unwrap_or(&[]),
                        "next": j.lines.len().max(from),
                        "done": j.code.is_some(),
                        "code": j.code,
                    }),
                ),
                None => Response::error(404, "no such job"),
            }
        }
        _ => Response::error(404, "not found"),
    }
}

/// A user-supplied argument is passed to graft as one argv entry, never through a shell; it
/// still must not look like a flag, so a package name cannot turn into `--purge`.
fn arg_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.starts_with('-') && !s.chars().any(char::is_control)
}

/// Runs a read-only graft subcommand and returns its JSON stdout.
fn graft_json(server: &Server, args: &[&str]) -> Response {
    let out = Command::new(&server.exe)
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => Response::raw_json(o.stdout),
        Ok(o) => Response::error(500, String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => Response::error(500, &format!("running graft: {}", e)),
    }
}

/// The host's system package manager: `apt` on Debian and Ubuntu, `dnf` on Fedora.
fn host_package_manager() -> Option<&'static str> {
    ["apt", "dnf"]
        .into_iter()
        .find(|pm| graft_core::runtime::find_host_binary(pm).is_absolute())
}

/// Packages the host's package manager could upgrade, from its cached metadata (no root):
/// `{ "available", "host": "apt" | "dnf" | null, "apt": {name: {old, new}}, "dnf": {...} }`.
fn upgradable() -> serde_json::Value {
    let host = host_package_manager();
    let map = match host {
        Some("apt") => apt_upgradable(),
        Some("dnf") => dnf_upgradable(),
        _ => None,
    };
    let mut out = serde_json::json!({
        "available": map.is_some(),
        "host": host,
        "apt": {},
        "dnf": {},
    });
    if let (Some(pm), Some(map)) = (host, map) {
        out[pm] = serde_json::Value::Object(map);
    }
    out
}

/// apt's view, from its cached lists (`apt list --upgradable`).
fn apt_upgradable() -> Option<serde_json::Map<String, serde_json::Value>> {
    let out = Command::new("apt")
        .args(["list", "--upgradable"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    // `htop/stable 3.4.1-5 amd64 [upgradable from: 3.4.1-4]`
    let mut map = serde_json::Map::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((name, rest)) = line.split_once('/') else {
            continue;
        };
        let mut f = rest.split_whitespace();
        let new = f.nth(1).unwrap_or("").to_string();
        let old = rest
            .split("upgradable from: ")
            .nth(1)
            .map(|s| s.trim_end_matches(']').to_string())
            .unwrap_or_default();
        map.insert(
            name.to_string(),
            serde_json::json!({ "new": new, "old": old }),
        );
    }
    Some(map)
}

/// dnf's view, from its metadata cache only (`dnf -C check-upgrade`: no network, no root),
/// with the installed versions from rpm.
fn dnf_upgradable() -> Option<serde_json::Map<String, serde_json::Value>> {
    let out = Command::new("dnf")
        .args(["-C", "-q", "check-upgrade"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    // Exit 100 means upgrades are available, 0 none; anything else is a failure.
    if !matches!(out.status.code(), Some(0) | Some(100)) {
        return None;
    }
    let installed = graft_world::inventory::rpm_versions();
    Some(parse_dnf_check_upgrade(
        &String::from_utf8_lossy(&out.stdout),
        &installed,
    ))
}

/// `htop.x86_64   3.4.1-2.fc45   updates` lines -> `{ "htop": { "new": "3.4.1-2.fc45", "old": ... } }`.
/// Headings (`Upgrades`) and the `Obsoleting packages` section are skipped.
fn parse_dnf_check_upgrade(
    text: &str,
    installed: &std::collections::BTreeMap<String, String>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    for line in text.lines() {
        if line.starts_with("Obsoleting") {
            break;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [na, new, _repo] = f[..] else {
            continue;
        };
        let Some((name, _arch)) = na.rsplit_once('.') else {
            continue;
        };
        if map.contains_key(name) {
            continue;
        }
        let old = installed.get(name).cloned().unwrap_or_default();
        map.insert(
            name.to_string(),
            serde_json::json!({ "new": new, "old": old }),
        );
    }
    map
}

/// The graft command line for a dashboard button. Only these actions exist.
fn job_args(action: &str, target: &str) -> Result<Vec<String>, String> {
    let t = || -> Result<String, String> {
        if arg_ok(target) {
            Ok(target.to_string())
        } else {
            Err(format!("invalid target '{}'", target))
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(match action {
        "add" => vec!["add".into(), t()?],
        "install" => vec!["install".into(), t()?],
        "remove" => vec!["remove".into(), t()?, "--yes".into()],
        "purge" => vec!["remove".into(), t()?, "--yes".into(), "--purge".into()],
        "adopt" => vec!["adopt".into(), t()?],
        "adopt-all" => v(&["adopt", "--all"]),
        "forget" => vec!["forget".into(), t()?],
        "upgrade" if target.is_empty() => v(&["upgrade"]),
        "upgrade" => vec!["upgrade".into(), t()?],
        "apply" => v(&["apply", "--yes"]),
        "yolo-preview" => v(&["yolo", "--dry-run"]),
        "yolo" => v(&["yolo", "--yes"]),
        "doctor" => v(&["doctor"]),
        "gc" => v(&["gc"]),
        other => return Err(format!("unknown action '{}'", other)),
    })
}

/// `action`/`target` of a dashboard button, from a JSON request body.
fn button(body: &[u8]) -> Result<Vec<String>, String> {
    let req: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "expected a JSON body".to_string())?;
    let action = req["action"].as_str().unwrap_or("");
    if action == "yolo-apply" {
        let keys: Vec<&str> = req["keys"]
            .as_array()
            .map(|a| a.iter().filter_map(|k| k.as_str()).collect())
            .unwrap_or_default();
        return yolo_apply_args(&keys);
    }
    job_args(action, req["target"].as_str().unwrap_or(""))
}

/// `graft yolo --only=<key>...`: the proposals ticked in the dashboard.
fn yolo_apply_args(keys: &[&str]) -> Result<Vec<String>, String> {
    if keys.is_empty() {
        return Err("no proposal selected".into());
    }
    let mut args = vec!["yolo".to_string()];
    for k in keys {
        if !arg_ok(k) {
            return Err(format!("invalid key '{}'", k));
        }
        args.push(format!("--only={}", k));
    }
    Ok(args)
}

/// Quotes one word for `sh`.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The user's terminal and the arguments that make it run a command: the desktop's choice
/// (`xdg-terminal-exec`, Debian's `x-terminal-emulator`) first, then the common ones.
fn find_terminal() -> Option<(std::path::PathBuf, &'static [&'static str])> {
    const TERMINALS: &[(&str, &[&str])] = &[
        ("xdg-terminal-exec", &[]),
        ("x-terminal-emulator", &["-e"]),
        ("konsole", &["-e"]),
        ("gnome-terminal", &["--"]),
        ("ptyxis", &["--"]),
        ("kgx", &["--"]),
        ("kitty", &[]),
        ("alacritty", &["-e"]),
        ("foot", &[]),
        ("xterm", &["-e"]),
    ];
    TERMINALS.iter().find_map(|(name, flag)| {
        let p = graft_core::runtime::find_host_binary(name);
        p.is_absolute().then_some((p, *flag))
    })
}

/// Runs a dashboard button's command in a terminal window instead, where sudo can ask for the
/// password itself. The window waits for Enter so its output can be read.
fn open_terminal(server: &Server, body: &[u8]) -> Response {
    let args = match button(body) {
        Ok(a) => a,
        Err(e) => return Response::error(400, &e),
    };
    let Some((term, flag)) = find_terminal() else {
        return Response::error(500, "no terminal program found: copy the command instead");
    };
    let line = std::iter::once(server.exe.display().to_string())
        .chain(args)
        .map(|a| sh_quote(&a))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        "{}; echo; printf '%s' 'Done. Press Enter to close this window. '; read _",
        line
    );
    let spawned = Command::new(&term)
        .args(flag)
        .args(["sh", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    match spawned {
        Ok(_) => Response::json(200, &serde_json::json!({ "terminal": term })),
        Err(e) => Response::error(500, &format!("running {}: {}", term.display(), e)),
    }
}

fn start_job(server: &Server, body: &[u8]) -> Response {
    let args = match button(body) {
        Ok(a) => a,
        Err(e) => return Response::error(400, &e),
    };

    let id = {
        let mut jobs = server.jobs.lock().unwrap();
        if jobs.values().any(|j| j.code.is_none()) {
            return Response::error(409, "another task is still running");
        }
        let id = jobs.keys().next_back().map_or(1, |k| k + 1);
        jobs.insert(
            id,
            Job {
                title: format!("graft {}", args.join(" ")),
                lines: Vec::new(),
                code: None,
            },
        );
        while jobs.len() > 50 {
            let oldest = *jobs.keys().next().unwrap();
            jobs.remove(&oldest);
        }
        id
    };

    let child = Command::new(&server.exe)
        .args(&args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let mut jobs = server.jobs.lock().unwrap();
            if let Some(j) = jobs.get_mut(&id) {
                j.lines.push(format!("could not start graft: {}", e));
                j.code = Some(-1);
            }
            return Response::json(200, &serde_json::json!({ "id": id }));
        }
    };

    // Each line goes into the job as soon as graft prints it, stdout and stderr interleaved.
    let readers: Vec<_> = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    .map(|pipe| {
        let jobs = Arc::clone(&server.jobs);
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let mut jobs = jobs.lock().unwrap();
                if let Some(j) = jobs.get_mut(&id) {
                    if j.lines.len() < MAX_JOB_LINES {
                        j.lines.push(line);
                    }
                }
            }
        })
    })
    .collect();
    let jobs = Arc::clone(&server.jobs);
    std::thread::spawn(move || {
        for r in readers {
            let _ = r.join();
        }
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let mut jobs = jobs.lock().unwrap();
        if let Some(j) = jobs.get_mut(&id) {
            j.code = Some(code);
        }
    });
    Response::json(200, &serde_json::json!({ "id": id }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connected pair of sockets on 127.0.0.1: (client, server side).
    fn socket_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (server, _) = l.accept().unwrap();
        (client, server)
    }

    #[test]
    fn a_browser_that_hangs_up_early_is_not_an_error() {
        let (client, mut server) = socket_pair();
        // Closing a socket with unread data makes the kernel answer with a reset (RST), as a
        // browser does when it drops a request it no longer wants.
        server.write_all(b"unread").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(client);
        std::thread::sleep(Duration::from_millis(50));
        let big = Response::raw_json(vec![b' '; 256 * 1024]);
        assert_eq!(write_response(&server, big), Ok(()));
    }

    #[test]
    fn a_connection_closed_without_a_request_is_not_an_error() {
        // Browsers open connections ahead of time and may close them unused.
        let (client, server) = socket_pair();
        drop(client);
        assert!(matches!(read_request(&server), Ok(None)));
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(sh_quote("apt:htop"), "'apt:htop'");
        assert_eq!(sh_quote("dnf:htop"), "'dnf:htop'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b+c"), "a b c");
        assert_eq!(percent_decode("%ED%95%9C"), "한");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn yolo_apply_takes_only_selected_keys() {
        let args = button(br#"{"action":"yolo-apply","keys":["gc","trash:/h/.cache/x"]}"#).unwrap();
        assert_eq!(args, ["yolo", "--only=gc", "--only=trash:/h/.cache/x"]);
        assert!(button(br#"{"action":"yolo-apply","keys":[]}"#).is_err());
        assert!(button(br#"{"action":"yolo-apply","keys":["--yes"]}"#).is_err());
    }

    #[test]
    fn job_args_reject_flags_and_unknown_actions() {
        assert_eq!(
            job_args("remove", "apt:htop").unwrap(),
            vec!["remove", "apt:htop", "--yes"]
        );
        assert!(job_args("remove", "--purge").is_err());
        assert!(job_args("remove", "a\nb").is_err());
        assert!(job_args("remove", "").is_err());
        assert!(job_args("rm-rf", "x").is_err());
        assert_eq!(job_args("upgrade", "").unwrap(), vec!["upgrade"]);
    }

    #[test]
    fn dnf_check_upgrade_parsing() {
        let text = "\
Upgrades
htop.x86_64                 3.4.1-2.fc45        updates
ImageMagick.x86_64          1:7.1.2.36-1.fc45   updates
glibc.i686                  2.44-3.fc45         updates
glibc.x86_64                2.44-3.fc45         updates
Obsoleting packages
foo.x86_64                  2-1.fc45            updates
";
        let installed = [("htop".to_string(), "3.4.1-1.fc45".to_string())]
            .into_iter()
            .collect();
        let m = parse_dnf_check_upgrade(text, &installed);
        assert_eq!(m.len(), 3);
        assert_eq!(m["htop"]["new"], "3.4.1-2.fc45");
        assert_eq!(m["htop"]["old"], "3.4.1-1.fc45");
        assert_eq!(m["ImageMagick"]["new"], "1:7.1.2.36-1.fc45");
        assert!(m.contains_key("glibc") && !m.contains_key("foo"));
    }
}
