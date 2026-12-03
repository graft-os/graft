//! Host-command broker for ergonomic `graft develop`.
//!
//! `graft develop` stays alive outside the sandbox while the shell runs. Its [`Broker`] listens on
//! a private Unix socket. A host-command wrapper inside the sandbox runs `graft __host-exec <cmd>`
//! (through the host's dynamic loader), which connects and passes its stdin/stdout/stderr file
//! descriptors (`SCM_RIGHTS`) along with argv, working directory, environment and process group.
//! The broker runs the command on the host with those same descriptors, in the caller's
//! (foreground) process group, so terminals, pipes, redirections, Ctrl-C and Ctrl-Z behave as if
//! the command ran in place, and reports its exit status back.
//!
//! Unlike entering the host root in a nested user namespace, this needs no privileges or
//! capabilities, so it also works where AppArmor denies them in namespaces created inside bwrap.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

/// What a wrapper asks the broker to run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostExecRequest {
    pub argv: Vec<String>,
    /// Host working directory (already mapped from `/work`).
    pub cwd: String,
    pub env: Vec<(String, String)>,
    /// Process group to join (the wrapper's, i.e. the terminal's foreground group).
    pub pgid: i32,
}

/// How the host command ended.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum HostExecStatus {
    Code(i32),
    Signal(i32),
}

/// Listens for host-command requests while a devshell runs; removes its socket on drop.
pub struct Broker {
    dir: PathBuf,
    sock: PathBuf,
}

impl Broker {
    /// Starts listening on a fresh socket in a private (0700) directory under `parent`
    /// (normally `$XDG_RUNTIME_DIR` or the temp dir, kept short for the 108-byte socket limit).
    pub fn start(parent: &Path) -> Option<Broker> {
        let dir = parent.join(format!(
            "graft-host-{}-{}",
            std::process::id(),
            crate::store::next_tmp_tag()
        ));
        fs::create_dir_all(&dir).ok()?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok()?;
        let sock = dir.join("s");
        let listener = UnixListener::bind(&sock).ok()?;
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = serve(conn);
                });
            }
        });
        Some(Broker { dir, sock })
    }

    /// Default parent directory for broker sockets.
    pub fn default_parent() -> PathBuf {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir)
    }

    /// The socket's host path.
    pub fn socket(&self) -> &Path {
        &self.sock
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Handles one connection: receive descriptors and request, run, reply.
fn serve(mut conn: UnixStream) -> Result<(), String> {
    if peer_uid(&conn) != Some(unsafe { libc::geteuid() }) {
        return Err("peer is another user".into());
    }
    let fds = recv_fds(&conn, 3)?;
    let req: HostExecRequest = read_frame(&mut conn)?;
    let status = run_request(&req, fds);
    let reply = match status {
        Ok(st) => serde_json::to_string(&st).unwrap_or_default(),
        Err(e) => {
            let _ = writeln!(&conn, "{}", serde_json::json!({ "error": e }));
            return Ok(());
        }
    };
    writeln!(conn, "{}", reply).map_err(|e| e.to_string())
}

fn run_request(req: &HostExecRequest, mut fds: Vec<OwnedFd>) -> Result<HostExecStatus, String> {
    let program = req.argv.first().ok_or("empty command")?;
    let mut cmd = Command::new(program);
    cmd.args(&req.argv[1..])
        .env_clear()
        .envs(req.env.iter().cloned());
    let cwd = Path::new(&req.cwd);
    if cwd.is_dir() {
        cmd.current_dir(cwd);
    } else if let Some(home) = req.env.iter().find(|(k, _)| k == "HOME") {
        cmd.current_dir(&home.1);
    }
    if fds.len() == 3 {
        let err = fds.pop().unwrap();
        let out = fds.pop().unwrap();
        let inp = fds.pop().unwrap();
        cmd.stdin(Stdio::from(inp))
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err));
    }
    let pgid = req.pgid;
    unsafe {
        cmd.pre_exec(move || {
            // Join the caller's (foreground) process group so the terminal treats the host
            // command like the wrapper itself; ignore failure (e.g. another session).
            if pgid > 0 {
                libc::setpgid(0, pgid);
            }
            Ok(())
        });
    }
    let status = cmd.status().map_err(|e| format!("{}: {}", program, e))?;
    Ok(match (status.code(), status.signal()) {
        (Some(c), _) => HostExecStatus::Code(c),
        (None, Some(s)) => HostExecStatus::Signal(s),
        _ => HostExecStatus::Code(1),
    })
}

/// Client side: sends `req` with descriptors `fds` to the broker at `sock` and waits for the
/// host command's status.
pub fn request(
    sock: &Path,
    req: &HostExecRequest,
    fds: &[RawFd],
) -> Result<HostExecStatus, String> {
    let mut conn = UnixStream::connect(sock)
        .map_err(|e| format!("cannot reach graft host broker {}: {}", sock.display(), e))?;
    send_fds(&conn, fds)?;
    write_frame(&mut conn, req)?;
    let mut line = String::new();
    BufReader::new(&conn)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if let Ok(st) = serde_json::from_str::<HostExecStatus>(&line) {
        return Ok(st);
    }
    let v: serde_json::Value = serde_json::from_str(&line)
        .map_err(|_| "graft host broker closed the connection".to_string())?;
    Err(v["error"]
        .as_str()
        .unwrap_or("host command failed")
        .to_string())
}

/// `graft __host-exec <cmd> [args...]`: run a host command from inside a devshell.
pub fn client_main(argv: &[String]) -> i32 {
    let Some(sock) = std::env::var_os("GRAFT_HOST_SOCK") else {
        eprintln!("graft: host commands are only available inside `graft develop`");
        return 127;
    };
    let req = HostExecRequest {
        argv: argv.to_vec(),
        cwd: host_cwd(
            &std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            std::env::var("GRAFT_HOST_CWD").ok().as_deref(),
        ),
        env: host_env(std::env::vars()),
        pgid: unsafe { libc::getpgrp() },
    };
    // The host command receives terminal signals itself (same process group); wait for it.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
    match request(Path::new(&sock), &req, &[0, 1, 2]) {
        Ok(HostExecStatus::Code(c)) => c,
        Ok(HostExecStatus::Signal(s)) => {
            unsafe {
                libc::signal(s, libc::SIG_DFL);
                libc::kill(libc::getpid(), s);
            }
            128 + s
        }
        Err(e) => {
            eprintln!(
                "graft: {}: {}",
                argv.first().map(String::as_str).unwrap_or(""),
                e
            );
            127
        }
    }
}

/// The host path for a sandbox working directory: `/work[/...]` maps back to the host cwd the
/// devshell was started from; real paths (`$HOME`, `$PWD`) are the same on both sides.
pub fn host_cwd(cwd: &Path, host_cwd: Option<&str>) -> String {
    if let (Ok(rest), Some(base)) = (cwd.strip_prefix("/work"), host_cwd) {
        if rest.as_os_str().is_empty() {
            return base.to_string();
        }
        return Path::new(base).join(rest).display().to_string();
    }
    cwd.display().to_string()
}

/// The sandbox environment as the host command should see it: host `$PATH` and
/// `LD_LIBRARY_PATH` restored, broker variables dropped.
pub fn host_env(vars: impl Iterator<Item = (String, String)>) -> Vec<(String, String)> {
    let vars: Vec<(String, String)> = vars.collect();
    let get = |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let host_path = get("GRAFT_HOST_PATH");
    let host_ld = get("GRAFT_HOST_LD_LIBRARY_PATH");
    let mut out: Vec<(String, String)> = vars
        .iter()
        .filter(|(k, _)| !k.starts_with("GRAFT_HOST_") && k != "LD_LIBRARY_PATH" && k != "PATH")
        .cloned()
        .collect();
    out.push((
        "PATH".into(),
        host_path.unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
    ));
    if let Some(ld) = host_ld {
        out.push(("LD_LIBRARY_PATH".into(), ld));
    }
    out
}

fn write_frame<T: Serialize>(conn: &mut UnixStream, v: &T) -> Result<(), String> {
    let body = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    conn.write_all(&(body.len() as u32).to_le_bytes())
        .and_then(|_| conn.write_all(&body))
        .map_err(|e| e.to_string())
}

fn read_frame<T: for<'de> Deserialize<'de>>(conn: &mut UnixStream) -> Result<T, String> {
    let mut len = [0u8; 4];
    conn.read_exact(&mut len).map_err(|e| e.to_string())?;
    let len = u32::from_le_bytes(len) as usize;
    if len > 16 << 20 {
        return Err("request too large".into());
    }
    let mut body = vec![0u8; len];
    conn.read_exact(&mut body).map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

fn peer_uid(conn: &UnixStream) -> Option<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

fn send_fds(conn: &UnixStream, fds: &[RawFd]) -> Result<(), String> {
    let mut byte = [0u8; 1];
    let payload = std::mem::size_of_val(fds);
    let space = unsafe { libc::CMSG_SPACE(payload as u32) } as usize;
    let mut cbuf = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(payload as u32) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(cmsg) as *mut RawFd, fds.len());
        if libc::sendmsg(conn.as_raw_fd(), &msg, 0) < 0 {
            return Err(format!("sendmsg: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn recv_fds(conn: &UnixStream, max: usize) -> Result<Vec<OwnedFd>, String> {
    let mut byte = [0u8; 1];
    let space = unsafe { libc::CMSG_SPACE((max * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut cbuf = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    let n = unsafe { libc::recvmsg(conn.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(format!("recvmsg: {}", std::io::Error::last_os_error()));
    }
    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg) as *const RawFd;
                let count = ((*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<RawFd>();
                for i in 0..count {
                    fds.push(OwnedFd::from_raw_fd(*data.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(fds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwd_and_env_are_mapped_back_to_the_host() {
        assert_eq!(
            host_cwd(Path::new("/work/sub"), Some("/var/tmp")),
            "/var/tmp/sub"
        );
        assert_eq!(host_cwd(Path::new("/work"), Some("/var/tmp")), "/var/tmp");
        assert_eq!(
            host_cwd(Path::new("/home/u/p"), Some("/var/tmp")),
            "/home/u/p"
        );
        assert_eq!(host_cwd(Path::new("/workshop"), Some("/x")), "/workshop");

        let env = host_env(
            [
                ("PATH", "/graft-scripts:/usr/bin"),
                ("GRAFT_HOST_PATH", "/home/u/bin:/usr/bin"),
                ("GRAFT_HOST_SOCK", "/s"),
                ("LD_LIBRARY_PATH", "/env/lib"),
                ("BUNDLE_PATH", "vendor"),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string())),
        );
        assert!(env.contains(&("PATH".into(), "/home/u/bin:/usr/bin".into())));
        assert!(env.contains(&("BUNDLE_PATH".into(), "vendor".into())));
        assert!(!env
            .iter()
            .any(|(k, _)| k.starts_with("GRAFT_HOST_") || k == "LD_LIBRARY_PATH"));
    }

    #[test]
    fn broker_runs_command_with_passed_descriptors_cwd_and_status() {
        let parent = std::env::temp_dir();
        let broker = Broker::start(&parent).expect("broker");
        let mut pipe = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
        let req = HostExecRequest {
            argv: vec![
                "sh".into(),
                "-c".into(),
                "echo \"hi $GREETING\"; pwd; exit 3".into(),
            ],
            cwd: "/".into(),
            env: vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("GREETING".into(), "there".into()),
            ],
            pgid: 0,
        };
        let st = request(broker.socket(), &req, &[0, wr.as_raw_fd(), 2]).unwrap();
        drop(wr);
        let mut out = String::new();
        fs::File::from(rd).read_to_string(&mut out).unwrap();
        assert_eq!(st, HostExecStatus::Code(3));
        assert_eq!(out, "hi there\n/\n");

        // An unknown command is reported, not hung on.
        let bad = HostExecRequest {
            argv: vec!["graft-no-such-command-xyz".into()],
            ..req
        };
        assert!(request(broker.socket(), &bad, &[0, 1, 2]).is_err());
        let sock = broker.socket().to_path_buf();
        drop(broker);
        assert!(!sock.exists());
    }
}
