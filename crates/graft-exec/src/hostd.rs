//! Host-shell bridge (`--host` client and `--hostd` daemon) using Unix domain socket
//! `SCM_RIGHTS` fd passing (modeled after GNOME Ptyxis `ptyxis-agent` and `flatpak-spawn`).
//!
//! Security note: `graft-hostd` is a compatibility layer (not a security boundary) that lets
//! sandboxed terminals (`host_shell = true`) spawn the user's real host shell with working
//! `sudo`, `tcgetpgrp`, cwd tracking, and zero sandbox env leakage. Peer UID is verified via
//! `SO_PEERCRED` and the socket is created mode `0600` in `$XDG_RUNTIME_DIR`.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_short, c_uint, c_ulong, c_void, CString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;

use crate::json::{self, Json};

const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const SO_PEERCRED: c_int = 17;
const TIOCSCTTY: c_ulong = 0x540E;
const TIOCNOTTY: c_ulong = 0x5422;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGQUIT: c_int = 3;
const SIGPIPE: c_int = 13;
const SIGTERM: c_int = 15;
const SIGTSTP: c_int = 20;
const SIGTTIN: c_int = 21;
const SIGTTOU: c_int = 22;
const WNOHANG: c_int = 1;
const POLLIN: c_short = 0x0001;
const POLLERR: c_short = 0x0008;
const POLLHUP: c_short = 0x0010;
const POLLNVAL: c_short = 0x0020;

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
    _pad1: c_int,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

extern "C" {
    fn sendmsg(sockfd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn geteuid() -> c_uint;
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
        -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn getpid() -> c_int;
    fn getsid(pid: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn _exit(status: c_int) -> !;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

const fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

const fn cmsg_len(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<CMsgHdr>()) + data_len
}

const fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(std::mem::size_of::<CMsgHdr>()) + cmsg_align(data_len)
}

pub fn default_socket_path() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("GRAFT_HOSTD_SOCK") {
        if !p.trim().is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        if !rt.trim().is_empty() {
            return Ok(PathBuf::from(rt).join("graft-hostd.sock"));
        }
    }
    let uid = unsafe { geteuid() };
    Ok(PathBuf::from(format!("/run/user/{}/graft-hostd.sock", uid)))
}

/// Returns `true` if an environment variable key from a sandboxed terminal is safe to forward
/// onto the host shell session.
pub fn is_whitelisted_terminal_env(key: &str) -> bool {
    matches!(
        key,
        "TERM"
            | "TERM_PROGRAM"
            | "TERM_PROGRAM_VERSION"
            | "COLORTERM"
            | "VTE_VERSION"
            | "WT_SESSION"
            | "WINDOWID"
            | "TERMINAL_EMULATOR"
    ) || key.starts_with("GHOSTTY_")
        || key.starts_with("KITTY_")
        || key.starts_with("ALACRITTY_")
        || key.starts_with("WEZTERM_")
}

/// Builds the host shell environment: starts from the host daemon's session env, overlays ONLY
/// whitelisted terminal env vars from the sandbox client, and translates sandbox-internal paths
/// (`TERMINFO_DIRS`, `GHOSTTY_RESOURCES_DIR`, etc.) into host-visible rootfs paths.
pub fn build_host_shell_env(
    host_env: &BTreeMap<String, String>,
    client_env: &BTreeMap<String, String>,
    sandbox_root: Option<&str>,
) -> BTreeMap<String, String> {
    let mut out = host_env.clone();
    let root_trimmed = sandbox_root
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());

    for (k, v) in client_env {
        if !is_whitelisted_terminal_env(k) {
            continue;
        }
        let translated = if let Some(root) = root_trimmed {
            if (k.ends_with("_DIR") || k.ends_with("_PATH"))
                && (v.starts_with("/usr/") || v.starts_with("/etc/"))
            {
                let cand = format!("{}{}", root, v);
                if Path::new(&cand).exists() {
                    cand
                } else {
                    v.clone()
                }
            } else {
                v.clone()
            }
        } else {
            v.clone()
        };
        out.insert(k.clone(), translated);
    }

    if let Some(root) = root_trimmed {
        let terminfo = format!("{}/usr/share/terminfo", root);
        if Path::new(&terminfo).is_dir() {
            let merged = match out.get("TERMINFO_DIRS") {
                Some(existing) if !existing.is_empty() => {
                    if existing.split(':').any(|p| p == terminfo) {
                        existing.clone()
                    } else {
                        format!("{}:{}", terminfo, existing)
                    }
                }
                _ => format!("{}:/usr/share/terminfo", terminfo),
            };
            out.insert("TERMINFO_DIRS".to_string(), merged);
        }
    }

    out
}

fn send_fds_and_payload(sock: RawFd, payload: &[u8], fds: &[RawFd; 3]) -> Result<(), String> {
    let mut iov = IoVec {
        iov_base: payload.as_ptr() as *mut c_void,
        iov_len: payload.len(),
    };
    let mut cmsg_buf = vec![0u8; cmsg_space(std::mem::size_of::<[RawFd; 3]>())];
    let hdr = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cmsg_buf.as_mut_ptr() as *mut c_void,
        msg_controllen: cmsg_buf.len(),
        msg_flags: 0,
        _pad1: 0,
    };
    unsafe {
        let cmsg = cmsg_buf.as_mut_ptr() as *mut CMsgHdr;
        (*cmsg).cmsg_level = SOL_SOCKET;
        (*cmsg).cmsg_type = SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len(std::mem::size_of::<[RawFd; 3]>());
        let data_ptr = cmsg_buf
            .as_mut_ptr()
            .add(cmsg_align(std::mem::size_of::<CMsgHdr>())) as *mut RawFd;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), data_ptr, 3);
        let n = sendmsg(sock, &hdr, 0);
        if n < 0 {
            return Err(format!(
                "sendmsg(SCM_RIGHTS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn recv_fds_and_payload(sock: RawFd) -> Result<(Vec<u8>, [RawFd; 3]), String> {
    let mut data_buf = vec![0u8; 65536];
    let mut iov = IoVec {
        iov_base: data_buf.as_mut_ptr() as *mut c_void,
        iov_len: data_buf.len(),
    };
    let mut cmsg_buf = vec![0u8; cmsg_space(std::mem::size_of::<[RawFd; 3]>()) + 64];
    let mut hdr = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cmsg_buf.as_mut_ptr() as *mut c_void,
        msg_controllen: cmsg_buf.len(),
        msg_flags: 0,
        _pad1: 0,
    };
    // MSG_CMSG_CLOEXEC: received pty fds must not leak into shells forked by other threads.
    let n = unsafe { recvmsg(sock, &mut hdr, MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(format!(
            "recvmsg(SCM_RIGHTS) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    data_buf.truncate(n as usize);

    let mut fds: Option<[RawFd; 3]> = None;
    let mut offset = 0usize;
    let hdr_align = cmsg_align(std::mem::size_of::<CMsgHdr>());
    while offset + std::mem::size_of::<CMsgHdr>() <= hdr.msg_controllen {
        let cmsg = unsafe { &*(cmsg_buf.as_ptr().add(offset) as *const CMsgHdr) };
        if cmsg.cmsg_len < std::mem::size_of::<CMsgHdr>() {
            break;
        }
        if cmsg.cmsg_level == SOL_SOCKET
            && cmsg.cmsg_type == SCM_RIGHTS
            && cmsg.cmsg_len >= hdr_align + std::mem::size_of::<[RawFd; 3]>()
        {
            let mut arr = [-1 as RawFd; 3];
            unsafe {
                let data_ptr = cmsg_buf.as_ptr().add(offset + hdr_align) as *const RawFd;
                std::ptr::copy_nonoverlapping(data_ptr, arr.as_mut_ptr(), 3);
            }
            fds = Some(arr);
            break;
        }
        offset += cmsg_align(cmsg.cmsg_len);
    }

    let fds = fds.ok_or_else(|| "missing 3 SCM_RIGHTS file descriptors in request".to_string())?;
    Ok((data_buf, fds))
}

fn verify_peer_uid(sock: RawFd) -> Result<(), String> {
    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            sock,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred) as *mut c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "getsockopt(SO_PEERCRED) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let my_uid = unsafe { geteuid() };
    if cred.uid != my_uid {
        return Err(format!(
            "rejected graft-hostd connection from uid {} (expected {})",
            cred.uid, my_uid
        ));
    }
    Ok(())
}

/// The terminal made this client the session leader of its pty. A pty is the controlling
/// terminal of at most one session, so the host shell's `TIOCSCTTY` would fail (no job control,
/// no `/dev/tty`, so `sudo` cannot prompt) unless the client gives it up first. `TIOCNOTTY` by a
/// session leader sends SIGHUP to the foreground group, i.e. to this process: ignore it meanwhile.
fn release_controlling_tty() {
    unsafe {
        if isatty(0) != 1 || getsid(0) != getpid() {
            return;
        }
        let prev = signal(SIGHUP, SIG_IGN);
        let _ = ioctl(0, TIOCNOTTY);
        signal(SIGHUP, if prev == SIG_IGN { SIG_IGN } else { SIG_DFL });
    }
}

/// Runs the `--host` client inside a sandboxed terminal: sends stdin/stdout/stderr (PTY slave
/// fd) + whitelisted env + cwd + argv to `graft-hostd`, then waits for the remote exit code.
pub fn run_host_client(
    socket_override: Option<&Path>,
    sandbox_root: Option<&str>,
    cmd_argv: &[String],
) -> Result<i32, String> {
    let sock_path = match socket_override {
        Some(p) => p.to_path_buf(),
        None => default_socket_path()?,
    };
    let mut stream = UnixStream::connect(&sock_path).map_err(|e| {
        format!(
            "cannot connect to graft-hostd at {} ({}). Ensure `graft-hostd.socket` (systemd --user) or `graft-exec --hostd` is running.",
            sock_path.display(),
            e
        )
    })?;

    let argv: Vec<String> = if cmd_argv.is_empty() {
        vec![std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())]
    } else {
        cmd_argv.to_vec()
    };
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| std::env::var("HOME").unwrap_or_else(|_| "/".to_string()));

    let mut env_obj = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if is_whitelisted_terminal_env(&k) {
            env_obj.insert(k, Json::Str(v));
        }
    }

    let mut req = BTreeMap::new();
    req.insert(
        "argv".to_string(),
        Json::Arr(argv.into_iter().map(Json::Str).collect()),
    );
    req.insert("cwd".to_string(), Json::Str(cwd));
    req.insert("env".to_string(), Json::Obj(env_obj));
    if let Some(root) = sandbox_root {
        req.insert("sandbox_root".to_string(), Json::Str(root.to_string()));
    }
    let payload = json::to_string(&Json::Obj(req));

    release_controlling_tty();
    send_fds_and_payload(stream.as_raw_fd(), payload.as_bytes(), &[0, 1, 2])?;

    let mut code_buf = [0u8; 4];
    match stream.read_exact(&mut code_buf) {
        Ok(()) => Ok(i32::from_le_bytes(code_buf)),
        Err(_) => Ok(129), // SIGHUP / daemon disconnected
    }
}

/// Runs the `--hostd` daemon on the host (supports both systemd socket activation via
/// `LISTEN_FDS=1` and direct socket binding at `$XDG_RUNTIME_DIR/graft-hostd.sock`).
pub fn run_host_daemon(socket_override: Option<&Path>) -> Result<(), String> {
    let activated = socket_override.is_none()
        && std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
            >= 1
        && std::env::var("LISTEN_PID")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .is_none_or(|p| p == unsafe { getpid() });
    for k in ["LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES"] {
        std::env::remove_var(k);
    }
    let listener = if activated {
        // Systemd socket activation passes the first listening socket on fd 3 (not CLOEXEC).
        unsafe {
            let _ = fcntl(3, F_SETFD, FD_CLOEXEC);
            UnixListener::from_raw_fd(3)
        }
    } else {
        let sock_path = match socket_override {
            Some(p) => p.to_path_buf(),
            None => default_socket_path()?,
        };
        if let Some(parent) = sock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        if sock_path.exists() {
            // Another instance (e.g. the systemd socket while XDG autostart also fires) already
            // serves this path: do not steal it.
            if UnixStream::connect(&sock_path).is_ok() {
                eprintln!("[graft-hostd] already running at {}", sock_path.display());
                return Ok(());
            }
            let _ = fs::remove_file(&sock_path);
        }
        let l = UnixListener::bind(&sock_path)
            .map_err(|e| format!("bind {}: {}", sock_path.display(), e))?;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        l
    };

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        thread::spawn(move || {
            if let Err(e) = handle_client(stream) {
                eprintln!("[graft-hostd] {}", e);
            }
        });
    }
    Ok(())
}

fn handle_client(mut stream: UnixStream) -> Result<(), String> {
    let sock_fd = stream.as_raw_fd();
    verify_peer_uid(sock_fd)?;
    let (payload_bytes, fds) = recv_fds_and_payload(sock_fd)?;
    let payload_str =
        std::str::from_utf8(&payload_bytes).map_err(|e| format!("invalid utf8 request: {}", e))?;
    let req = json::parse(payload_str)?;

    let argv = req.get_str_vec("argv");
    if argv.is_empty() {
        close_fds(&fds);
        return Err("empty argv in hostd request".to_string());
    }
    let cwd = req.get_str("cwd").unwrap_or("/");
    let sandbox_root = req.get_str("sandbox_root");
    let mut client_env = BTreeMap::new();
    if let Some(obj) = req.get("env").and_then(|v| v.as_obj()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                client_env.insert(k.clone(), s.to_string());
            }
        }
    }

    let host_env: BTreeMap<String, String> = std::env::vars().collect();
    let final_env = build_host_shell_env(&host_env, &client_env, sandbox_root);

    // Everything the child needs is prepared before fork(): this daemon is multi-threaded, so
    // the child may only make async-signal-safe calls (no allocation, no env lock).
    let to_c = |v: &str| CString::new(v).map_err(|_| format!("NUL byte in {:?}", v));
    let program =
        resolve_program(&argv[0], final_env.get("PATH").map(String::as_str)).ok_or_else(|| {
            close_fds(&fds);
            format!("command not found on host: {}", argv[0])
        })?;
    let c_program = to_c(&program)?;
    let c_argv: Vec<CString> = argv.iter().map(|a| to_c(a)).collect::<Result<_, _>>()?;
    let mut c_argv_ptrs: Vec<*const c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    c_argv_ptrs.push(std::ptr::null());
    let c_env: Vec<CString> = final_env
        .iter()
        .filter_map(|(k, v)| CString::new(format!("{}={}", k, v)).ok())
        .collect();
    let mut c_env_ptrs: Vec<*const c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    c_env_ptrs.push(std::ptr::null());
    let c_cwd = to_c(cwd)?;
    let c_home = final_env
        .get("HOME")
        .and_then(|h| CString::new(h.as_str()).ok());

    let pid = unsafe { fork() };
    if pid < 0 {
        close_fds(&fds);
        return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // Host child process (outside bwrap, no PR_SET_NO_NEW_PRIVS -> sudo works natively!)
        unsafe {
            let _ = close(sock_fd);
            // Reset inherited signal dispositions so a daemon started with SIG_IGN (e.g. under
            // nohup, autostart, or a non-interactive supervisor) does not pass ignored SIGHUP or
            // job-control signals into the fresh host shell session.
            for sig in [
                SIGHUP, SIGINT, SIGQUIT, SIGPIPE, SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU,
            ] {
                signal(sig, SIG_DFL);
            }
            let _ = setsid();
            if isatty(fds[0]) == 1 {
                let _ = ioctl(fds[0], TIOCSCTTY, 0 as c_int);
            }
            let _ = dup2(fds[0], 0);
            let _ = dup2(fds[1], 1);
            let _ = dup2(fds[2], 2);
            for &fd in &fds {
                if fd > 2 {
                    let _ = close(fd);
                }
            }
            if chdir(c_cwd.as_ptr()) != 0 {
                if let Some(ref h) = c_home {
                    let _ = chdir(h.as_ptr());
                }
            }
            execve(
                c_program.as_ptr(),
                c_argv_ptrs.as_ptr(),
                c_env_ptrs.as_ptr(),
            );
            _exit(127);
        }
    }

    // Parent closes transferred fds and monitors child exit + client disconnect
    close_fds(&fds);
    let mut status: c_int = 0;
    let mut hup_sent = false;
    loop {
        let flags = if hup_sent { 0 } else { WNOHANG };
        let w = unsafe { waitpid(pid, &mut status, flags) };
        if w == pid {
            let exit_code = decode_wait_status(status);
            let _ = stream.write_all(&exit_code.to_le_bytes());
            return Ok(());
        } else if w < 0 {
            return Ok(());
        }

        let mut pfd = PollFd {
            fd: sock_fd,
            events: POLLIN,
            revents: 0,
        };
        let prc = unsafe { poll(&mut pfd, 1, 50) };
        if prc > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL | POLLIN)) != 0 {
            // Check whether peer closed the connection (tab closed / terminal killed)
            let mut probe = [0u8; 1];
            if stream.set_nonblocking(true).is_ok() {
                match stream.read(&mut probe) {
                    Ok(0) => {
                        if !hup_sent {
                            unsafe {
                                let _ = kill(-pid, SIGHUP);
                            }
                            hup_sent = true;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    _ => {
                        if !hup_sent {
                            unsafe {
                                let _ = kill(-pid, SIGHUP);
                            }
                            hup_sent = true;
                        }
                    }
                }
                let _ = stream.set_nonblocking(false);
            }
        }
    }
}

/// `execvp`-style lookup against the *host shell's* `PATH` (done before fork).
fn resolve_program(cmd: &str, path: Option<&str>) -> Option<String> {
    if cmd.contains('/') {
        return Some(cmd.to_string());
    }
    let path = path.unwrap_or("/usr/local/bin:/usr/bin:/bin");
    path.split(':').filter(|d| !d.is_empty()).find_map(|d| {
        let cand = Path::new(d).join(cmd);
        let meta = fs::metadata(&cand).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            .then(|| cand.display().to_string())
    })
}

fn close_fds(fds: &[RawFd; 3]) {
    let mut closed = Vec::new();
    for &fd in fds {
        if fd > 2 && !closed.contains(&fd) {
            unsafe {
                let _ = close(fd);
            }
            closed.push(fd);
        }
    }
}

fn decode_wait_status(status: c_int) -> i32 {
    if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_env_whitelists_terminal_vars_and_translates_sandbox_paths() {
        let root = std::env::temp_dir().join(format!("graft-hostd-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("usr/share/terminfo/x")).unwrap();
        fs::create_dir_all(root.join("usr/share/ghostty")).unwrap();

        let host_env = BTreeMap::from([
            ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ("HOME".into(), "/home/jihoo".into()),
        ]);
        let client_env = BTreeMap::from([
            ("TERM".into(), "xterm-ghostty".into()),
            ("COLORTERM".into(), "truecolor".into()),
            ("GHOSTTY_RESOURCES_DIR".into(), "/usr/share/ghostty".into()),
            ("GTK_PATH".into(), "/usr/lib/gtk-4.0".into()),
            ("LIBGL_DRIVERS_PATH".into(), "/usr/lib/dri".into()),
        ]);

        let merged =
            build_host_shell_env(&host_env, &client_env, Some(&root.display().to_string()));
        assert_eq!(
            merged.get("TERM").map(String::as_str),
            Some("xterm-ghostty")
        );
        assert_eq!(
            merged.get("COLORTERM").map(String::as_str),
            Some("truecolor")
        );
        assert_eq!(
            merged.get("GHOSTTY_RESOURCES_DIR").map(String::as_str),
            Some(format!("{}/usr/share/ghostty", root.display()).as_str())
        );
        assert!(merged
            .get("TERMINFO_DIRS")
            .unwrap()
            .starts_with(&format!("{}/usr/share/terminfo:", root.display())));
        assert!(
            !merged.contains_key("GTK_PATH"),
            "sandbox GUI env must never leak to host"
        );
        assert!(
            !merged.contains_key("LIBGL_DRIVERS_PATH"),
            "sandbox GL env must never leak to host"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
