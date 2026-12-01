use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
fn hostd_transfers_fds_translates_env_and_propagates_exit_code() {
    let exe = env!("CARGO_BIN_EXE_graft-exec");
    let base = std::env::temp_dir().join(format!("graft-hostd-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let sandbox_root = base.join("sandbox-rootfs");
    fs::create_dir_all(sandbox_root.join("usr/share/terminfo/x")).unwrap();
    fs::create_dir_all(sandbox_root.join("usr/share/ghostty")).unwrap();
    let sock = base.join("hostd.sock");

    let mut daemon_cmd = Command::new(exe);
    daemon_cmd
        .args(["--hostd", "--socket", sock.to_str().unwrap()])
        .env_remove("GTK_PATH")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // Simulate a daemon started under nohup/autostart with SIGHUP ignored; host shells spawned by
    // hostd must still reset SIGHUP to SIG_DFL so client disconnect tears them down.
    {
        use std::os::unix::process::CommandExt;
        extern "C" {
            fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
        }
        unsafe {
            daemon_cmd.pre_exec(|| {
                signal(1, 1); // SIGHUP -> SIG_IGN
                Ok(())
            });
        }
    }
    let mut daemon = daemon_cmd.spawn().expect("spawn graft-exec --hostd");

    // Wait for socket to appear
    for _ in 0..40 {
        if sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(sock.exists(), "hostd socket did not appear");

    // 1. Run a host command via `--host`, verifying env translation, whitelist, and exit code 42
    let out = Command::new(exe)
        .args([
            "--host",
            "--socket",
            sock.to_str().unwrap(),
            "--sandbox-root",
            sandbox_root.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "printf 'TERM=%s\\nTI=%s\\nGR=%s\\nGTK=%s\\n' \"$TERM\" \"$TERMINFO_DIRS\" \"$GHOSTTY_RESOURCES_DIR\" \"${GTK_PATH:-unset}\"; exit 42",
        ])
        .env("TERM", "xterm-ghostty")
        .env("GHOSTTY_RESOURCES_DIR", "/usr/share/ghostty")
        .env("GTK_PATH", "/usr/lib/gtk-4.0")
        .output()
        .expect("run graft-exec --host");

    assert_eq!(
        out.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("TERM=xterm-ghostty\n"), "{}", stdout);
    assert!(
        stdout.contains(&format!(
            "TI={}/usr/share/terminfo:",
            sandbox_root.display()
        )),
        "{}",
        stdout
    );
    assert!(
        stdout.contains(&format!(
            "GR={}/usr/share/ghostty\n",
            sandbox_root.display()
        )),
        "{}",
        stdout
    );
    assert!(
        stdout.contains("GTK=unset\n"),
        "GTK_PATH must not leak to host shell: {}",
        stdout
    );

    // 2. Verify client disconnect triggers SIGHUP to child process group
    let marker = base.join("hup.marker");
    let mut client = Command::new(exe)
        .args([
            "--host",
            "--socket",
            sock.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "trap 'echo HUP > {}; exit 0' HUP; echo READY; while true; do sleep 1; done",
                marker.display()
            ),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn long-running host client");

    // Wait until the child shell has installed its trap and emitted READY.
    {
        use std::io::{BufRead, BufReader};
        let stdout = client.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        assert!(
            line.contains("READY"),
            "host child did not signal READY (got {:?})",
            line
        );
    }
    let _ = client.kill();
    let _ = client.wait();

    let mut saw_hup = false;
    for _ in 0..30 {
        if marker.exists() {
            saw_hup = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw_hup,
        "closing host client must send SIGHUP to host shell process group"
    );

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = fs::remove_dir_all(&base);
}

mod pty {
    use std::ffi::{c_char, c_int, c_ulong};
    extern "C" {
        pub fn posix_openpt(flags: c_int) -> c_int;
        pub fn grantpt(fd: c_int) -> c_int;
        pub fn unlockpt(fd: c_int) -> c_int;
        pub fn ptsname_r(fd: c_int, buf: *mut c_char, len: usize) -> c_int;
        pub fn setsid() -> c_int;
        pub fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    }
    pub const O_RDWR: c_int = 2;
    pub const O_NOCTTY: c_int = 0o400;
    pub const TIOCSCTTY: c_ulong = 0x540E;
}

/// Like a terminal emulator: the `--host` client is the session leader of a fresh pty. The host
/// shell must end up with that pty as *its* controlling terminal (job control, `/dev/tty` for
/// `sudo` prompts), which requires the client to hand the ctty over.
#[test]
fn host_shell_gets_the_pty_as_controlling_terminal() {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    let exe = env!("CARGO_BIN_EXE_graft-exec");
    let base = std::env::temp_dir().join(format!("graft-hostd-pty-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let sock = base.join("hostd.sock");
    let mut daemon = Command::new(exe)
        .args(["--hostd", "--socket", sock.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..40 {
        if sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let (master, slave_path) = unsafe {
        let m = pty::posix_openpt(pty::O_RDWR | pty::O_NOCTTY);
        assert!(m >= 0, "posix_openpt");
        assert_eq!(pty::grantpt(m), 0);
        assert_eq!(pty::unlockpt(m), 0);
        let mut buf = [0 as std::ffi::c_char; 128];
        assert_eq!(pty::ptsname_r(m, buf.as_mut_ptr(), buf.len()), 0);
        let name = std::ffi::CStr::from_ptr(buf.as_ptr())
            .to_string_lossy()
            .to_string();
        (fs::File::from_raw_fd(m), name)
    };
    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&slave_path)
        .unwrap();

    let mut cmd = Command::new(exe);
    cmd.args([
        "--host",
        "--socket",
        sock.to_str().unwrap(),
        "--",
        "/bin/sh",
        "-c",
        "if (exec 3</dev/tty) 2>/dev/null; then echo CTTY_OK; else echo CTTY_MISSING; fi; exit 7",
    ])
    .stdin(slave.try_clone().unwrap())
    .stdout(slave.try_clone().unwrap())
    .stderr(slave.try_clone().unwrap());
    unsafe {
        cmd.pre_exec(|| {
            pty::setsid();
            pty::ioctl(0, pty::TIOCSCTTY, 0);
            Ok(())
        });
    }
    let mut client = cmd.spawn().unwrap();
    drop(slave);

    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut master = master;
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = master.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&out).contains("CTTY_") {
                break;
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&out).to_string());
    });
    let output = rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| "<timeout>".into());
    let mut status = None;
    for _ in 0..200 {
        if let Some(s) = client.try_wait().unwrap() {
            status = Some(s);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if status.is_none() {
        let _ = client.kill();
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = fs::remove_dir_all(&base);

    assert!(
        output.contains("CTTY_OK"),
        "host shell has no controlling tty: {:?}",
        output
    );
    assert_eq!(status.and_then(|s| s.code()), Some(7));
}
