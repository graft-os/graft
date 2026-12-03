//! Ergonomic `graft develop`: the composed FHS env runs in the sandbox, while the real host stays
//! reachable. The host root is mounted at [`HOST_ROOT_MOUNT`], the real `$HOME`/`$PWD` sit at their
//! host paths, and commands the env does not provide (an editor in `/usr/bin`, tools in
//! `~/.local/bin`, ...) fall through to a directory of wrappers that run them on the host, in a
//! nested user namespace rooted at the host's `/`.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use super::{find_host_binary, sh_quote, unshare_supports_map_user};

/// Where the host's root directory is mounted inside an ergonomic devshell.
pub const HOST_ROOT_MOUNT: &str = "/graft-host";

/// Name of the dispatcher every host-command wrapper links to.
const DISPATCHER: &str = ".graft-host-exec";

/// Rootfs top-level directories never replaced by a tmpfs to expose a real host path.
const RESERVED_TOP: &[&str] = &[
    "bin",
    "boot",
    "dev",
    "etc",
    "graft-envs",
    "graft-host",
    "graft-out",
    "graft-scripts",
    "graft-shims",
    "inputs",
    "lib",
    "lib32",
    "lib64",
    "nix",
    "out",
    "proc",
    "sbin",
    "sys",
    "usr",
    "var",
    "work",
];

/// How a host executable can be started from inside the rootfs: the host's dynamic loader and
/// library directories, all as paths under [`HOST_ROOT_MOUNT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLoader {
    pub loader: String,
    pub library_path: String,
}

impl HostLoader {
    /// Shell words that run the host executable `host_bin` (a host path) from inside the rootfs.
    pub fn command(&self, host_bin: &Path) -> String {
        format!(
            "{} --library-path {} {}",
            sh_quote(&self.loader),
            sh_quote(&self.library_path),
            sh_quote(&inside(host_bin))
        )
    }
}

/// `path` (a host path) as seen inside the sandbox, under [`HOST_ROOT_MOUNT`].
pub fn inside(path: &Path) -> String {
    format!("{}{}", HOST_ROOT_MOUNT, path.display())
}

/// The host's dynamic loader and library dirs, resolved to canonical host paths so symlinks such
/// as `/lib64 -> /usr/lib64` cannot resolve against the rootfs instead.
pub fn host_loader() -> Option<HostLoader> {
    let loader = [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/ld-musl-x86_64.so.1",
        "/lib/ld-musl-aarch64.so.1",
    ]
    .iter()
    .find_map(|p| fs::canonicalize(p).ok())?;
    let mut dirs: Vec<String> = Vec::new();
    for d in [
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
    ] {
        if let Ok(c) = fs::canonicalize(d) {
            let s = inside(&c);
            if c.is_dir() && !dirs.contains(&s) {
                dirs.push(s);
            }
        }
    }
    Some(HostLoader {
        loader: inside(&loader),
        library_path: dirs.join(":"),
    })
}

/// A host binary by name, canonicalized (so it is a real file under [`HOST_ROOT_MOUNT`]).
pub fn host_tool(name: &str) -> Option<PathBuf> {
    let p = find_host_binary(name);
    if !p.is_absolute() {
        return None;
    }
    fs::canonicalize(p).ok().filter(|c| c.is_file())
}

/// Real host paths an ergonomic unshare sandbox can show at their own path, and the empty rootfs
/// top-level directories (e.g. `home`) to cover with a tmpfs so they can be created.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealPathBinds {
    pub home: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub tmpfs_tops: Vec<String>,
}

impl RealPathBinds {
    /// Bind order: an enclosing path first, so the nested one is mounted inside it.
    pub fn ordered(&self) -> Vec<&Path> {
        let mut v: Vec<&Path> = self
            .home
            .iter()
            .chain(self.cwd.iter())
            .map(|p| p.as_path())
            .collect();
        v.sort_by_key(|p| p.components().count());
        v.dedup();
        v
    }
}

/// Decides which of `home` and `cwd` can appear at their real paths inside `rootfs`: absolute,
/// existing host directories whose top-level component is `tmp` (already a fresh tmpfs) or an
/// empty, unreserved rootfs directory (covered by a tmpfs), or which lie under the other one.
pub fn plan_real_path_binds(rootfs: &Path, home: Option<&Path>, cwd: &Path) -> RealPathBinds {
    let mut tops: BTreeSet<String> = BTreeSet::new();
    let mut ok = |p: &Path| -> bool {
        if !p.is_absolute()
            || p.components().any(|c| matches!(c, Component::ParentDir))
            || !p.is_dir()
        {
            return false;
        }
        let Some(Component::Normal(top)) = p.components().nth(1) else {
            return false;
        };
        let top = top.to_string_lossy().to_string();
        if p == Path::new("/").join(&top) {
            // The top-level dir itself: binding over a rootfs dir is fine only if it is empty.
            return top != "tmp" && rootfs_top_is_free(rootfs, &top);
        }
        if top == "tmp" {
            return true;
        }
        if rootfs_top_is_free(rootfs, &top) {
            tops.insert(top);
            return true;
        }
        false
    };
    let home = home.filter(|h| ok(h)).map(Path::to_path_buf);
    let cwd = Some(cwd)
        .filter(|c| home.as_deref().is_some_and(|h| c.starts_with(h)) || ok(c))
        .map(Path::to_path_buf);
    // A top-level dir bound directly (e.g. HOME=/srv) must not also get a tmpfs.
    for p in home.iter().chain(cwd.iter()) {
        if let Some(Component::Normal(top)) = p.components().nth(1) {
            if p.as_path() == Path::new("/").join(top) {
                tops.remove(&top.to_string_lossy().to_string());
            }
        }
    }
    RealPathBinds {
        home,
        cwd,
        tmpfs_tops: tops.into_iter().collect(),
    }
}

fn rootfs_top_is_free(rootfs: &Path, top: &str) -> bool {
    if RESERVED_TOP.contains(&top) {
        return false;
    }
    let dir = rootfs.join(top);
    match dir.symlink_metadata() {
        Ok(m) if m.is_dir() => fs::read_dir(&dir)
            .map(|mut rd| rd.next().is_none())
            .unwrap_or(false),
        _ => false,
    }
}

/// Shell (outer namespace, before entering) that mounts `binds` into `$ROOT` with `$MOUNT`.
pub fn real_path_binds_script(binds: &RealPathBinds) -> String {
    let mut s = String::new();
    for top in &binds.tmpfs_tops {
        s.push_str(&format!("\"$MOUNT\" -t tmpfs tmpfs \"$ROOT/{}\"\n", top));
    }
    for p in binds.ordered() {
        let q = sh_quote(&p.display().to_string());
        s.push_str(&format!(
            "mkdir -p \"$ROOT\"{q}\n\"$MOUNT\" --rbind {q} \"$ROOT\"{q}\n",
            q = q
        ));
    }
    s
}

/// The dispatcher script every host-command wrapper links to. It maps `/work` back to the host
/// working directory, restores the host `$PATH`, and enters the host root (`HOST_ROOT_MOUNT`) in
/// a nested user namespace with `unshare`, started through the host's loader.
pub fn dispatcher_script(loader: &HostLoader, unshare: &Path, map_flag: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # graft: run a host command that the devshell env does not provide.\n\
         n=${{0##*/}}\n\
         case \"$PWD\" in\n\
           /work|/work/*) wd=\"${{GRAFT_HOST_CWD:-/}}${{PWD#/work}}\" ;;\n\
           *) wd=\"$PWD\" ;;\n\
         esac\n\
         [ -d \"{root}$wd\" ] || wd=\"${{HOME:-/}}\"\n\
         if [ -n \"${{GRAFT_HOST_PATH+x}}\" ]; then PATH=$GRAFT_HOST_PATH; export PATH; fi\n\
         if [ -n \"${{GRAFT_HOST_LD_LIBRARY_PATH+x}}\" ]; then LD_LIBRARY_PATH=$GRAFT_HOST_LD_LIBRARY_PATH; export LD_LIBRARY_PATH; else unset LD_LIBRARY_PATH; fi\n\
         exec {unshare} --user {map_flag} --root={root} --wd=\"$wd\" -- \"$n\" \"$@\"\n",
        root = HOST_ROOT_MOUNT,
        unshare = loader.command(unshare),
        map_flag = map_flag,
    )
}

/// Executable names on the host `$PATH`, first occurrence wins, skipping hidden names. With
/// `cache`, each directory's listing is reused while its mtime is unchanged: checking every file
/// is slow on some filesystems (WSL's `/mnt/c` Windows directories on `$PATH`).
pub fn host_path_commands(host_path: &std::ffi::OsStr, cache: Option<&Path>) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for dir in std::env::split_paths(host_path) {
        if !dir.is_absolute() {
            continue;
        }
        for name in dir_commands(&dir, cache) {
            if seen.insert(name.clone()) {
                out.push(name);
            }
        }
    }
    out
}

/// Sorted executable names in `dir`, through the mtime-keyed cache when given.
fn dir_commands(dir: &Path, cache: Option<&Path>) -> Vec<String> {
    let Ok(meta) = fs::metadata(dir) else {
        return Vec::new();
    };
    let stamp = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| format!("{}.{:09}", d.as_secs(), d.subsec_nanos()));
    let cache_file = cache.zip(stamp.as_ref()).map(|(c, _)| {
        let key = hex::encode(Sha256::digest(dir.as_os_str().as_encoded_bytes()));
        c.join(&key[..24])
    });
    if let (Some(f), Some(st)) = (&cache_file, &stamp) {
        if let Ok(text) = fs::read_to_string(f) {
            let mut lines = text.lines();
            if lines.next() == Some(st.as_str()) {
                return lines.map(str::to_string).collect();
            }
        }
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            if name.starts_with('.') || name.contains(['/', '\n']) {
                return None;
            }
            let executable = fs::metadata(e.path())
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false);
            executable.then_some(name)
        })
        .collect();
    names.sort();
    if let (Some(f), Some(st)) = (&cache_file, &stamp) {
        if let Some(parent) = f.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = f.with_extension(format!("tmp{}", std::process::id()));
        let mut body = format!("{}\n", st);
        for n in &names {
            body.push_str(n);
            body.push('\n');
        }
        if fs::write(&tmp, body).is_ok() {
            let _ = fs::rename(&tmp, f);
        }
    }
    names
}

/// Materializes (once per distinct content) a directory of wrappers, one per host command,
/// under `store_root/host-bin/`, and returns its host path. `None` when the host lacks what the
/// wrappers need (`unshare` with `--map-user`, a known dynamic loader).
pub fn prepare_host_bin_dir(store_root: &Path, identity_mapped: bool) -> Option<PathBuf> {
    if !unshare_supports_map_user() {
        return None;
    }
    let loader = host_loader()?;
    let unshare = host_tool("unshare")?;
    let host_path = std::env::var_os("PATH")?;
    let map_flag = if identity_mapped {
        "--map-current-user"
    } else {
        "--map-root-user"
    };
    let script = dispatcher_script(&loader, &unshare, map_flag);
    let base = store_root.join("host-bin");
    let names = host_path_commands(&host_path, Some(&base.join(".scan")));

    let mut h = Sha256::new();
    h.update(script.as_bytes());
    for n in &names {
        h.update(b"\0");
        h.update(n.as_bytes());
    }
    let key = hex::encode(h.finalize());
    let dir = base.join(&key[..24]);
    if dir.join(DISPATCHER).is_file() {
        return Some(dir);
    }
    let tmp = base.join(format!(".tmp-{}-{}", &key[..12], std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).ok()?;
    let disp = tmp.join(DISPATCHER);
    fs::write(&disp, &script).ok()?;
    fs::set_permissions(&disp, fs::Permissions::from_mode(0o755)).ok()?;
    for n in &names {
        let _ = symlink(DISPATCHER, tmp.join(n));
    }
    if fs::rename(&tmp, &dir).is_err() {
        // Another process won the race; use its copy.
        let _ = fs::remove_dir_all(&tmp);
    }
    dir.join(DISPATCHER).is_file().then_some(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("graft-passthrough-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn real_path_binds_use_free_top_dirs_only() {
        let base = scratch("binds");
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("home")).unwrap();
        fs::create_dir_all(rootfs.join("opt/thing")).unwrap();
        let host = base.join("host");
        fs::create_dir_all(&host).unwrap();

        assert!(rootfs_top_is_free(&rootfs, "home"));
        assert!(
            !rootfs_top_is_free(&rootfs, "opt"),
            "non-empty top is not free"
        );
        assert!(
            !rootfs_top_is_free(&rootfs, "mnt"),
            "missing top is not free"
        );
        assert!(!rootfs_top_is_free(&rootfs, "usr"), "reserved");

        // A cwd under /tmp needs no extra tmpfs (it is a fresh tmpfs already).
        if base.starts_with("/tmp") {
            let plan = plan_real_path_binds(&rootfs, None, &host);
            assert_eq!(plan.cwd.as_deref(), Some(host.as_path()));
            assert!(plan.tmpfs_tops.is_empty());
        }
        // `/` itself, or an unmountable top (`/proc`), falls back to /work.
        assert_eq!(
            plan_real_path_binds(&rootfs, None, Path::new("/")).cwd,
            None
        );
        assert_eq!(
            plan_real_path_binds(&rootfs, None, Path::new("/proc/self")).cwd,
            None
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn binds_script_mounts_tops_then_outer_paths_first() {
        let binds = RealPathBinds {
            home: Some(PathBuf::from("/home/u")),
            cwd: Some(PathBuf::from("/home/u/proj")),
            tmpfs_tops: vec!["home".into()],
        };
        let s = real_path_binds_script(&binds);
        let tmpfs = s.find("tmpfs \"$ROOT/home\"").unwrap();
        let home = s.find("--rbind '/home/u' ").unwrap();
        let proj = s.find("--rbind '/home/u/proj' ").unwrap();
        assert!(tmpfs < home && home < proj, "{s}");
    }

    #[test]
    fn dispatcher_maps_work_and_restores_host_path() {
        let loader = HostLoader {
            loader: "/graft-host/usr/lib/ld.so".into(),
            library_path: "/graft-host/usr/lib".into(),
        };
        let s = dispatcher_script(&loader, Path::new("/usr/bin/unshare"), "--map-current-user");
        assert!(s.contains("'/graft-host/usr/lib/ld.so' --library-path '/graft-host/usr/lib' '/graft-host/usr/bin/unshare' --user --map-current-user --root=/graft-host"));
        assert!(s.contains("PATH=$GRAFT_HOST_PATH"));
        assert!(s.contains("${PWD#/work}"));
    }

    #[test]
    fn host_path_commands_first_wins_and_skips_non_executables() {
        let base = scratch("cmds");
        let a = base.join("a");
        let b = base.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        for (dir, name, mode) in [
            (&a, "tool", 0o755),
            (&b, "tool", 0o755),
            (&b, "data", 0o644),
            (&b, ".hidden", 0o755),
            (&b, "other", 0o755),
        ] {
            let p = dir.join(name);
            fs::write(&p, b"x").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
        let path = std::env::join_paths([&a, &b]).unwrap();
        assert_eq!(
            host_path_commands(&path, None),
            vec!["tool".to_string(), "other".to_string()]
        );

        // The cache serves the same listing, and a new file shows up once the dir changes.
        let cache = base.join("cache");
        assert_eq!(
            host_path_commands(&path, Some(&cache)),
            vec!["tool".to_string(), "other".to_string()]
        );
        assert_eq!(
            host_path_commands(&path, Some(&cache)),
            vec!["tool".to_string(), "other".to_string()]
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        let p = b.join("fresh");
        fs::write(&p, b"x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(host_path_commands(&path, Some(&cache)).contains(&"fresh".to_string()));
        let _ = fs::remove_dir_all(&base);
    }
}
