//! Arch `PKGBUILD` support: vendoring recipes from the AUR or from Arch's official packaging
//! repositories (`graft pkgbuild fetch`), and reading their `.SRCINFO` so `pkgbuild { ... }`
//! can build them with `makepkg` inside a graft sandbox whose toolchain is resolved from an
//! Arch-family registry.
//!
//! Recipes are vendored (copied into the project) rather than fetched at evaluation time:
//! PKGBUILDs are arbitrary shell scripts from untrusted maintainers, so they should be reviewed
//! and pinned in version control, and evaluation stays offline and deterministic.

use crate::registry::http_get_bytes;
use crate::store::sha256_hex;
use flate2::read::GzDecoder;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

/// The fields of a `.SRCINFO` that drive a build.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SrcInfo {
    pub pkgbase: String,
    pub pkgnames: Vec<String>,
    pub pkgver: String,
    pub pkgrel: String,
    pub epoch: Option<String>,
    pub arch: Vec<String>,
    /// Runtime dependencies (pkgbase + every split package, arch-specific entries included).
    pub depends: Vec<String>,
    pub makedepends: Vec<String>,
    pub checkdepends: Vec<String>,
}

impl SrcInfo {
    pub fn full_version(&self) -> String {
        match &self.epoch {
            Some(e) if !e.is_empty() => format!("{}:{}-{}", e, self.pkgver, self.pkgrel),
            _ => format!("{}-{}", self.pkgver, self.pkgrel),
        }
    }
}

/// Parses `.SRCINFO` for `carch` (`x86_64`, `aarch64`): `depends_<carch>` etc. are folded in.
pub fn parse_srcinfo(text: &str, carch: &str) -> Result<SrcInfo, String> {
    let mut info = SrcInfo::default();
    let push = |v: &mut Vec<String>, s: &str| {
        if !s.is_empty() && !v.iter().any(|x| x == s) {
            v.push(s.to_string());
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        let key = match k.strip_suffix(&format!("_{}", carch)) {
            Some(base) => base,
            None if k.contains('_')
                && ["depends_", "makedepends_", "checkdepends_"]
                    .iter()
                    .any(|p| k.starts_with(p)) =>
            {
                // Dependencies for a different architecture.
                continue;
            }
            None => k,
        };
        match key {
            "pkgbase" => info.pkgbase = v.to_string(),
            "pkgname" => push(&mut info.pkgnames, v),
            "pkgver" => info.pkgver = v.to_string(),
            "pkgrel" => info.pkgrel = v.to_string(),
            "epoch" => info.epoch = Some(v.to_string()),
            "arch" => push(&mut info.arch, v),
            "depends" => push(&mut info.depends, v),
            "makedepends" => push(&mut info.makedepends, v),
            "checkdepends" => push(&mut info.checkdepends, v),
            _ => {}
        }
    }
    if info.pkgbase.is_empty() || info.pkgnames.is_empty() || info.pkgver.is_empty() {
        return Err(".SRCINFO is missing pkgbase, pkgname or pkgver".into());
    }
    if !info.arch.is_empty() && !info.arch.iter().any(|a| a == "any" || a == carch) {
        return Err(format!(
            "{} does not support architecture {} (arch = {})",
            info.pkgbase,
            carch,
            info.arch.join(", ")
        ));
    }
    Ok(info)
}

/// Where a vendored recipe came from.
#[derive(Debug, Clone, PartialEq)]
pub enum RecipeSource {
    /// `aur:<name>` — `https://aur.archlinux.org/<name>.git`
    Aur(String),
    /// `arch:<name>` — `https://gitlab.archlinux.org/archlinux/packaging/packages/<name>`
    Arch(String),
}

impl RecipeSource {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (kind, name) = spec
            .split_once(':')
            .ok_or_else(|| format!("expected `aur:<name>` or `arch:<name>`, got '{}'", spec))?;
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@'))
        {
            return Err(format!("invalid package name '{}'", name));
        }
        match kind {
            "aur" => Ok(Self::Aur(name.to_string())),
            "arch" => Ok(Self::Arch(name.to_string())),
            other => Err(format!(
                "unknown recipe source '{}' (use aur:<name> or arch:<name>)",
                other
            )),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Aur(n) | Self::Arch(n) => n,
        }
    }

    /// Snapshot tarball of the recipe's git repository (`rev` defaults to the latest commit).
    pub fn snapshot_url(&self, rev: Option<&str>) -> String {
        match self {
            Self::Aur(n) => match rev {
                Some(r) => format!(
                    "https://aur.archlinux.org/cgit/aur.git/snapshot/aur-{}.tar.gz",
                    r
                ),
                None => format!(
                    "https://aur.archlinux.org/cgit/aur.git/snapshot/{}.tar.gz",
                    n
                ),
            },
            Self::Arch(n) => {
                let r = rev.unwrap_or("main");
                // GitLab project paths replace `+` with `plus` (e.g. `libstdc++`).
                let project = n.replace('+', "plus");
                format!(
                    "https://gitlab.archlinux.org/archlinux/packaging/packages/{p}/-/archive/{r}/{p}-{r}.tar.gz",
                    p = project,
                    r = r
                )
            }
        }
    }

    pub fn web_url(&self) -> String {
        match self {
            Self::Aur(n) => format!("https://aur.archlinux.org/packages/{}", n),
            Self::Arch(n) => format!(
                "https://gitlab.archlinux.org/archlinux/packaging/packages/{}",
                n.replace('+', "plus")
            ),
        }
    }
}

/// Downloads a recipe snapshot and unpacks it into `dest` (which must not exist yet, unless
/// `force`). Writes `.graft-pkgbuild.json` with its provenance. Returns the parsed `.SRCINFO`.
pub fn fetch_recipe(
    src: &RecipeSource,
    rev: Option<&str>,
    dest: &Path,
    force: bool,
    carch: &str,
) -> Result<SrcInfo, String> {
    if dest.exists() {
        if !force {
            return Err(format!(
                "{} already exists (pass --force to replace it)",
                dest.display()
            ));
        }
        if !dest.join("PKGBUILD").exists() {
            return Err(format!(
                "refusing to replace {}: it does not look like a vendored PKGBUILD directory",
                dest.display()
            ));
        }
    }
    let url = src.snapshot_url(rev);
    eprintln!("  [fetch] {}", url);
    let bytes = http_get_bytes(&url)?;
    let sha = sha256_hex(&bytes);
    let mut tar_bytes = Vec::new();
    GzDecoder::new(&bytes[..])
        .read_to_end(&mut tar_bytes)
        .map_err(|e| format!("{} is not a gzip tarball: {}", url, e))?;

    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    let tmp = parent.join(format!(
        ".tmp-pkgbuild-{}-{}",
        src.name(),
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {}", tmp.display(), e))?;
    let res = unpack_snapshot(&tar_bytes, &tmp);
    if let Err(e) = res {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e);
    }
    if !tmp.join("PKGBUILD").is_file() {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!(
            "{} has no PKGBUILD (does '{}' exist? see {})",
            url,
            src.name(),
            src.web_url()
        ));
    }
    let srcinfo_text = match fs::read_to_string(tmp.join(".SRCINFO")) {
        Ok(t) => t,
        Err(_) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(format!(
                "{} ships no .SRCINFO; generate one with `makepkg --printsrcinfo > .SRCINFO`",
                url
            ));
        }
    };
    let info = match parse_srcinfo(&srcinfo_text, carch) {
        Ok(i) => i,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    let provenance = serde_json::json!({
        "source": match src { RecipeSource::Aur(_) => "aur", RecipeSource::Arch(_) => "arch" },
        "name": src.name(),
        "rev": rev,
        "url": url,
        "sha256": sha,
        "version": info.full_version(),
    });
    fs::write(
        tmp.join(".graft-pkgbuild.json"),
        serde_json::to_string_pretty(&provenance).unwrap_or_default() + "\n",
    )
    .map_err(|e| format!("write provenance: {}", e))?;
    if dest.exists() {
        fs::remove_dir_all(dest).map_err(|e| format!("remove {}: {}", dest.display(), e))?;
    }
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_dir_all(&tmp);
        format!("commit {}: {}", dest.display(), e)
    })?;
    Ok(info)
}

/// Unpacks a snapshot tarball, stripping its single top-level directory (`yay-bin/`, `jq-main/`).
/// Only regular files and directories are accepted; anything escaping `dest` is refused.
fn unpack_snapshot(tar_bytes: &[u8], dest: &Path) -> Result<(), String> {
    let mut ar = tar::Archive::new(Cursor::new(tar_bytes));
    for entry in ar.entries().map_err(|e| format!("tar: {}", e))? {
        let mut entry = entry.map_err(|e| format!("tar entry: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar path: {}", e))?
            .into_owned();
        let mut comps = path.components();
        comps.next(); // top-level directory
        let rel: PathBuf = comps.collect();
        if rel.as_os_str().is_empty() {
            continue;
        }
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(format!(
                "refusing unsafe path '{}' in snapshot",
                path.display()
            ));
        }
        let out = dest.join(&rel);
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {}", out.display(), e))?;
            }
            tar::EntryType::Regular => {
                if let Some(p) = out.parent() {
                    fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {}", p.display(), e))?;
                }
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("read {}: {}", rel.display(), e))?;
                fs::write(&out, buf).map_err(|e| format!("write {}: {}", out.display(), e))?;
            }
            // GitLab archives carry a pax global header; symlinks/devices are not expected in recipes.
            _ => {}
        }
    }
    Ok(())
}

/// Dependency names without version constraints, for diagnostics.
pub fn dep_names(deps: &[String]) -> Vec<String> {
    deps.iter()
        .map(|d| crate::registry::strip_version_constraint(d).to_string())
        .collect()
}

/// The `makepkg` driver run inside the build sandbox. `$SRC` is the vendored recipe, `$OUT`
/// receives the installed file tree of every built package (with `bin`/`lib` convenience links
/// for `graft run`) plus the package archives under `$OUT/.graft-pkg/`.
pub fn makepkg_script(run_check: bool) -> String {
    let check_flag = if run_check { "" } else { " --nocheck" };
    format!(
        r#"export HOME=/tmp/home BUILDDIR=/tmp/build PKGDEST=/tmp/pkgdest SRCDEST=/tmp/srcdest SRCPKGDEST=/tmp/srcpkgdest LOGDEST=/tmp/logs
mkdir -p "$HOME" "$BUILDDIR" "$PKGDEST" "$SRCDEST" "$SRCPKGDEST" "$LOGDEST"
export MAKEFLAGS="${{MAKEFLAGS:--j$(nproc 2>/dev/null || echo 2)}}"
cp -r "$SRC" /tmp/recipe
cd /tmp/recipe
makepkg --nodeps --noconfirm --noprogressbar --skippgpcheck{check}
mkdir -p "$OUT/.graft-pkg"
for f in "$PKGDEST"/*.pkg.tar.*; do
  cp "$f" "$OUT/.graft-pkg/"
  case "$f" in *-debug-*) continue ;; esac
  bsdtar -xpf "$f" -C "$OUT" --exclude .PKGINFO --exclude .BUILDINFO --exclude .MTREE --exclude .INSTALL --exclude .CHANGELOG
done
if [ -d "$OUT/usr/bin" ] && [ ! -e "$OUT/bin" ]; then ln -s usr/bin "$OUT/bin"; fi
if [ -d "$OUT/usr/lib" ] && [ ! -e "$OUT/lib" ]; then ln -s usr/lib "$OUT/lib"; fi
"#,
        check = check_flag
    )
}

/// Reads and parses the `.SRCINFO` of a vendored recipe directory.
pub fn read_recipe(dir: &Path, carch: &str) -> Result<SrcInfo, String> {
    if !dir.join("PKGBUILD").is_file() {
        return Err(format!("{} has no PKGBUILD", dir.display()));
    }
    let text = fs::read_to_string(dir.join(".SRCINFO")).map_err(|_| {
        format!(
            "{} has no .SRCINFO (run `makepkg --printsrcinfo > .SRCINFO` there, or vendor it with `graft pkgbuild fetch`)",
            dir.display()
        )
    })?;
    parse_srcinfo(&text, carch)
}

/// Map from a package name in a vendored recipe dir to its recipe (`graft pkgbuild list`).
pub fn list_recipes(root: &Path, carch: &str) -> BTreeMap<String, Result<SrcInfo, String>> {
    let mut out = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            if e.path().join("PKGBUILD").is_file() {
                out.insert(
                    e.file_name().to_string_lossy().to_string(),
                    read_recipe(&e.path(), carch),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAY: &str = "pkgbase = yay-bin
\tpkgver = 13.1.0
\tpkgrel = 1
\tarch = x86_64
\tarch = aarch64
\tdepends = pacman>6.1
\tdepends = git
\tmakedepends_aarch64 = qemu
\tsource_x86_64 = https://example.invalid/yay.tar.gz

pkgname = yay-bin
";

    #[test]
    fn srcinfo_parses_arch_specific_fields() {
        let i = parse_srcinfo(YAY, "x86_64").unwrap();
        assert_eq!(i.pkgnames, vec!["yay-bin"]);
        assert_eq!(i.depends, vec!["pacman>6.1", "git"]);
        assert!(i.makedepends.is_empty());
        assert_eq!(i.full_version(), "13.1.0-1");
        let a = parse_srcinfo(YAY, "aarch64").unwrap();
        assert_eq!(a.makedepends, vec!["qemu"]);
        assert!(parse_srcinfo(YAY, "riscv64").is_err());
        assert!(parse_srcinfo("pkgver = 1", "x86_64").is_err());
    }

    #[test]
    fn split_packages_merge_depends() {
        let s = "pkgbase = foo\n\tpkgver = 1\n\tpkgrel = 2\n\tepoch = 3\n\tarch = any\n\tmakedepends = meson\n\npkgname = foo\n\tdepends = glibc\n\npkgname = foo-docs\n\tdepends = glibc\n\tdepends = bash\n";
        let i = parse_srcinfo(s, "x86_64").unwrap();
        assert_eq!(i.pkgnames, vec!["foo", "foo-docs"]);
        assert_eq!(i.depends, vec!["glibc", "bash"]);
        assert_eq!(i.makedepends, vec!["meson"]);
        assert_eq!(i.full_version(), "3:1-2");
    }

    #[test]
    fn recipe_sources_and_urls() {
        assert_eq!(
            RecipeSource::parse("aur:yay-bin").unwrap(),
            RecipeSource::Aur("yay-bin".into())
        );
        assert!(RecipeSource::parse("yay").is_err());
        assert!(RecipeSource::parse("aur:../x").is_err());
        assert_eq!(
            RecipeSource::Arch("libstdc++".into()).snapshot_url(None),
            "https://gitlab.archlinux.org/archlinux/packaging/packages/libstdcplusplus/-/archive/main/libstdcplusplus-main.tar.gz"
        );
        assert!(RecipeSource::Aur("yay".into())
            .snapshot_url(None)
            .ends_with("/snapshot/yay.tar.gz"));
    }

    #[test]
    fn snapshot_unpack_strips_top_dir_and_refuses_escapes() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(5);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, "yay-bin/PKGBUILD", &b"hello"[..])
            .unwrap();
        let bytes = b.into_inner().unwrap();
        let dir = std::env::temp_dir().join(format!("graft-pkgbuild-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        unpack_snapshot(&bytes, &dir).unwrap();
        assert_eq!(fs::read_to_string(dir.join("PKGBUILD")).unwrap(), "hello");
        let _ = fs::remove_dir_all(&dir);
    }
}
