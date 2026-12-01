//! Package version comparison and dependency constraint matching.
//!
//! Each registry family orders versions with its own algorithm ([`Scheme`]):
//! - [`Scheme::Dpkg`]: the dpkg `verrevcmp` algorithm (epoch, upstream version, revision), also
//!   a good approximation for Arch (`pkgver-pkgrel`) and Alpine (`ver-rN`) versions.
//! - [`Scheme::Rpm`]: RPM `epoch:version-release` with `rpmvercmp` (Fedora, openSUSE).
//! - [`Scheme::Xbps`]: Void Linux `<version>_<revision>` using the XBPS/NetBSD dewey comparator.

use std::cmp::Ordering;

/// Version ordering / revision syntax of a registry family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scheme {
    /// `[epoch:]upstream[-revision]` compared with dpkg `verrevcmp`.
    #[default]
    Dpkg,
    /// `[epoch:]version[-release]` compared with `rpmvercmp`.
    Rpm,
    /// `[epoch:]version[_revision]` (XBPS), compared with XBPS/NetBSD dewey ordering.
    Xbps,
}

impl Scheme {
    /// The scheme a registry provider's versions use.
    pub fn for_provider(provider: &str) -> Self {
        match provider {
            "fedora" | "opensuse" => Scheme::Rpm,
            "void" => Scheme::Xbps,
            _ => Scheme::Dpkg,
        }
    }

    /// Compares two full version strings under this scheme.
    pub fn compare(self, a: &str, b: &str) -> Ordering {
        let (ea, ua, ra) = self.split(a);
        let (eb, ub, rb) = self.split(b);
        match self {
            Scheme::Rpm => ea
                .cmp(&eb)
                .then_with(|| rpmvercmp(ua, ub))
                .then_with(|| rpmvercmp(ra, rb)),
            Scheme::Dpkg => ea
                .cmp(&eb)
                .then_with(|| verrevcmp(ua, ub))
                .then_with(|| verrevcmp(ra, rb)),
            Scheme::Xbps => ea
                .cmp(&eb)
                .then_with(|| xbps_dewey_cmp(ua, ub))
                .then_with(|| cmp_decimal_str(ra, rb)),
        }
    }

    /// Splits `v` into `(epoch, version, revision)`.
    fn split(self, v: &str) -> (u64, &str, &str) {
        let v = v.trim();
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) => {
                (e.parse().unwrap_or(0), r)
            }
            _ => (0, v),
        };
        match self.revision_index(rest) {
            Some(idx) => (epoch, &rest[..idx], &rest[idx + 1..]),
            None => (epoch, rest, ""),
        }
    }

    /// Byte index of the separator between version and revision, if `v` carries a revision.
    fn revision_index(self, v: &str) -> Option<usize> {
        match self {
            Scheme::Dpkg | Scheme::Rpm => v.rfind('-'),
            Scheme::Xbps => v.rfind('_').filter(|&i| {
                let rev = &v[i + 1..];
                !rev.is_empty() && rev.chars().all(|c| c.is_ascii_digit())
            }),
        }
    }

    fn has_revision(self, v: &str) -> bool {
        let rest = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
        self.revision_index(rest).is_some()
    }

    /// Drops the revision from `v`, keeping a non-zero epoch.
    fn without_revision(self, v: &str) -> String {
        let (e, u, _) = self.split(v);
        if e > 0 {
            format!("{}:{}", e, u)
        } else {
            u.to_string()
        }
    }
}

/// Compares two version strings using dpkg semantics.
pub fn compare(a: &str, b: &str) -> Ordering {
    Scheme::Dpkg.compare(a, b)
}

/// `rpmvercmp` from rpm 4.x: alternating numeric / alphabetic segments, with `~` sorting
/// before everything (pre-releases) and `^` sorting after the end of a version (snapshots).
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    let sep = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    while i < a.len() || j < b.len() {
        while i < a.len() && sep(a[i]) {
            i += 1;
        }
        while j < b.len() && sep(b[j]) {
            j += 1;
        }
        let (ac, bc) = (a.get(i).copied(), b.get(j).copied());
        if ac == Some(b'~') || bc == Some(b'~') {
            if ac != Some(b'~') {
                return Ordering::Greater;
            }
            if bc != Some(b'~') {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if ac == Some(b'^') || bc == Some(b'^') {
            if ac.is_none() {
                return Ordering::Less;
            }
            if bc.is_none() {
                return Ordering::Greater;
            }
            if ac != Some(b'^') {
                return Ordering::Greater;
            }
            if bc != Some(b'^') {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if ac.is_none() || bc.is_none() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let class = |c: &u8| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let si = i;
        while i < a.len() && class(&a[i]) {
            i += 1;
        }
        let sj = j;
        while j < b.len() && class(&b[j]) {
            j += 1;
        }
        let (mut sa, mut sb) = (&a[si..i], &b[sj..j]);
        if sb.is_empty() {
            // Segment types differ: numeric beats alphabetic.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        if numeric {
            while sa.first() == Some(&b'0') {
                sa = &sa[1..];
            }
            while sb.first() == Some(&b'0') {
                sb = &sb[1..];
            }
            match sa.len().cmp(&sb.len()) {
                Ordering::Equal => {}
                other => return other,
            }
        }
        match sa.cmp(sb) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (i < a.len(), j < b.len()) {
        (false, false) => Ordering::Equal,
        (true, _) => Ordering::Greater,
        (false, true) => Ordering::Less,
    }
}

fn order(c: u8) -> i32 {
    if c.is_ascii_digit() {
        0
    } else if c.is_ascii_alphabetic() {
        c as i32
    } else if c == b'~' {
        -1
    } else if c == 0 {
        0
    } else {
        c as i32 + 256
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = if i < a.len() { order(a[i]) } else { 0 };
            let bc = if j < b.len() { order(b[j]) } else { 0 };
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// Token in an XBPS/NetBSD dewey version vector.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DeweyTok<'a> {
    /// Pre-release modifier: `~` (-4), `alpha` (-3), `beta` (-2), `pre`/`rc` (-1).
    Mod(i8),
    /// Non-negative arbitrary-precision decimal integer (represented as ASCII digit slice).
    Num(&'a str),
    /// Single alphabetic suffix byte (`1..=26`, preceded by an implicit `0` component).
    Small(u8),
}

fn cmp_decimal_str(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cmp_dewey_tok(a: &DeweyTok<'_>, b: &DeweyTok<'_>) -> Ordering {
    match (a, b) {
        (DeweyTok::Mod(x), DeweyTok::Mod(y)) => x.cmp(y),
        (DeweyTok::Mod(_), _) => Ordering::Less,
        (_, DeweyTok::Mod(_)) => Ordering::Greater,
        (DeweyTok::Num(x), DeweyTok::Num(y)) => cmp_decimal_str(x, y),
        (DeweyTok::Small(x), DeweyTok::Small(y)) => x.cmp(y),
        (DeweyTok::Num(x), DeweyTok::Small(y)) => {
            let mut buf = [0u8; 3];
            let ys = format_u8(*y, &mut buf);
            cmp_decimal_str(x, ys)
        }
        (DeweyTok::Small(x), DeweyTok::Num(y)) => {
            let mut buf = [0u8; 3];
            let xs = format_u8(*x, &mut buf);
            cmp_decimal_str(xs, y)
        }
    }
}

fn format_u8(v: u8, buf: &mut [u8; 3]) -> &str {
    if v >= 100 {
        buf[0] = b'0' + (v / 100);
        buf[1] = b'0' + ((v / 10) % 10);
        buf[2] = b'0' + (v % 10);
        std::str::from_utf8(&buf[..3]).unwrap_or("0")
    } else if v >= 10 {
        buf[0] = b'0' + (v / 10);
        buf[1] = b'0' + (v % 10);
        std::str::from_utf8(&buf[..2]).unwrap_or("0")
    } else {
        buf[0] = b'0' + v;
        std::str::from_utf8(&buf[..1]).unwrap_or("0")
    }
}

fn tokenize_dewey(s: &str) -> Vec<DeweyTok<'_>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            out.push(DeweyTok::Num(&s[start..i]));
            continue;
        }
        if b == b'~' {
            out.push(DeweyTok::Mod(-4));
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let rest = &bytes[i..];
            if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"alpha") {
                out.push(DeweyTok::Mod(-3));
                i += 5;
            } else if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(b"beta") {
                out.push(DeweyTok::Mod(-2));
                i += 4;
            } else if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"pre") {
                out.push(DeweyTok::Mod(-1));
                i += 3;
            } else if rest.len() >= 2 && rest[..2].eq_ignore_ascii_case(b"rc") {
                out.push(DeweyTok::Mod(-1));
                i += 2;
            } else if rest.len() >= 2 && rest[..2].eq_ignore_ascii_case(b"pl") {
                // `pl` (patchlevel) acts like a `.` separator in NetBSD/XBPS dewey.
                i += 2;
            } else {
                // Non-modifier ASCII letter: implicit `0` component followed by 1..=26, matching
                // `xbps/lib/vercmp.c` (`1.0 < 1.0a < 1.0b < 1.0.1`).
                out.push(DeweyTok::Small(0));
                out.push(DeweyTok::Small(b.to_ascii_lowercase() - b'a' + 1));
                i += 1;
            }
            continue;
        }
        // `.`, `_`, `-`, `+`, etc. act as component separators.
        i += 1;
    }
    out
}

/// XBPS/NetBSD dewey version comparator (`xbps_cmpver` / `dewey_cmp`).
fn xbps_dewey_cmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let ta = tokenize_dewey(a);
    let tb = tokenize_dewey(b);
    let zero = DeweyTok::Small(0);
    let len = ta.len().max(tb.len());
    for idx in 0..len {
        let xa = ta.get(idx).unwrap_or(&zero);
        let xb = tb.get(idx).unwrap_or(&zero);
        let ord = cmp_dewey_tok(xa, xb);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// A parsed dependency spec such as `libc6>=2.36`, `foo<<1.0` or plain `bar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    pub name: String,
    pub op: Option<String>,
    pub version: Option<String>,
    /// How candidate versions are ordered against `version`.
    pub scheme: Scheme,
}

impl Constraint {
    /// Parses a dependency spec using dpkg version semantics.
    pub fn parse(spec: &str) -> Self {
        Self::parse_with(spec, Scheme::Dpkg)
    }

    /// Parses a dependency spec whose versions follow `scheme`.
    pub fn parse_with(spec: &str, scheme: Scheme) -> Self {
        let spec = spec.trim().trim_start_matches('!');
        let idx = spec.find(['<', '>', '=', '~']);
        match idx {
            None => Constraint {
                name: spec.to_string(),
                op: None,
                version: None,
                scheme,
            },
            Some(i) => {
                let name = spec[..i].trim().to_string();
                let rest = &spec[i..];
                let op_len = rest
                    .chars()
                    .take_while(|c| matches!(c, '<' | '>' | '=' | '~'))
                    .count();
                let op = rest[..op_len].to_string();
                let ver = rest[op_len..].trim().to_string();
                Constraint {
                    name,
                    op: if ver.is_empty() { None } else { Some(op) },
                    version: if ver.is_empty() { None } else { Some(ver) },
                    scheme,
                }
            }
        }
    }

    /// Returns true if `candidate` satisfies this constraint (always true when unversioned).
    pub fn matches(&self, candidate: &str) -> bool {
        let (Some(op), Some(req)) = (&self.op, &self.version) else {
            return true;
        };
        let scheme = self.scheme;
        // A requirement without a revision (`foo=1.2`, pacman/apk/xbps style) matches any
        // revision of that version (`1.2-3` / `1.2_3`), while `foo=1.2-3` matches only that
        // revision. RPM goes further: a release-less requirement ignores the candidate's
        // release for every operator (`foo <= 1.2` is satisfied by `1.2-3`).
        let strip_rev = !scheme.has_revision(req)
            && (scheme == Scheme::Rpm || matches!(op.as_str(), "=" | "=="));
        let ord = if strip_rev {
            scheme.compare(&scheme.without_revision(candidate), req)
        } else {
            scheme.compare(candidate, req)
        };
        match op.as_str() {
            ">=" => ord != Ordering::Less,
            "<=" => ord != Ordering::Greater,
            ">" | ">>" => ord == Ordering::Greater,
            "<" | "<<" => ord == Ordering::Less,
            "=" | "==" => ord == Ordering::Equal,
            // Alpine fuzzy match: same version prefix
            "~" | "~=" => candidate.starts_with(req.as_str()) || ord == Ordering::Equal,
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpkg_version_ordering() {
        assert_eq!(compare("1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare("1.0", "1.1"), Ordering::Less);
        assert_eq!(compare("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(compare("1:0.1", "2.0"), Ordering::Greater);
        assert_eq!(compare("2.36-9+deb12u4", "2.36-9"), Ordering::Greater);
        assert_eq!(compare("2.41-6", "2.41-12"), Ordering::Less);
        assert_eq!(compare("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(compare("1.0+b1", "1.0"), Ordering::Greater);
        assert_eq!(compare("9.1.0-r0", "9.1.0-r2"), Ordering::Less);
        // dpkg never treats `_` as a revision separator.
        assert_eq!(compare("1.2_3", "1.2_10"), Ordering::Less);
    }

    #[test]
    fn test_rpm_version_ordering() {
        let c = |a, b| Scheme::Rpm.compare(a, b);
        assert_eq!(c("1.7.1-2.fc42", "1.7.1-10.fc42"), Ordering::Less);
        assert_eq!(c("1.0", "1.0"), Ordering::Equal);
        assert_eq!(c("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(c("1.0^20240101", "1.0"), Ordering::Greater);
        assert_eq!(c("1.0^20240101", "1.0.1"), Ordering::Less);
        assert_eq!(c("1.0a", "1.0.1"), Ordering::Less);
        assert_eq!(c("1.0.010", "1.0.9"), Ordering::Greater);
        assert_eq!(c("1.0_1", "1.0.1"), Ordering::Equal);
        assert_eq!(c("2:1.0-1", "1:9.9-1"), Ordering::Greater);
        assert_eq!(c("5.2-1.fc42", "5.2-1.fc42.1"), Ordering::Less);
    }

    #[test]
    fn test_xbps_version_ordering() {
        let c = |a, b| Scheme::Xbps.compare(a, b);
        assert_eq!(c("1.0_1", "1.0.1_1"), Ordering::Less);
        assert_eq!(c("1.7.1_2", "1.7.1_10"), Ordering::Less);
        assert_eq!(c("0_1", "0"), Ordering::Greater);
        // Real XBPS dewey pre-release and patchlevel semantics (where dpkg verrevcmp diverges!).
        assert_eq!(c("1.0alpha1_1", "1.0beta1_1"), Ordering::Less);
        assert_eq!(c("1.0beta1_1", "1.0pre1_1"), Ordering::Less);
        assert_eq!(c("1.0pre1_1", "1.0rc1_1"), Ordering::Equal);
        assert_eq!(c("1.0rc1_1", "1.0rc2_1"), Ordering::Less);
        assert_eq!(c("1.0rc1_1", "1.0_1"), Ordering::Less);
        assert_eq!(c("1.0pre1_1", "1.0_1"), Ordering::Less);
        assert_eq!(c("1.0_1", "1.0a_1"), Ordering::Less);
        assert_eq!(c("1.0a_1", "1.0b_1"), Ordering::Less);
        assert_eq!(c("1.0b_1", "1.0.1_1"), Ordering::Less);
        assert_eq!(c("1.0pl1_1", "1.0.1_1"), Ordering::Equal);
        assert_eq!(c("1.0.0_1", "1.0_1"), Ordering::Equal);
        assert_eq!(
            c("20261130123456789012_1", "20261130123456789013_1"),
            Ordering::Less
        );
        assert_eq!(Scheme::for_provider("void"), Scheme::Xbps);
        assert_eq!(Scheme::for_provider("fedora"), Scheme::Rpm);
        assert_eq!(Scheme::for_provider("arch"), Scheme::Dpkg);
    }

    #[test]
    fn test_constraint_parse_and_match() {
        let c = Constraint::parse("libc6>=2.36");
        assert_eq!(c.name, "libc6");
        assert!(c.matches("2.41-12"));
        assert!(!c.matches("2.31-13"));
        let c = Constraint::parse("foo<<1.0");
        assert!(c.matches("0.9"));
        assert!(!c.matches("1.0"));
        let c = Constraint::parse("systemd-libs=262.2");
        assert!(c.matches("262.2-1"));
        assert!(!c.matches("262.3-1"));
        let c = Constraint::parse_with("jq=1.7.1_1", Scheme::Xbps);
        assert!(c.matches("1.7.1_1"));
        assert!(!c.matches("1.7.1_2"));
        let c = Constraint::parse_with("jq=1.7.1", Scheme::Xbps);
        assert!(c.matches("1.7.1_2"));
        let c = Constraint::parse_with("awk>=0", Scheme::Xbps);
        assert!(c.matches("0_1"));
        // pacman pkgver may contain `_digits`: not a revision under dpkg/pacman rules.
        let c = Constraint::parse("foo=1.2_3");
        assert!(c.matches("1.2_3-1"));
        assert!(!c.matches("1.2_4-1"));
        // RPM ignores the candidate release when the requirement has none, for every operator.
        let c = Constraint::parse_with("bash<=5.2", Scheme::Rpm);
        assert!(c.matches("5.2-3.fc42"));
        let c = Constraint::parse_with("bash<5.2", Scheme::Rpm);
        assert!(!c.matches("5.2-3.fc42"));
        let c = Constraint::parse_with("bash>=5.2-4", Scheme::Rpm);
        assert!(!c.matches("5.2-3.fc42"));
        let c = Constraint::parse("bar");
        assert!(c.op.is_none());
        assert!(c.matches("anything"));
    }
}
