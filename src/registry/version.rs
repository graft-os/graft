//! Package version comparison and dependency constraint matching.
//!
//! Implements the dpkg `verrevcmp` algorithm (epoch, upstream version, revision), which is
//! also a good approximation for Arch (`pkgver-pkgrel`) and Alpine (`ver-rN`) versions.

use std::cmp::Ordering;

/// Compares two version strings using dpkg semantics.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_version(a);
    let (eb, ub, rb) = split_version(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua, ub))
        .then_with(|| verrevcmp(ra, rb))
}

fn split_version(v: &str) -> (u64, &str, &str) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()) => {
            (e.parse().unwrap_or(0), r)
        }
        _ => (0, v),
    };
    match rest.rfind('-') {
        Some(idx) => (epoch, &rest[..idx], &rest[idx + 1..]),
        None => {
            // Void Linux XBPS revision separator (`<version>_<rev>`, e.g. `1.7.1_1`).
            if let Some(idx) = rest.rfind('_') {
                let rev = &rest[idx + 1..];
                if !rev.is_empty() && rev.chars().all(|c| c.is_ascii_digit()) {
                    return (epoch, &rest[..idx], rev);
                }
            }
            (epoch, rest, "")
        }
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

/// A parsed dependency spec such as `libc6>=2.36`, `foo<<1.0` or plain `bar`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    pub name: String,
    pub op: Option<String>,
    pub version: Option<String>,
}

impl Constraint {
    pub fn parse(spec: &str) -> Self {
        let spec = spec.trim().trim_start_matches('!');
        let idx = spec.find(['<', '>', '=', '~']);
        match idx {
            None => Constraint {
                name: spec.to_string(),
                op: None,
                version: None,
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
                }
            }
        }
    }

    /// Returns true if `candidate` satisfies this constraint (always true when unversioned).
    pub fn matches(&self, candidate: &str) -> bool {
        let (Some(op), Some(req)) = (&self.op, &self.version) else {
            return true;
        };
        // A requirement without a revision (`foo=1.2`, pacman/apk/rpm/xbps style) matches any
        // revision of that version (`1.2-3` or `1.2_3`), while `foo=1.2-3` / `foo=1.2_3` matches
        // that exact revision.
        let req_has_rev = req.contains('-')
            || req
                .rfind('_')
                .map(|i| {
                    let r = &req[i + 1..];
                    !r.is_empty() && r.chars().all(|c| c.is_ascii_digit())
                })
                .unwrap_or(false);
        let ord = if !req_has_rev && matches!(op.as_str(), "=" | "==") {
            let (e, u, _) = split_version(candidate);
            let cand_no_rev = if e > 0 {
                format!("{}:{}", e, u)
            } else {
                u.to_string()
            };
            compare(&cand_no_rev, req)
        } else {
            compare(candidate, req)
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
        // RPM EVR & Void XBPS `<ver>_<rev>` ordering
        assert_eq!(compare("1.7.1-2.fc42", "1.7.1-10.fc42"), Ordering::Less);
        assert_eq!(compare("1.0_1", "1.0.1_1"), Ordering::Less);
        assert_eq!(compare("1.7.1_2", "1.7.1_10"), Ordering::Less);
        assert_eq!(compare("0_1", "0"), Ordering::Greater);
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
        let c = Constraint::parse("jq=1.7.1_1");
        assert!(c.matches("1.7.1_1"));
        assert!(!c.matches("1.7.1_2"));
        let c = Constraint::parse("awk>=0");
        assert!(c.matches("0_1"));
        let c = Constraint::parse("bar");
        assert!(c.op.is_none());
        assert!(c.matches("anything"));
    }
}
