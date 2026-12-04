//! `graft audit`: report known vulnerabilities in resolved or locked environments.
//!
//! Because graft installs the distributions' own binaries unmodified, each package can be
//! matched exactly against its distribution's security data:
//!
//! * Debian, Ubuntu, Alpine, openSUSE — [OSV](https://osv.dev) (`Debian:13`, `Ubuntu:24.04:LTS`,
//!   `Alpine:v3.21`, `openSUSE:Tumbleweed`), queried by *source* package and version. Vulnerability
//!   details are cached under `<store>/indices/osv/` and refreshed when OSV reports a newer
//!   `modified` time.
//! * Arch Linux, CachyOS — the Arch security tracker (`security.archlinux.org/issues/all.json`).
//! * Fedora — official RPM-MD `updateinfo.xml` security advisories from Fedora's `updates`
//!   repository (verified against `repomd.xml` digests).
//! * Void Linux, Nix — no machine-readable per-package advisory feed exists; reported as skipped.
//!
//! Severity prefers the distribution's own rating (Debian urgency, Ubuntu priority, Arch
//! severity) and falls back to the CVSS v3 base score computed from the advisory's vector.

use crate::registry::{cache_is_fresh, http_get_bytes, is_offline, version};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

const OSV_API: &str = "https://api.osv.dev/v1";
const ARCH_TRACKER: &str = "https://security.archlinux.org/issues/all.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unknown" | "not yet assigned" | "untriaged" => Some(Self::Unknown),
            "negligible" | "unimportant" | "none" => Some(Self::Negligible),
            "low" => Some(Self::Low),
            "medium" | "moderate" => Some(Self::Medium),
            "high" | "important" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Negligible => "negligible",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn from_score(score: f64) -> Self {
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::Negligible
        }
    }
}

/// One installed package to check.
#[derive(Debug, Clone)]
pub struct AuditPackage {
    /// Environment label (`primary`, `tool-0-jq`, ...).
    pub env: String,
    pub provider: String,
    pub release: String,
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub source_version: Option<String>,
}

impl AuditPackage {
    fn source_name(&self) -> &str {
        self.source.as_deref().unwrap_or(&self.name)
    }

    fn source_ver(&self) -> &str {
        self.source_version.as_deref().unwrap_or(&self.version)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    /// CVE identifiers of the advisory.
    pub aliases: Vec<String>,
    pub severity: Severity,
    pub cvss_score: Option<f64>,
    /// Source package the advisory is about.
    pub package: String,
    pub installed_version: String,
    /// First version that fixes it in this distribution release, if any.
    pub fixed_version: Option<String>,
    /// Binary packages from that source present in the audited environments.
    pub binaries: Vec<String>,
    pub envs: Vec<String>,
    pub domain: String,
    pub summary: String,
    pub url: String,
}

#[derive(Debug, Default, Serialize)]
pub struct AuditReport {
    pub findings: Vec<Finding>,
    pub packages_checked: usize,
    /// Domains whose packages could not be audited, with the reason.
    pub skipped: Vec<(String, String)>,
}

/// OSV ecosystem name for a Debian-family/Alpine domain release.
pub fn osv_ecosystem(provider: &str, release: &str) -> Result<String, String> {
    let rel = release.split('@').next().unwrap_or(release);
    match provider {
        "debian" => {
            let n = match rel {
                "bullseye" | "11" => "11",
                "bookworm" | "12" => "12",
                "trixie" | "13" => "13",
                "forky" | "14" => "14",
                other => {
                    return Err(format!(
                        "no OSV feed for Debian release '{}' (stable releases only)",
                        other
                    ))
                }
            };
            Ok(format!("Debian:{}", n))
        }
        "ubuntu" => {
            let v = match rel {
                "focal" => "20.04:LTS",
                "jammy" => "22.04:LTS",
                "noble" => "24.04:LTS",
                "oracular" => "24.10",
                "plucky" => "25.04",
                "questing" => "25.10",
                "resolute" => "26.04:LTS",
                other => {
                    return Err(format!(
                        "no OSV feed mapping for Ubuntu release '{}'",
                        other
                    ))
                }
            };
            Ok(format!("Ubuntu:{}", v))
        }
        "alpine" => {
            if rel == "edge" {
                return Err("no OSV feed for Alpine edge".into());
            }
            Ok(format!("Alpine:v{}", rel.trim_start_matches('v')))
        }
        "opensuse" => {
            let lower = rel.to_ascii_lowercase();
            if lower == "tumbleweed" || lower == "latest" {
                Ok("openSUSE:Tumbleweed".into())
            } else if lower == "slowroll" {
                Ok("openSUSE:Slowroll".into())
            } else {
                let ver = lower
                    .strip_prefix("leap-")
                    .or_else(|| lower.strip_prefix("leap:"))
                    .unwrap_or(&lower);
                if ver
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    Ok(format!("openSUSE:Leap {}", ver))
                } else {
                    Err(format!(
                        "no OSV feed mapping for openSUSE release '{}'",
                        rel
                    ))
                }
            }
        }
        other => Err(format!("no OSV ecosystem for provider '{}'", other)),
    }
}

fn post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    if is_offline() {
        return Err(format!(
            "offline mode (GRAFT_OFFLINE=1): refused network request to {}",
            url
        ));
    }
    let agent = crate::registry::http_agent();
    let mut last = String::new();
    for attempt in 0..3u64 {
        match agent
            .post(url)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
        {
            Ok(resp) => {
                let mut buf = Vec::new();
                resp.into_reader()
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("error reading {}: {}", url, e))?;
                return serde_json::from_slice(&buf)
                    .map_err(|e| format!("invalid JSON from {}: {}", url, e));
            }
            Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) && code != 429 => {
                return Err(format!("HTTP {} from {}", code, url));
            }
            Err(e) => last = format!("HTTP error from {}: {}", url, e),
        }
        std::thread::sleep(Duration::from_millis(500 << attempt));
    }
    Err(last)
}

/// Fetches an OSV vulnerability record, reusing the cached copy while its `modified` matches.
fn osv_vuln(id: &str, modified: &str, cache_dir: &Path) -> Result<serde_json::Value, String> {
    if id.contains(['/', '\\', '?', '#']) || id.is_empty() {
        return Err(format!("invalid OSV id '{}'", id));
    }
    let file = cache_dir
        .join("indices")
        .join("osv")
        .join(format!("{}.json", id));
    if let Ok(text) = fs::read_to_string(&file) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            let fresh = modified.is_empty() || v["modified"].as_str() == Some(modified);
            if fresh || is_offline() {
                return Ok(v);
            }
        }
    }
    let url = format!("{}/vulns/{}", OSV_API, id);
    let bytes = http_get_bytes(&url)?;
    let v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from {}: {}", url, e))?;
    if let Some(p) = file.parent() {
        let _ = fs::create_dir_all(p);
    }
    let tmp = file.with_extension(format!("tmp-{}", std::process::id()));
    if fs::write(&tmp, &bytes).is_ok() {
        let _ = fs::rename(&tmp, &file);
    }
    Ok(v)
}

/// CVSS v3.x base score from a vector string (`CVSS:3.1/AV:N/AC:L/...`).
pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.split('/');
    if !parts.next()?.starts_with("CVSS:3") {
        return None;
    }
    let m: BTreeMap<&str, &str> = parts.filter_map(|p| p.split_once(':')).collect();
    let scope_changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        match *m.get(k)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    // CVSS 3.1 "Roundup": smallest number with one decimal >= raw, robust to float error.
    let int = (raw * 100_000.0).round() as i64;
    Some(if int % 10_000 == 0 {
        int as f64 / 100_000.0
    } else {
        ((int / 10_000) + 1) as f64 / 10.0
    })
}

/// The first `fixed` event greater than `installed` in the affected entry's ranges.
fn osv_fixed_version(
    affected: &serde_json::Value,
    installed: &str,
    scheme: version::Scheme,
) -> Option<String> {
    let mut fixes: Vec<String> = affected["ranges"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["events"].as_array().cloned().unwrap_or_default())
        .filter_map(|e| e["fixed"].as_str().map(str::to_string))
        .filter(|f| scheme.compare(f, installed) == std::cmp::Ordering::Greater)
        .collect();
    fixes.sort_by(|a, b| scheme.compare(a, b));
    fixes.into_iter().next()
}

fn summarize(text: &str) -> String {
    let t = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let first = t.split(". ").next().unwrap_or(&t);
    if first.chars().count() > 140 {
        format!("{}…", first.chars().take(139).collect::<String>())
    } else {
        first.trim_end_matches('.').to_string()
    }
}

/// Distribution rating first, then CVSS v3.
fn osv_severity(vuln: &serde_json::Value, affected: &serde_json::Value) -> (Severity, Option<f64>) {
    let score = vuln["severity"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            s["type"]
                .as_str()
                .map(|t| t.starts_with("CVSS_V3"))
                .unwrap_or(false)
        })
        .find_map(|s| s["score"].as_str().and_then(cvss3_base_score));
    let distro = vuln["severity"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["type"].as_str() == Some("Ubuntu"))
        .find_map(|s| s["score"].as_str().and_then(Severity::parse))
        .or_else(|| {
            affected["ecosystem_specific"]["urgency"]
                .as_str()
                .and_then(Severity::parse)
        })
        .or_else(|| {
            vuln["database_specific"]["severity"]
                .as_str()
                .and_then(Severity::parse)
        });
    let sev = match distro {
        Some(s) if s != Severity::Unknown => s,
        _ => score.map(Severity::from_score).unwrap_or(Severity::Unknown),
    };
    (sev, score)
}

fn audit_osv(
    pkgs: &[&AuditPackage],
    provider: &str,
    ecosystem: &str,
    domain: &str,
    cache_dir: &Path,
    out: &mut Vec<Finding>,
) -> Result<(), String> {
    // One query per (source, version); remember which binaries/envs it covers.
    let mut queries: BTreeMap<(String, String), (BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    for p in pkgs {
        let e = queries
            .entry((p.source_name().to_string(), p.source_ver().to_string()))
            .or_default();
        e.0.insert(p.name.clone());
        e.1.insert(p.env.clone());
    }
    let keys: Vec<(String, String)> = queries.keys().cloned().collect();
    let mut hits: Vec<(usize, String, String)> = Vec::new(); // (query idx, id, modified)
    for (chunk_no, chunk) in keys.chunks(500).enumerate() {
        let body = serde_json::json!({
            "queries": chunk.iter().map(|(n, v)| serde_json::json!({
                "package": { "name": n, "ecosystem": ecosystem },
                "version": v,
            })).collect::<Vec<_>>()
        });
        let resp = post_json(&format!("{}/querybatch", OSV_API), &body)?;
        for (i, r) in resp["results"].as_array().into_iter().flatten().enumerate() {
            for v in r["vulns"].as_array().into_iter().flatten() {
                if let Some(id) = v["id"].as_str() {
                    hits.push((
                        chunk_no * 500 + i,
                        id.to_string(),
                        v["modified"].as_str().unwrap_or("").to_string(),
                    ));
                }
            }
        }
    }

    // Fetch details in parallel (bounded), cached by `modified`.
    let unique: BTreeMap<String, String> = hits
        .iter()
        .map(|(_, id, m)| (id.clone(), m.clone()))
        .collect();
    let ids: Vec<(String, String)> = unique.into_iter().collect();
    let details: BTreeMap<String, serde_json::Value> = std::thread::scope(|s| {
        let workers = 16.min(ids.len().max(1));
        let chunks: Vec<Vec<(String, String)>> = (0..workers)
            .map(|w| ids.iter().skip(w).step_by(workers).cloned().collect())
            .collect();
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .into_iter()
                        .map(|(id, m)| {
                            let r = osv_vuln(&id, &m, cache_dir);
                            (id, r)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut out = BTreeMap::new();
        for h in handles {
            for (id, r) in h.join().unwrap_or_default() {
                match r {
                    Ok(v) => {
                        out.insert(id, v);
                    }
                    Err(e) => eprintln!("  [warn] OSV {}: {}", id, e),
                }
            }
        }
        out
    });

    for (qi, id, _) in hits {
        let Some(v) = details.get(&id) else { continue };
        let (src, ver) = &keys[qi];
        let (bins, envs) = &queries[&keys[qi]];
        let affected = v["affected"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| {
                a["package"]["ecosystem"].as_str() == Some(ecosystem)
                    && a["package"]["name"].as_str() == Some(src)
            })
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let (severity, cvss_score) = osv_severity(v, &affected);
        let mut aliases: Vec<String> = v["upstream"]
            .as_array()
            .or_else(|| v["aliases"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(str::to_string))
            .filter(|a| a.starts_with("CVE-"))
            .collect();
        aliases.sort();
        aliases.dedup();
        let summary = v["summary"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| summarize(v["details"].as_str().unwrap_or("")));
        let url = v["references"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["type"].as_str() == Some("ADVISORY"))
            .and_then(|r| r["url"].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://osv.dev/vulnerability/{}", id));
        out.push(Finding {
            id: id.clone(),
            aliases,
            severity,
            cvss_score,
            package: src.clone(),
            installed_version: ver.clone(),
            fixed_version: osv_fixed_version(
                &affected,
                ver,
                version::Scheme::for_provider(provider),
            ),
            binaries: bins.iter().cloned().collect(),
            envs: envs.iter().cloned().collect(),
            domain: domain.to_string(),
            summary,
            url,
        });
    }
    Ok(())
}

fn arch_tracker(cache_dir: &Path, refresh: bool) -> Result<Vec<serde_json::Value>, String> {
    let file = cache_dir.join("indices").join("arch-security-all.json");
    let bytes = if cache_is_fresh(&file, false, refresh) {
        fs::read(&file).map_err(|e| format!("read {}: {}", file.display(), e))?
    } else {
        eprintln!("  [fetch] {}", ARCH_TRACKER);
        match http_get_bytes(ARCH_TRACKER) {
            Ok(b) => {
                if let Some(p) = file.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let _ = fs::write(&file, &b);
                b
            }
            Err(e) if file.exists() => {
                eprintln!("  [warn] {} (using cached tracker data)", e);
                fs::read(&file).map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e),
        }
    };
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid Arch tracker JSON: {}", e))
}

/// Matches packages against Arch security tracker groups (AVG). A group applies when the
/// installed version is at least the known-affected one and below the fix (if any).
pub fn match_arch_groups(
    groups: &[serde_json::Value],
    pkgs: &[&AuditPackage],
    domain: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for g in groups {
        if g["status"].as_str() == Some("Not affected") {
            continue;
        }
        let names: Vec<&str> = g["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p.as_str())
            .collect();
        let affected = g["affected"].as_str().unwrap_or("");
        let fixed = g["fixed"].as_str();
        let mut by_version: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, String)> =
            BTreeMap::new();
        for p in pkgs {
            if !names.contains(&p.name.as_str()) && !names.contains(&p.source_name()) {
                continue;
            }
            let v = p.version.as_str();
            let applies = match fixed {
                Some(f) => {
                    (affected.is_empty()
                        || version::compare(v, affected) != std::cmp::Ordering::Less)
                        && version::compare(v, f) == std::cmp::Ordering::Less
                }
                // Open groups name the version known to be affected and are often never closed
                // after upstream moves on (openssl 1.1.1.o, systemd 257.6, ...): only match
                // installs of that same upstream version.
                None => !affected.is_empty() && upstream_version(v) == upstream_version(affected),
            };
            if applies {
                let e = by_version.entry(v.to_string()).or_default();
                e.0.insert(p.name.clone());
                e.1.insert(p.env.clone());
                e.2 = p.source_name().to_string();
            }
        }
        for (ver, (bins, envs, src)) in by_version {
            let id = g["name"].as_str().unwrap_or("AVG-?").to_string();
            out.push(Finding {
                url: format!("https://security.archlinux.org/{}", id),
                id,
                aliases: g["issues"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|i| i.as_str().map(str::to_string))
                    .collect(),
                severity: g["severity"]
                    .as_str()
                    .and_then(Severity::parse)
                    .unwrap_or(Severity::Unknown),
                cvss_score: None,
                package: src,
                installed_version: ver,
                fixed_version: fixed.map(str::to_string),
                binaries: bins.into_iter().collect(),
                envs: envs.into_iter().collect(),
                domain: domain.to_string(),
                summary: g["type"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    out
}

/// Matches packages against Fedora `updateinfo.xml` security advisories using RPM EVR comparison.
pub fn match_fedora_advisories(
    advisories: &[crate::registry::rpm::FedoraAdvisory],
    pkgs: &[&AuditPackage],
    domain: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for adv in advisories {
        // Group matched binaries by `(source_name, installed_version, fixed_version)`.
        type MatchKey = (String, String, String);
        type MatchBins = (BTreeSet<String>, BTreeSet<String>);
        let mut matched: BTreeMap<MatchKey, MatchBins> = BTreeMap::new();
        for p in pkgs {
            // Prefer exact binary-name match; fall back to source-package match. Always compare
            // `p.version` because RPM `<rpm:sourcerpm>` omits the package epoch.
            let matched_ap = adv
                .packages
                .iter()
                .find(|ap| ap.name == p.name)
                .or_else(|| {
                    adv.packages.iter().find(|ap| {
                        ap.source.as_deref() == Some(p.source_name()) || ap.name == p.source_name()
                    })
                });
            let fixed = matched_ap.and_then(|ap| {
                if version::Scheme::Rpm.compare(&p.version, &ap.fixed_version)
                    == std::cmp::Ordering::Less
                {
                    Some((p.version.clone(), ap.fixed_version.clone()))
                } else {
                    None
                }
            });
            if let Some((inst_ver, fix_ver)) = fixed {
                let entry = matched
                    .entry((p.source_name().to_string(), inst_ver, fix_ver))
                    .or_default();
                entry.0.insert(p.name.clone());
                entry.1.insert(p.env.clone());
            }
        }
        for ((src, inst_ver, fix_ver), (bins, envs)) in matched {
            out.push(Finding {
                id: adv.id.clone(),
                aliases: adv.cves.clone(),
                severity: Severity::parse(&adv.severity).unwrap_or(Severity::Unknown),
                cvss_score: None,
                package: src,
                installed_version: inst_ver,
                fixed_version: Some(fix_ver),
                binaries: bins.into_iter().collect(),
                envs: envs.into_iter().collect(),
                domain: domain.to_string(),
                summary: summarize(&adv.summary),
                url: adv.url.clone(),
            });
        }
    }
    out
}

/// Packages of a lockfile, with source packages filled in from the registry index for
/// lockfiles written before graft recorded them.
pub fn packages_from_lockfile(
    lf: &crate::store::lockfile::Lockfile,
    store_root: &Path,
    refresh: bool,
) -> Vec<AuditPackage> {
    let mut out = Vec::new();
    for (key, env) in lf.all_environments() {
        let missing_source = env
            .packages
            .iter()
            .any(|p| p.prefix.is_none() && p.source.is_none())
            && matches!(
                env.provider.as_str(),
                "debian" | "ubuntu" | "alpine" | "opensuse" | "fedora"
            );
        let index = if missing_source {
            let domain = crate::lang::types::AbiDomain::new(&env.provider, &env.release, &env.arch);
            match crate::registry::load_registry_index(&domain, store_root, refresh) {
                Ok(i) => Some(i),
                Err(e) => {
                    eprintln!(
                        "  [warn] {}: cannot map binaries to source packages ({}); matching by binary name",
                        env.domain, e
                    );
                    None
                }
            }
        } else {
            None
        };
        for p in &env.packages {
            if p.prefix.is_some() || env.provider == "archive" {
                out.push(AuditPackage {
                    env: key.clone(),
                    provider: "archive".into(),
                    release: "direct".into(),
                    name: p.name.clone(),
                    version: p.version.clone(),
                    source: None,
                    source_version: None,
                });
                continue;
            }
            let (source, source_version) = match (&p.source, &index) {
                (Some(_), _) | (None, None) => (p.source.clone(), p.source_version.clone()),
                (None, Some(idx)) => idx
                    .packages
                    .get(&p.name)
                    .and_then(|vs| vs.iter().find(|m| m.version == p.version))
                    .map(|m| (m.source.clone(), m.source_version.clone()))
                    .unwrap_or((None, None)),
            };
            out.push(AuditPackage {
                env: key.clone(),
                provider: env.provider.clone(),
                release: env.release.clone(),
                name: p.name.clone(),
                version: p.version.clone(),
                source,
                source_version,
            });
        }
    }
    out
}

/// Parses a `--min-severity` / `--fail-on` value; `none` means no threshold.
pub fn parse_threshold(flag: &str, v: &str) -> Result<Option<Severity>, String> {
    if v == "none" {
        return Ok(None);
    }
    Severity::parse(v).map(Some).ok_or_else(|| {
        format!(
            "invalid {} '{}' (use unknown, negligible, low, medium, high, critical or none)",
            flag, v
        )
    })
}

pub struct ReportOptions {
    /// Findings below this are counted but not listed.
    pub min_severity: Severity,
    /// Fail when a finding at or above this exists (fixable ones only unless `strict`).
    pub fail_on: Option<Severity>,
    pub strict: bool,
    pub fixable_only: bool,
    pub json: bool,
}

/// Prints a report (human or JSON); returns whether it fails `opts.fail_on`.
pub fn print_report(report: &AuditReport, opts: &ReportOptions) -> Result<bool, String> {
    let shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            f.severity >= opts.min_severity && (!opts.fixable_only || f.fixed_version.is_some())
        })
        .collect();
    let failing = opts
        .fail_on
        .map(|t| {
            report
                .findings
                .iter()
                .filter(|f| opts.strict || f.fixed_version.is_some())
                .any(|f| f.severity >= t)
        })
        .unwrap_or(false);

    let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in &report.findings {
        *counts.entry(f.severity).or_default() += 1;
    }
    let fixable = report
        .findings
        .iter()
        .filter(|f| f.fixed_version.is_some())
        .count();

    if opts.json {
        let out = serde_json::json!({
            "packages_checked": report.packages_checked,
            "findings": shown,
            "counts": counts.iter().map(|(k, v)| (k.label(), *v)).collect::<BTreeMap<_, _>>(),
            "fixable": fixable,
            "skipped": report.skipped.iter().map(|(d, r)| serde_json::json!({ "domain": d, "reason": r })).collect::<Vec<_>>(),
            "failed": failing,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "graft audit: {} package(s) checked",
            report.packages_checked
        );
        for (d, r) in &report.skipped {
            println!("  [skip] {}: {}", d, r);
        }
        if shown.is_empty() {
            println!(
                "  no vulnerabilities at or above '{}'",
                opts.min_severity.label()
            );
        }
        for f in &shown {
            let score = f
                .cvss_score
                .map(|s| format!("{:.1}", s))
                .unwrap_or_else(|| "   ".into());
            let ids = if f.aliases.is_empty() || f.aliases == [f.id.clone()] {
                f.id.clone()
            } else if f.aliases.len() <= 2 {
                format!("{} ({})", f.aliases.join(", "), f.id)
            } else {
                format!("{} +{} ({})", f.aliases[0], f.aliases.len() - 1, f.id)
            };
            let fix = match &f.fixed_version {
                Some(v) => format!("-> fixed in {}", v),
                None => "(no fix yet)".to_string(),
            };
            println!(
                "  {:<10} {} {}  {} {} {}",
                f.severity.label().to_uppercase(),
                score,
                ids,
                f.package,
                f.installed_version,
                fix
            );
            let bins = if f.binaries.len() > 4 {
                format!("{}, +{}", f.binaries[..4].join(", "), f.binaries.len() - 4)
            } else {
                f.binaries.join(", ")
            };
            println!(
                "             {} [{}] {}",
                bins,
                f.envs.join(", "),
                f.summary
            );
        }
        let summary: Vec<String> = counts
            .iter()
            .rev()
            .map(|(k, v)| format!("{} {}", v, k.label()))
            .collect();
        println!();
        println!(
            "Summary: {} finding(s){}{}; {} fixed in a newer package version (re-resolve to pick it up)",
            report.findings.len(),
            if summary.is_empty() { "" } else { ": " },
            summary.join(", "),
            fixable
        );
        if shown.len() < report.findings.len() {
            println!(
                "         {} hidden by --min-severity {}{}",
                report.findings.len() - shown.len(),
                opts.min_severity.label(),
                if opts.fixable_only {
                    " / --fixable"
                } else {
                    ""
                }
            );
        }
    }
    Ok(failing)
}

/// `epoch:pkgver-pkgrel` -> `epoch:pkgver`.
fn upstream_version(v: &str) -> &str {
    v.rsplit_once('-').map(|(u, _)| u).unwrap_or(v)
}

/// Audits `pkgs`, grouping them by distribution release.
pub fn audit(
    pkgs: &[AuditPackage],
    cache_dir: &Path,
    refresh: bool,
) -> Result<AuditReport, String> {
    let mut report = AuditReport::default();
    let mut by_domain: BTreeMap<(String, String), Vec<&AuditPackage>> = BTreeMap::new();
    for p in pkgs {
        by_domain
            .entry((p.provider.clone(), p.release.clone()))
            .or_default()
            .push(p);
    }
    let mut arch_groups: Option<Vec<serde_json::Value>> = None;
    for ((provider, release), list) in by_domain {
        let domain = format!("{}:{}", provider, release);
        match provider.as_str() {
            "debian" | "ubuntu" | "alpine" | "opensuse" => match osv_ecosystem(&provider, &release)
            {
                Ok(eco) => {
                    eprintln!(
                        "==> Auditing {} package(s) of {} against OSV ({})",
                        list.len(),
                        domain,
                        eco
                    );
                    audit_osv(
                        &list,
                        &provider,
                        &eco,
                        &domain,
                        cache_dir,
                        &mut report.findings,
                    )?;
                    report.packages_checked += list.len();
                }
                Err(e) => report.skipped.push((domain, e)),
            },
            "arch" | "cachyos" => {
                if arch_groups.is_none() {
                    arch_groups = Some(arch_tracker(cache_dir, refresh)?);
                }
                eprintln!(
                    "==> Auditing {} package(s) of {} against the Arch security tracker",
                    list.len(),
                    domain
                );
                report.findings.extend(match_arch_groups(
                    arch_groups.as_deref().unwrap_or(&[]),
                    &list,
                    &domain,
                ));
                report.packages_checked += list.len();
            }
            "fedora" => {
                if release.eq_ignore_ascii_case("rawhide") {
                    report.skipped.push((
                        domain,
                        "Fedora Rawhide has no updateinfo security advisory feed; not audited"
                            .into(),
                    ));
                } else {
                    eprintln!(
                        "==> Auditing {} package(s) of {} against Fedora updateinfo.xml",
                        list.len(),
                        domain
                    );
                    let advisories = crate::registry::rpm::load_fedora_updateinfo(
                        &release,
                        std::env::consts::ARCH,
                        cache_dir,
                        refresh,
                    )?;
                    report
                        .findings
                        .extend(match_fedora_advisories(&advisories, &list, &domain));
                    report.packages_checked += list.len();
                }
            }
            "void" => report.skipped.push((
                domain,
                "Void Linux publishes no machine-readable security advisory feed; not audited"
                    .into(),
            )),
            "nix" => report.skipped.push((
                domain,
                "Nix store paths have no per-path advisory feed; not audited".into(),
            )),
            "archive" => report.skipped.push((
                domain,
                "remote binary archives have no distro security advisory feed; not audited".into(),
            )),
            other => report.skipped.push((
                domain,
                format!("no vulnerability source for provider '{}'", other),
            )),
        }
    }
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.cvss_score
                    .unwrap_or(0.0)
                    .total_cmp(&a.cvss_score.unwrap_or(0.0))
            })
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss3_scores_match_the_spec_calculator() {
        // Reference values from the FIRST CVSS 3.1 calculator.
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(8.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            Some(4.6)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"),
            Some(3.3)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
    }

    #[test]
    fn ecosystems_and_severity_parsing() {
        assert_eq!(osv_ecosystem("debian", "trixie").unwrap(), "Debian:13");
        assert_eq!(
            osv_ecosystem("debian", "trixie@20251101T000000Z").unwrap(),
            "Debian:13"
        );
        assert!(osv_ecosystem("debian", "sid").is_err());
        assert_eq!(
            osv_ecosystem("ubuntu", "noble").unwrap(),
            "Ubuntu:24.04:LTS"
        );
        assert_eq!(osv_ecosystem("alpine", "3.21").unwrap(), "Alpine:v3.21");
        assert_eq!(
            osv_ecosystem("opensuse", "tumbleweed").unwrap(),
            "openSUSE:Tumbleweed"
        );
        assert_eq!(
            osv_ecosystem("opensuse", "tumbleweed@20261130").unwrap(),
            "openSUSE:Tumbleweed"
        );
        assert_eq!(
            osv_ecosystem("opensuse", "15.6").unwrap(),
            "openSUSE:Leap 15.6"
        );
        assert_eq!(
            osv_ecosystem("opensuse", "leap-16.0").unwrap(),
            "openSUSE:Leap 16.0"
        );
        assert_eq!(Severity::parse("unimportant"), Some(Severity::Negligible));
        assert_eq!(Severity::parse("not yet assigned"), Some(Severity::Unknown));
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Unknown);
    }

    #[test]
    fn osv_fix_and_severity_selection() {
        let affected = serde_json::json!({
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "1.7.1-6+deb13u3" }] }],
            "ecosystem_specific": { "urgency": "not yet assigned" }
        });
        assert_eq!(
            osv_fixed_version(&affected, "1.7.1-6", version::Scheme::Dpkg).as_deref(),
            Some("1.7.1-6+deb13u3")
        );
        assert_eq!(
            osv_fixed_version(&affected, "1.7.1-6+deb13u3", version::Scheme::Dpkg),
            None
        );
        let vuln = serde_json::json!({ "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] });
        // Unassigned distro urgency falls back to CVSS.
        assert_eq!(
            osv_severity(&vuln, &affected),
            (Severity::Critical, Some(9.8))
        );
        let low = serde_json::json!({ "ecosystem_specific": { "urgency": "low" } });
        assert_eq!(osv_severity(&vuln, &low).0, Severity::Low);
        let ubuntu = serde_json::json!({ "severity": [{ "type": "Ubuntu", "score": "medium" }] });
        assert_eq!(
            osv_severity(&ubuntu, &serde_json::Value::Null).0,
            Severity::Medium
        );
    }

    fn pkg(name: &str, version: &str, source: Option<&str>) -> AuditPackage {
        AuditPackage {
            env: "primary".into(),
            provider: "arch".into(),
            release: "latest".into(),
            name: name.into(),
            version: version.into(),
            source: source.map(str::to_string),
            source_version: None,
        }
    }

    #[test]
    fn arch_groups_respect_affected_fixed_and_status() {
        let groups: Vec<serde_json::Value> = serde_json::from_str(r#"[
            {"name":"AVG-1","packages":["libxml2"],"status":"Vulnerable","severity":"High","type":"denial of service","affected":"2.14.4-1","fixed":null,"issues":["CVE-2025-6170"]},
            {"name":"AVG-2","packages":["vim"],"status":"Fixed","severity":"Medium","type":"arbitrary code execution","affected":"9.0.1224-1","fixed":"9.0.1225-1","issues":["CVE-2023-0433"]},
            {"name":"AVG-3","packages":["pam"],"status":"Not affected","severity":"High","type":"x","affected":"1.0-1","fixed":null,"issues":[]},
            {"name":"AVG-4","packages":["openssl"],"status":"Vulnerable","severity":"Medium","type":"stale","affected":"1.1.1.o-1","fixed":null,"issues":[]}
        ]"#).unwrap();
        let p = [
            pkg("libxml2", "2.14.5-1", None),
            pkg("vim", "9.0.1224-1", None),
            pkg("gvim", "9.1.0-1", Some("vim")),
            pkg("pam", "1.7.0-2", None),
            pkg("openssl", "4.1.0-1", None),
        ];
        let refs: Vec<&AuditPackage> = p.iter().collect();
        let f = match_arch_groups(&groups, &refs, "arch:latest");
        let ids: Vec<(&str, &str)> = f
            .iter()
            .map(|x| (x.id.as_str(), x.installed_version.as_str()))
            .collect();
        // libxml2 2.14.5 is a newer upstream than the open group's 2.14.4: not matched.
        assert_eq!(ids, vec![("AVG-2", "9.0.1224-1")]);
        let same = [pkg("libxml2", "2.14.4-3", None)];
        let refs: Vec<&AuditPackage> = same.iter().collect();
        assert_eq!(match_arch_groups(&groups, &refs, "arch:latest").len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].fixed_version.as_deref(), Some("9.0.1225-1"));
    }

    #[test]
    fn fedora_updateinfo_advisories_match_evr_and_skip_bugfix() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<updates>
  <update from="updates@fedoraproject.org" status="final" type="bugfix" version="2.0">
    <id>FEDORA-2026-BUGFIX</id>
    <title>curl-8.10.0-2.fc44</title>
    <severity>Low</severity>
    <pkglist><collection short="F44">
      <package name="curl" version="8.10.0" release="2.fc44" epoch="0" arch="x86_64" src="curl-8.10.0-2.fc44.src.rpm"/>
    </collection></pkglist>
  </update>
  <update from="updates@fedoraproject.org" status="final" type="security" version="2.0">
    <id>FEDORA-2026-SEC001</id>
    <title>openssl-3.2.2-1.fc44</title>
    <severity>Important</severity>
    <description>Fix CVE-2026-9999 in OpenSSL.</description>
    <references>
      <reference href="https://nvd.nist.gov/vuln/detail/CVE-2026-9999" id="CVE-2026-9999" type="cve"/>
      <reference href="https://bodhi.fedoraproject.org/updates/FEDORA-2026-SEC001" id="FEDORA-2026-SEC001" type="self"/>
    </references>
    <pkglist><collection short="F44">
      <package name="openssl" version="3.2.2" release="1.fc44" epoch="1" arch="x86_64" src="openssl-3.2.2-1.fc44.src.rpm"/>
      <package name="openssl-libs" version="3.2.2" release="1.fc44" epoch="1" arch="x86_64" src="openssl-3.2.2-1.fc44.src.rpm"/>
    </collection></pkglist>
  </update>
</updates>"#;
        let advisories =
            crate::registry::rpm::parse_updateinfo_reader(std::io::Cursor::new(xml.as_bytes()))
                .unwrap();
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].id, "FEDORA-2026-SEC001");
        assert_eq!(advisories[0].cves, vec!["CVE-2026-9999"]);

        let old_pkg = AuditPackage {
            env: "primary".into(),
            provider: "fedora".into(),
            release: "44".into(),
            name: "openssl-libs".into(),
            version: "1:3.2.1-1.fc44".into(),
            source: Some("openssl".into()),
            source_version: Some("3.2.1-1.fc44".into()),
        };
        let fixed_pkg = AuditPackage {
            env: "primary".into(),
            provider: "fedora".into(),
            release: "44".into(),
            name: "openssl-libs".into(),
            version: "1:3.2.2-1.fc44".into(),
            source: Some("openssl".into()),
            source_version: Some("3.2.2-1.fc44".into()),
        };
        let findings = match_fedora_advisories(&advisories, &[&old_pkg], "fedora:44");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "FEDORA-2026-SEC001");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].fixed_version.as_deref(), Some("1:3.2.2-1.fc44"));
        assert_eq!(findings[0].aliases, vec!["CVE-2026-9999"]);

        assert!(match_fedora_advisories(&advisories, &[&fixed_pkg], "fedora:44").is_empty());

        // Void environments report a clear skipped reason offline.
        let void_pkg = AuditPackage {
            env: "primary".into(),
            provider: "void".into(),
            release: "glibc".into(),
            name: "openssl".into(),
            version: "3.3.0_1".into(),
            source: Some("openssl".into()),
            source_version: Some("3.3.0_1".into()),
        };
        let rep = audit(&[void_pkg], Path::new("/tmp"), false).unwrap();
        assert_eq!(rep.skipped.len(), 1);
        assert!(
            rep.skipped[0].1.contains("Void Linux"),
            "{:?}",
            rep.skipped[0]
        );
    }
}
