use crate::registry::version::Constraint;
use crate::registry::{PackageMeta, RegistryIndex};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone)]
pub struct ResolvedGraph {
    /// Deterministic ordered list of packages
    pub packages: Vec<PackageMeta>,
    /// Root packages explicitly requested by the user
    pub roots: Vec<String>,
}

/// Resolves transitive dependencies for a set of requested package names in a `RegistryIndex`.
/// Handles:
/// - Direct package names (with `_` -> `-` fallback for ergonomic DSL identifiers)
/// - Versioned dependencies (`libc6>=2.36`, `foo<<2`, `bar=1.0`) using dpkg version ordering:
///   the highest version satisfying the constraint is chosen
/// - Alpine virtual `provides` (`so:...`, `cmd:...`, `/bin/sh`) & conflict markers (`!...`)
/// - Debian OR-alternative dependencies (`pkgA|pkgB`)
/// - Arch Linux `provides` (`sh`, `libfoo.so=1-64`)
/// - Debian `Conflicts`/`Breaks` between selected packages (reported as an error)
/// - Provider priority + deterministic tie-breaking
pub fn resolve(index: &RegistryIndex, requested: &[String]) -> Result<ResolvedGraph, String> {
    let mut selected: BTreeMap<String, PackageMeta> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, Constraint)> = VecDeque::new();
    // Every versioned requirement placed on a selected package, for diagnostics.
    let mut requirements: Vec<(String, Constraint)> = Vec::new();
    let mut roots = Vec::new();

    for req in requested {
        let c = Constraint::parse(req);
        let resolved_name = find_provider(index, &c, &visited)?;
        roots.push(resolved_name.clone());
        if visited.insert(resolved_name.clone()) {
            queue.push_back((resolved_name, retarget(&c)));
        }
    }

    while let Some((pkg_name, constraint)) = queue.pop_front() {
        let meta = index
            .get_matching(&pkg_name, &constraint)
            .or_else(|| index.get_latest(&pkg_name))
            .ok_or_else(|| {
                format!(
                    "package '{}' not found in registry {}",
                    pkg_name, index.domain
                )
            })?
            .clone();

        for dep in &meta.depends {
            if dep.starts_with('!') {
                continue;
            }
            // Handle OR-alternatives (`a|b|c`): prefer an already-selected candidate that
            // satisfies its constraint, else the first resolvable alternative.
            let alternatives: Vec<Constraint> = dep
                .split('|')
                .map(|s| Constraint::parse(s))
                .filter(|c| !c.name.is_empty())
                .collect();
            let mut chosen: Option<(String, Constraint)> = None;

            for alt in &alternatives {
                if let Ok(prov) = find_provider(index, alt, &visited) {
                    let c = if prov == alt.name { alt.clone() } else { retarget(alt) };
                    if visited.contains(&prov) {
                        chosen = Some((prov, c));
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some((prov, c));
                    }
                }
            }

            let (provider_name, c) = chosen.ok_or_else(|| {
                format!(
                    "while resolving dependency '{}' of '{}': no package satisfies it in {}",
                    dep, pkg_name, index.domain
                )
            })?;

            if c.op.is_some() {
                requirements.push((pkg_name.clone(), c.clone()));
            }
            if visited.insert(provider_name.clone()) {
                queue.push_back((provider_name, c));
            }
        }

        selected.insert(pkg_name, meta);
    }

    // Versioned requirements discovered after a package was already selected must still hold.
    for (requirer, c) in &requirements {
        if let Some(sel) = selected.get(&c.name) {
            if !c.matches(&sel.version) {
                return Err(format!(
                    "unsatisfiable dependency in {}: '{}' requires {}{}{}, but {} {} was selected",
                    index.domain,
                    requirer,
                    c.name,
                    c.op.as_deref().unwrap_or(""),
                    c.version.as_deref().unwrap_or(""),
                    sel.name,
                    sel.version
                ));
            }
        }
    }

    // Conflicts / Breaks between selected packages.
    for meta in selected.values() {
        for spec in &meta.conflicts {
            let c = Constraint::parse(spec);
            if c.name == meta.name {
                continue;
            }
            if let Some(other) = selected.get(&c.name) {
                if c.matches(&other.version) {
                    return Err(format!(
                        "package conflict in {}: {} {} conflicts with/breaks {} {}",
                        index.domain, meta.name, meta.version, other.name, other.version
                    ));
                }
            }
        }
    }

    let packages: Vec<PackageMeta> = selected.into_values().collect();
    Ok(ResolvedGraph { packages, roots })
}

/// A constraint satisfied through a virtual `provides` entry is not a constraint on the
/// concrete provider's own version.
fn retarget(c: &Constraint) -> Constraint {
    Constraint {
        name: c.name.clone(),
        op: None,
        version: None,
    }
}

fn find_provider(
    index: &RegistryIndex,
    c: &Constraint,
    selected: &BTreeSet<String>,
) -> Result<String, String> {
    let cap = c.name.as_str();
    for name in [cap.to_string(), cap.replace('_', "-")] {
        if index.packages.contains_key(&name) {
            if index.get_matching(&name, c).is_some() {
                return Ok(name);
            }
            // Real package exists but no version matches: fall through to virtual providers,
            // and report a precise error if none exist.
            if !index.provides_map.contains_key(cap) {
                let have: Vec<&str> = index.packages[&name]
                    .iter()
                    .map(|m| m.version.as_str())
                    .collect();
                return Err(format!(
                    "no version of '{}' satisfies {}{} in {} (available: {})",
                    name,
                    c.op.as_deref().unwrap_or(""),
                    c.version.as_deref().unwrap_or(""),
                    index.domain,
                    have.join(", ")
                ));
            }
        }
    }

    if let Some(candidates) = index.provides_map.get(cap) {
        if candidates.len() == 1 {
            return Ok(candidates[0].clone());
        }
        // A provider that is already part of the graph (e.g. explicitly requested `mawk` for
        // virtual `awk`) always wins over pulling in another one.
        if let Some(already) = candidates.iter().filter(|c| selected.contains(*c)).min() {
            return Ok(already.clone());
        }
        let mut best: Option<(&String, u32)> = None;
        for cand in candidates {
            let prio = index
                .get_latest(cand)
                .map(|m| m.provider_priority)
                .unwrap_or(0);
            match best {
                None => best = Some((cand, prio)),
                Some((prev_name, prev_prio)) => {
                    if prio > prev_prio
                        || (prio == prev_prio
                            && (cand.len(), cand.as_str()) < (prev_name.len(), prev_name.as_str()))
                    {
                        best = Some((cand, prio));
                    }
                }
            }
        }
        if let Some((winner, _)) = best {
            return Ok(winner.clone());
        }
    }

    Err(format!("no package provides '{}' in {}", cap, index.domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::types::AbiDomain;

    fn pkg(name: &str, ver: &str, deps: &[&str], conflicts: &[&str]) -> PackageMeta {
        PackageMeta {
            name: name.into(),
            version: ver.into(),
            arch: "amd64".into(),
            description: String::new(),
            license: String::new(),
            size: 0,
            installed_size: 0,
            upstream_checksum: String::new(),
            download_url: format!("https://example.invalid/{}_{}.deb", name, ver),
            depends: deps.iter().map(|s| s.to_string()).collect(),
            provides: Vec::new(),
            provider_priority: 0,
            conflicts: conflicts.iter().map(|s| s.to_string()).collect(),
            essential: false,
        }
    }

    fn index(pkgs: Vec<PackageMeta>) -> RegistryIndex {
        let mut idx = RegistryIndex::new(AbiDomain {
            provider: "debian".into(),
            release: "test".into(),
            arch: "x86_64".into(),
        });
        for p in pkgs {
            idx.insert(p);
        }
        idx
    }

    #[test]
    fn picks_highest_satisfying_version() {
        let idx = index(vec![
            pkg("app", "1.0", &["libfoo>=2.0"], &[]),
            pkg("libfoo", "1.5", &[], &[]),
            pkg("libfoo", "2.3", &[], &[]),
            pkg("libfoo", "2.1", &[], &[]),
        ]);
        let g = resolve(&idx, &["app".into()]).unwrap();
        let foo = g.packages.iter().find(|p| p.name == "libfoo").unwrap();
        assert_eq!(foo.version, "2.3");
    }

    #[test]
    fn reports_unsatisfiable_version() {
        let idx = index(vec![
            pkg("app", "1.0", &["libfoo>=3.0"], &[]),
            pkg("libfoo", "2.3", &[], &[]),
        ]);
        let err = resolve(&idx, &["app".into()]).unwrap_err();
        assert!(err.contains("libfoo"), "{}", err);
    }

    #[test]
    fn virtual_prefers_selected_provider() {
        let mut mawk = pkg("mawk", "1.3", &[], &[]);
        mawk.provides = vec!["awk".into()];
        let mut gawk = pkg("gawk", "5.2", &[], &[]);
        gawk.provides = vec!["awk".into()];
        let idx = index(vec![pkg("base", "1", &["awk"], &[]), mawk, gawk]);
        let g = resolve(&idx, &["mawk".into(), "base".into()]).unwrap();
        assert!(g.packages.iter().all(|p| p.name != "gawk"));
    }

    #[test]
    fn detects_conflicts() {
        let idx = index(vec![
            pkg("a", "1.0", &[], &["b"]),
            pkg("b", "1.0", &[], &[]),
        ]);
        let err = resolve(&idx, &["a".into(), "b".into()]).unwrap_err();
        assert!(err.contains("conflict"), "{}", err);
        // Versioned Breaks that does not match is fine
        let idx = index(vec![
            pkg("a", "1.0", &[], &["b<1.0"]),
            pkg("b", "1.0", &[], &[]),
        ]);
        assert!(resolve(&idx, &["a".into(), "b".into()]).is_ok());
    }
}
