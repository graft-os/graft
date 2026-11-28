use crate::registry::{strip_version_constraint, PackageMeta, RegistryIndex};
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
/// - Alpine virtual `provides` (`so:...`, `cmd:...`, `/bin/sh`) & conflict markers (`!...`)
/// - Debian OR-alternative dependencies (`pkgA|pkgB`)
/// - Arch Linux `provides` (`sh`, `libfoo.so=1-64`)
/// - Provider priority + deterministic tie-breaking
pub fn resolve(index: &RegistryIndex, requested: &[String]) -> Result<ResolvedGraph, String> {
    let mut selected: BTreeMap<String, PackageMeta> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut roots = Vec::new();

    for req in requested {
        let resolved_name = find_provider(index, req)?;
        roots.push(resolved_name.clone());
        if visited.insert(resolved_name.clone()) {
            queue.push_back(resolved_name);
        }
    }

    while let Some(pkg_name) = queue.pop_front() {
        let meta = index
            .get_latest(&pkg_name)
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
            // Handle Debian OR-alternatives (`a|b|c`): prefer any already-selected candidate, else first resolvable
            let alternatives: Vec<&str> = dep.split('|').map(|s| s.trim()).collect();
            let mut chosen: Option<String> = None;

            for alt in &alternatives {
                let cap = strip_version_constraint(alt);
                if cap.is_empty() {
                    continue;
                }
                if let Ok(prov) = find_provider(index, cap) {
                    if visited.contains(&prov) {
                        chosen = Some(prov);
                        break;
                    }
                    if chosen.is_none() {
                        chosen = Some(prov);
                    }
                }
            }

            let provider_name = chosen.ok_or_else(|| {
                format!(
                    "while resolving dependency '{}' of '{}': no package provides it in {}",
                    dep, pkg_name, index.domain
                )
            })?;

            if visited.insert(provider_name.clone()) {
                queue.push_back(provider_name);
            }
        }

        selected.insert(pkg_name, meta);
    }

    let packages: Vec<PackageMeta> = selected.into_values().collect();
    Ok(ResolvedGraph { packages, roots })
}

fn find_provider(index: &RegistryIndex, cap: &str) -> Result<String, String> {
    if index.packages.contains_key(cap) {
        return Ok(cap.to_string());
    }
    let hyphenated = cap.replace('_', "-");
    if hyphenated != cap && index.packages.contains_key(&hyphenated) {
        return Ok(hyphenated);
    }

    if let Some(candidates) = index.provides_map.get(cap) {
        if candidates.len() == 1 {
            return Ok(candidates[0].clone());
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

    Err(format!(
        "no package provides '{}' in {}",
        cap, index.domain
    ))
}
