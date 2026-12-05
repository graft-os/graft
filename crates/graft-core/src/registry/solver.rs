use crate::registry::version::{Constraint, Scheme};
use crate::registry::{PackageMeta, RegistryIndex};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone)]
pub struct ResolvedGraph {
    /// Deterministic ordered list of packages
    pub packages: Vec<PackageMeta>,
    /// Root packages explicitly requested by the user
    pub roots: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ResolveOptions {
    /// Also pull in Debian `Recommends` when they can be satisfied without conflicts.
    pub include_recommends: bool,
}

/// Detects packages in a resolved closure that depend on host/driver-coupled GPU/Mesa/Vulkan
/// graphics stacks. Running such packages via cross-distro `isolate(...)` shims (e.g. an Arch
/// GUI app on a Debian host) risks OpenGL/EGL/Vulkan/Mesa driver mismatches; Graft uses this
/// to warn users proactively in `info`, `tree`, `develop`, and `home switch`.
pub fn detect_gpu_abi_packages<I, S>(pkg_names: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut found = Vec::new();
    for raw in pkg_names {
        let name = raw.as_ref();
        let is_gpu = matches!(
            name,
            "mesa"
                | "mesa-libgl"
                | "mesa-libGL"
                | "mesa-dri"
                | "mesa-dri-drivers"
                | "Mesa-dri"
                | "Mesa-libGL1"
                | "Mesa-libEGL1"
                | "mesa-vulkan-drivers"
                | "mesa-va-drivers"
                | "mesa-vdpau-drivers"
                | "libglvnd"
                | "libglvnd0"
                | "libgl1"
                | "libgl1-mesa-dri"
                | "libglx-mesa0"
                | "libegl1"
                | "libegl-mesa0"
                | "libgbm1"
                | "libvulkan1"
                | "vulkan-loader"
                | "vulkan-icd-loader"
                | "libdrm"
                | "libdrm2"
                | "nvidia-utils"
        ) || name.starts_with("mesa-")
            || name.starts_with("Mesa-")
            || name.starts_with("vulkan-")
            || name.starts_with("libvulkan")
            || name.starts_with("libegl-mesa")
            || name.starts_with("libgl1-mesa")
            || name.starts_with("libglx-mesa");
        if is_gpu && !found.iter().any(|x| x == name) {
            found.push(name.to_string());
        }
    }
    found.sort();
    found
}

/// Detects packages in a resolved closure that depend on GPU/Mesa/Vulkan drivers OR desktop
/// GUI toolkits/display stacks (GTK3/4, Qt5/6, Wayland, X11). Running such packages across
/// graphics ABI domains via `isolate(...)` (`ld-linux` shims) leaks host plugin paths and
/// breaks `/proc/self/exe` + child environments; use `sandbox(...)` instead.
pub fn detect_gui_or_gpu_packages<I, S>(pkg_names: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut found = Vec::new();
    for raw in pkg_names {
        let name = raw.as_ref();
        let is_gui = matches!(
            name,
            "gtk3"
                | "gtk4"
                | "gtk+3.0"
                | "gtk4.0"
                | "libadwaita"
                | "qt5-base"
                | "qt6-base"
                | "qt5-qtbase"
                | "qt6-qtbase"
                | "wayland"
                | "libwayland-client"
                | "libwayland-client0"
                | "libx11"
                | "libx11-6"
        ) || name.starts_with("libgtk-3-")
            || name.starts_with("libgtk-4-")
            || name.starts_with("libadwaita-")
            || name.starts_with("libqt5gui")
            || name.starts_with("libqt6gui")
            || name.starts_with("libqt5widgets")
            || name.starts_with("libqt6widgets");
        if (is_gui || !detect_gpu_abi_packages([name]).is_empty())
            && !found.iter().any(|x| x == name)
        {
            found.push(name.to_string());
        }
    }
    found.sort();
    found
}

/// Parses an `/etc/os-release` file into a Graft ABI domain string (e.g. `debian:trixie:x86_64`,
/// `arch:latest:x86_64`, `ubuntu:noble:x86_64`, `nixos:25.05:x86_64`) representing the host's
/// graphics/ABI domain.
pub fn parse_host_graphics_domain(os_release: &str, arch: &str) -> Option<String> {
    parse_host_graphics_domain_with_libc(os_release, arch, false)
}

/// Like [`parse_host_graphics_domain`], distinguishing glibc vs musl hosts (used for Void Linux,
/// whose `/etc/os-release` carries `ID="void"` on both glibc and musl installations).
pub fn parse_host_graphics_domain_with_libc(
    os_release: &str,
    arch: &str,
    is_musl: bool,
) -> Option<String> {
    let mut id = None::<String>;
    let mut codename = None::<String>;
    let mut version_id = None::<String>;
    let mut pretty = None::<String>;
    for line in os_release.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "ID" => id = Some(v),
                "VERSION_CODENAME" | "UBUNTU_CODENAME" if codename.is_none() && !v.is_empty() => {
                    codename = Some(v);
                }
                "VERSION_ID" => version_id = Some(v),
                "PRETTY_NAME" => pretty = Some(v),
                _ => {}
            }
        }
    }
    let id_str = id.as_deref()?;
    if id_str == "graftos" {
        // GraftOS writes `PRETTY_NAME="GraftOS (Rootstock: debian:trixie:x86_64)"`
        if let Some(p) = pretty.as_deref() {
            if let Some(start) = p.find("Rootstock:") {
                let rest = p[start + "Rootstock:".len()..].trim();
                let dom = rest.trim_end_matches(')').trim();
                if !dom.is_empty() {
                    return Some(dom.to_string());
                }
            }
        }
    }
    match id_str {
        "debian" | "ubuntu" => {
            let rel = codename.or(version_id).unwrap_or_else(|| "latest".into());
            Some(format!("{}:{}:{}", id_str, rel, arch))
        }
        "arch" | "cachyos" => Some(format!("{}:latest:{}", id_str, arch)),
        "fedora" => {
            let rel = version_id.or(codename).unwrap_or_else(|| "44".into());
            Some(format!("fedora:{}:{}", rel, arch))
        }
        "opensuse-tumbleweed" => Some(format!("opensuse:tumbleweed:{}", arch)),
        "opensuse-slowroll" => Some(format!("opensuse:slowroll:{}", arch)),
        "opensuse-leap" => {
            let rel = version_id.unwrap_or_else(|| "15.6".into());
            Some(format!("opensuse:{}:{}", rel, arch))
        }
        "void" => Some(format!(
            "void:{}:{}",
            if is_musl { "musl" } else { "glibc" },
            arch
        )),
        "alpine" => {
            let rel = version_id
                .as_deref()
                .map(|v| {
                    let mut parts = v.split('.');
                    match (parts.next(), parts.next()) {
                        (Some(maj), Some(min)) => format!("v{}.{}", maj, min),
                        _ => format!("v{}", v),
                    }
                })
                .unwrap_or_else(|| "v3.21".into());
            Some(format!("alpine:{}:{}", rel, arch))
        }
        other => {
            let rel = codename.or(version_id).unwrap_or_else(|| "unknown".into());
            Some(format!("{}:{}:{}", other, rel, arch))
        }
    }
}

/// Returns `true` if any of `lib_dirs` contains a musl dynamic loader (`ld-musl-*.so.1`).
pub fn detect_musl_in_dirs(lib_dirs: &[&std::path::Path]) -> bool {
    for dir in lib_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("ld-musl-") && s.ends_with(".so.1") {
                return true;
            }
        }
    }
    false
}

/// Detects the live host's graphics ABI domain from `/etc/os-release` (overridable via
/// `GRAFT_HOST_GRAPHICS_DOMAIN` for testing).
pub fn detect_host_graphics_domain() -> Option<String> {
    if let Ok(v) = std::env::var("GRAFT_HOST_GRAPHICS_DOMAIN") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    let arch = std::env::consts::ARCH;
    let is_musl = detect_musl_in_dirs(&[
        std::path::Path::new("/lib"),
        std::path::Path::new("/usr/lib"),
    ]);
    parse_host_graphics_domain_with_libc(&text, arch, is_musl)
}

/// Returns `true` if `app_domain` matches the host's graphics ABI domain.
pub fn domain_matches_host_graphics(app_domain: &str, host_domain: Option<&str>) -> bool {
    match host_domain {
        Some(h) => h.eq_ignore_ascii_case(app_domain),
        None => false,
    }
}

/// Explains why `target` appears in a `ResolvedGraph` by finding up to `max_paths` shortest
/// dependency chains from `graph.roots` to `target` (like `nix why-depends`).
pub fn explain_dependency_paths(
    graph: &ResolvedGraph,
    target: &str,
    max_paths: usize,
    scheme: Scheme,
) -> Vec<Vec<String>> {
    let selected: BTreeMap<String, PackageMeta> = graph
        .packages
        .iter()
        .map(|p| (p.name.clone(), p.clone()))
        .collect();
    let target_name = if selected.contains_key(target) {
        target.to_string()
    } else {
        let alt = target.replace('_', "-");
        if selected.contains_key(&alt) {
            alt
        } else {
            return Vec::new();
        }
    };

    // Build directed dependency adjacency map among selected packages.
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pkg in &graph.packages {
        let mut deps = Vec::new();
        for raw in pkg.depends.iter().chain(pkg.recommends.iter()) {
            if raw.starts_with('!') {
                continue;
            }
            let alts = parse_alternatives(raw, scheme);
            if let Some(sat) = find_satisfying_selected(&selected, &alts) {
                if sat != pkg.name && !deps.contains(&sat) {
                    deps.push(sat);
                }
            }
        }
        adj.insert(pkg.name.clone(), deps);
    }

    let mut results: Vec<Vec<String>> = Vec::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for root in &graph.roots {
        queue.push_back(vec![root.clone()]);
    }

    let mut shortest_len: Option<usize> = None;
    let mut expanded = 0usize;
    while let Some(path) = queue.pop_front() {
        if results.len() >= max_paths || expanded > 10_000 {
            break;
        }
        if let Some(best) = shortest_len {
            if path.len() > best + 1 {
                break;
            }
        }
        let Some(last) = path.last() else {
            continue;
        };
        if last == &target_name {
            if shortest_len.is_none() {
                shortest_len = Some(path.len());
            }
            if !results.contains(&path) {
                results.push(path);
            }
            continue;
        }
        expanded += 1;
        if let Some(nexts) = adj.get(last) {
            for nxt in nexts {
                if !path.contains(nxt) {
                    let mut next_path = path.clone();
                    next_path.push(nxt.clone());
                    queue.push_back(next_path);
                }
            }
        }
    }

    results
}

/// Resolves transitive dependencies for a set of requested package names in a `RegistryIndex`.
pub fn resolve(index: &RegistryIndex, requested: &[String]) -> Result<ResolvedGraph, String> {
    resolve_with_options(index, requested, &ResolveOptions::default())
}

/// Constraint-aware backtracking dependency solver.
///
/// Handles:
/// - Direct package names (with `_` -> `-` fallback for ergonomic DSL identifiers)
/// - Versioned dependencies (`libc6>=2.36`, `foo<<2`, `bar=1.0`) using dpkg version ordering
/// - Constraint intersection / version re-selection when a later package narrows an already-selected package
/// - Debian OR-alternative dependencies (`pkgA|pkgB`) with backtracking when an earlier choice conflicts
/// - Concrete & virtual `Provides` (including versioned provides like `foo=1.2`)
/// - Bidirectional `Conflicts` / `Breaks` (both concrete package names and virtual `Provides`)
/// - Optional soft `Recommends` resolution
pub fn resolve_with_options(
    index: &RegistryIndex,
    requested: &[String],
    opts: &ResolveOptions,
) -> Result<ResolvedGraph, String> {
    // Nix closures are fixed by the binary cache (`References`), not solved.
    if index.domain.provider == "nix" {
        return crate::registry::nix::resolve(index, requested);
    }
    let scheme = index.scheme();
    let mut initial_queue: VecDeque<(String, Vec<Constraint>)> = VecDeque::new();
    for req in requested {
        let c = Constraint::parse_with(req, scheme);
        if c.name.is_empty() {
            continue;
        }
        initial_queue.push_back(("<root>".to_string(), vec![c]));
    }

    let mut state = SolverState {
        selected: BTreeMap::new(),
        constraints: BTreeMap::new(),
        queue: initial_queue,
        roots: Vec::new(),
        scheme,
    };
    let mut budget = 25_000usize;
    solve_backtrack(index, &mut state, &mut budget)?;

    // Optional soft pass for Debian `Recommends` (best-effort: never fails resolution).
    if opts.include_recommends {
        let mut rec_queue: Vec<(String, String)> = Vec::new();
        for meta in state.selected.values() {
            for rec in &meta.recommends {
                if !rec.starts_with('!') {
                    rec_queue.push((meta.name.clone(), rec.clone()));
                }
            }
        }
        for (req_by, rec_spec) in rec_queue {
            let alts = parse_alternatives(&rec_spec, scheme);
            if alts.is_empty() || dep_satisfied(&state.selected, &alts) {
                continue;
            }
            let mut trial = state.clone();
            trial.queue.push_back((req_by, alts));
            let mut rec_budget = 2_000usize;
            if solve_backtrack(index, &mut trial, &mut rec_budget).is_ok() {
                state = trial;
            }
        }
    }

    let packages: Vec<PackageMeta> = state.selected.into_values().collect();
    Ok(ResolvedGraph {
        packages,
        roots: state.roots,
    })
}

#[derive(Debug, Clone)]
struct SolverState {
    selected: BTreeMap<String, PackageMeta>,
    constraints: BTreeMap<String, Vec<(String, Constraint)>>,
    queue: VecDeque<(String, Vec<Constraint>)>,
    roots: Vec<String>,
    scheme: Scheme,
}

fn parse_alternatives(dep: &str, scheme: Scheme) -> Vec<Constraint> {
    dep.split('|')
        .map(|alt| Constraint::parse_with(alt, scheme))
        .filter(|c| !c.name.is_empty())
        .collect()
}

fn solve_backtrack(
    index: &RegistryIndex,
    state: &mut SolverState,
    budget: &mut usize,
) -> Result<(), String> {
    while let Some((requirer, alts)) = state.queue.pop_front() {
        let is_root = requirer == "<root>";

        // Fast path: already satisfied by an existing package in `selected`.
        if let Some(sat_name) = find_satisfying_selected(&state.selected, &alts) {
            if is_root && !state.roots.contains(&sat_name) {
                state.roots.push(sat_name.clone());
            }
            // Record concrete version constraints for future compatibility checks.
            for alt in &alts {
                if alt.op.is_some()
                    && (alt.name == sat_name || alt.name.replace('_', "-") == sat_name)
                {
                    let entry = state.constraints.entry(sat_name.clone()).or_default();
                    let mut c = alt.clone();
                    c.name = sat_name.clone();
                    entry.push((requirer.clone(), c));
                }
            }
            continue;
        }

        // Gather ordered candidate (PackageMeta, optional concrete Constraint) choices.
        let candidates = gather_candidates(index, &alts, &state.selected, &state.constraints);
        if candidates.is_empty() {
            return Err(diagnose_failure(index, &requirer, &alts, &state.selected));
        }

        // Single candidate: apply directly without cloning state.
        if candidates.len() == 1 {
            let (meta, concrete_c) = candidates.into_iter().next().unwrap();
            apply_choice(state, &requirer, is_root, meta, concrete_c)?;
            continue;
        }

        // Multiple candidates (OR-deps, multiple versions, or multiple virtual providers):
        // try in deterministic priority order and backtrack on downstream conflict/failure.
        let mut first_err: Option<String> = None;
        for (meta, concrete_c) in candidates {
            if *budget == 0 {
                return Err(first_err.unwrap_or_else(|| {
                    format!(
                        "dependency solver exceeded backtracking limit in {}",
                        index.domain
                    )
                }));
            }
            *budget -= 1;

            let mut branch = state.clone();
            if let Err(e) = apply_choice(&mut branch, &requirer, is_root, meta, concrete_c) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                continue;
            }
            match solve_backtrack(index, &mut branch, budget) {
                Ok(()) => {
                    *state = branch;
                    return Ok(());
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        return Err(
            first_err.unwrap_or_else(|| diagnose_failure(index, &requirer, &alts, &state.selected))
        );
    }
    Ok(())
}

fn apply_choice(
    state: &mut SolverState,
    requirer: &str,
    is_root: bool,
    meta: PackageMeta,
    concrete_c: Option<Constraint>,
) -> Result<(), String> {
    if let Some(conflict_msg) = check_conflicts(&state.selected, &meta, state.scheme) {
        return Err(conflict_msg);
    }

    let pkg_name = meta.name.clone();
    if let Some(c) = concrete_c {
        if c.op.is_some() {
            state
                .constraints
                .entry(pkg_name.clone())
                .or_default()
                .push((requirer.to_string(), c));
        }
    }

    // Verify all existing constraints on `pkg_name` still hold for `meta`.
    if let Some(reqs) = state.constraints.get(&pkg_name) {
        for (req_by, c) in reqs {
            if !c.matches(&meta.version) {
                return Err(format!(
                    "unsatisfiable dependency: '{}' requires {}{}{}, incompatible with {} {}",
                    req_by,
                    c.name,
                    c.op.as_deref().unwrap_or(""),
                    c.version.as_deref().unwrap_or(""),
                    meta.name,
                    meta.version
                ));
            }
        }
    }

    if is_root && !state.roots.contains(&pkg_name) {
        state.roots.push(pkg_name.clone());
    }

    let changed = state
        .selected
        .get(&pkg_name)
        .map(|prev| prev.version != meta.version)
        .unwrap_or(true);
    let deps = meta.depends.clone();
    state.selected.insert(pkg_name.clone(), meta);

    if changed {
        for dep in &deps {
            if dep.starts_with('!') {
                continue;
            }
            let alts = parse_alternatives(dep, state.scheme);
            if !alts.is_empty() {
                state.queue.push_back((pkg_name.clone(), alts));
            }
        }
    }
    Ok(())
}

fn dep_satisfied(selected: &BTreeMap<String, PackageMeta>, alts: &[Constraint]) -> bool {
    find_satisfying_selected(selected, alts).is_some()
}

fn find_satisfying_selected(
    selected: &BTreeMap<String, PackageMeta>,
    alts: &[Constraint],
) -> Option<String> {
    for alt in alts {
        for name in [alt.name.clone(), alt.name.replace('_', "-")] {
            if let Some(sel) = selected.get(&name) {
                if alt.matches(&sel.version) {
                    return Some(sel.name.clone());
                }
            }
        }
        for sel in selected.values() {
            if RegistryIndex::provides_satisfies(sel, alt) {
                return Some(sel.name.clone());
            }
        }
    }
    None
}

fn gather_candidates(
    index: &RegistryIndex,
    alts: &[Constraint],
    selected: &BTreeMap<String, PackageMeta>,
    constraints: &BTreeMap<String, Vec<(String, Constraint)>>,
) -> Vec<(PackageMeta, Option<Constraint>)> {
    let mut out: Vec<(PackageMeta, Option<Constraint>)> = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();

    for alt in alts {
        // 1. Concrete package lookup (exact name, then `_` -> `-`)
        for name in [alt.name.clone(), alt.name.replace('_', "-")] {
            if !index.packages.contains_key(&name) {
                continue;
            }
            let mut req_list: Vec<&Constraint> = Vec::new();
            let mut normalized = alt.clone();
            normalized.name = name.clone();
            req_list.push(&normalized);
            if let Some(existing) = constraints.get(&name) {
                for (_, c) in existing {
                    req_list.push(c);
                }
            }
            for meta in index.get_all_matching(&name, &req_list) {
                if check_conflicts(selected, meta, index.scheme()).is_some() {
                    continue;
                }
                if seen.insert((meta.name.clone(), meta.version.clone())) {
                    out.push((meta.clone(), Some(normalized.clone())));
                }
            }
        }

        // 2. Virtual `provides` lookup (sorted by priority desc, shortest name asc)
        if let Some(providers) = index.provides_map.get(&alt.name) {
            let mut ordered: Vec<&String> = providers.iter().collect();
            ordered.sort_by(|a, b| {
                let pa = index
                    .get_latest(a)
                    .map(|m| m.provider_priority)
                    .unwrap_or(0);
                let pb = index
                    .get_latest(b)
                    .map(|m| m.provider_priority)
                    .unwrap_or(0);
                pb.cmp(&pa)
                    .then_with(|| a.len().cmp(&b.len()))
                    .then_with(|| a.cmp(b))
            });
            for prov in ordered {
                let Some(versions) = index.packages.get(prov) else {
                    continue;
                };
                let mut matching: Vec<&PackageMeta> = versions
                    .iter()
                    .filter(|m| RegistryIndex::provides_satisfies(m, alt))
                    .filter(|m| {
                        constraints
                            .get(&m.name)
                            .map(|cs| cs.iter().all(|(_, c)| c.matches(&m.version)))
                            .unwrap_or(true)
                    })
                    .collect();
                matching.sort_by(|a, b| index.scheme().compare(&b.version, &a.version));
                for meta in matching {
                    if check_conflicts(selected, meta, index.scheme()).is_some() {
                        continue;
                    }
                    if seen.insert((meta.name.clone(), meta.version.clone())) {
                        out.push((meta.clone(), None));
                    }
                }
            }
        }
    }
    out
}

/// Checks bidirectional `Conflicts` / `Breaks` between `candidate` and every already-selected
/// package (both concrete package names and virtual `Provides`).
fn check_conflicts(
    selected: &BTreeMap<String, PackageMeta>,
    candidate: &PackageMeta,
    scheme: Scheme,
) -> Option<String> {
    for other in selected.values() {
        if other.name == candidate.name {
            continue;
        }
        // candidate conflicts with other?
        for spec in &candidate.conflicts {
            let c = Constraint::parse_with(spec, scheme);
            if c.name == candidate.name {
                continue;
            }
            if (other.name == c.name && c.matches(&other.version))
                || RegistryIndex::provides_satisfies(other, &c)
            {
                return Some(format!(
                    "package conflict: {} {} conflicts with/breaks {} {}",
                    candidate.name, candidate.version, other.name, other.version
                ));
            }
        }
        // other conflicts with candidate?
        for spec in &other.conflicts {
            let c = Constraint::parse_with(spec, scheme);
            if c.name == other.name {
                continue;
            }
            if (candidate.name == c.name && c.matches(&candidate.version))
                || RegistryIndex::provides_satisfies(candidate, &c)
            {
                return Some(format!(
                    "package conflict: {} {} conflicts with/breaks {} {}",
                    other.name, other.version, candidate.name, candidate.version
                ));
            }
        }
    }
    None
}

fn diagnose_failure(
    index: &RegistryIndex,
    requirer: &str,
    alts: &[Constraint],
    selected: &BTreeMap<String, PackageMeta>,
) -> String {
    let dep_str: Vec<String> = alts
        .iter()
        .map(|c| {
            format!(
                "{}{}{}",
                c.name,
                c.op.as_deref().unwrap_or(""),
                c.version.as_deref().unwrap_or("")
            )
        })
        .collect();
    let joined = dep_str.join("|");

    // Check if there was a conflict or version mismatch on a concrete candidate for a clearer message.
    for alt in alts {
        for name in [alt.name.clone(), alt.name.replace('_', "-")] {
            if let Some(versions) = index.packages.get(&name) {
                let matching: Vec<&PackageMeta> = versions
                    .iter()
                    .filter(|m| alt.matches(&m.version))
                    .collect();
                if matching.is_empty() {
                    let have: Vec<&str> = versions.iter().map(|m| m.version.as_str()).collect();
                    return format!(
                        "unsatisfiable dependency in {}: '{}' requires {}, available versions of '{}': {}",
                        index.domain,
                        requirer,
                        joined,
                        name,
                        have.join(", ")
                    );
                }
                for m in matching {
                    if let Some(msg) = check_conflicts(selected, m, index.scheme()) {
                        return format!("{} (in {})", msg, index.domain);
                    }
                }
            }
        }
    }

    if requirer == "<root>" {
        let mut msg = format!("no package provides '{}' in {}", joined, index.domain);
        if alts.len() == 1 {
            let hints = crate::lang::span::suggest_similar(
                &alts[0].name,
                index.packages.keys().map(String::as_str),
                3,
            );
            if !hints.is_empty() {
                msg.push_str(&format!(" (did you mean: {}?)", hints.join(", ")));
            }
        }
        msg
    } else {
        format!(
            "while resolving dependency '{}' of '{}': no package satisfies it in {}",
            joined, requirer, index.domain
        )
    }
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
            recommends: Vec::new(),
            provides: Vec::new(),
            provider_priority: 0,
            conflicts: conflicts.iter().map(|s| s.to_string()).collect(),
            essential: false,
            source: None,
            source_version: None,
            alternatives: BTreeMap::new(),
        }
    }

    fn index(pkgs: Vec<PackageMeta>) -> RegistryIndex {
        let mut idx = RegistryIndex::new(AbiDomain {
            provider: "debian".into(),
            release: "trixie".into(),
            arch: "x86_64".into(),
            repos: Default::default(),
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
    fn reselects_compatible_version_when_later_constraint_narrows_range() {
        // `app1` accepts any `libfoo` (initially picks 3.0); `app2` requires `libfoo<3.0`.
        // Backtracking/re-selection should downgrade `libfoo` to 2.5 instead of failing!
        let idx = index(vec![
            pkg("app1", "1.0", &["libfoo>=1.0"], &[]),
            pkg("app2", "1.0", &["libfoo<3.0"], &[]),
            pkg("libfoo", "3.0", &[], &[]),
            pkg("libfoo", "2.5", &[], &[]),
        ]);
        let g = resolve(&idx, &["app1".into(), "app2".into()]).unwrap();
        let foo = g.packages.iter().find(|p| p.name == "libfoo").unwrap();
        assert_eq!(foo.version, "2.5");
    }

    #[test]
    fn backtracks_or_dependency_on_transitive_conflict() {
        // `app` depends on `alt-a|alt-b`. `alt-a` pulls `bad-lib` which conflicts with `core`.
        // Solver must backtrack from `alt-a` and pick `alt-b`.
        let idx = index(vec![
            pkg("app", "1.0", &["alt-a|alt-b"], &[]),
            pkg("core", "1.0", &[], &[]),
            pkg("alt-a", "1.0", &["bad-lib"], &[]),
            pkg("bad-lib", "1.0", &[], &["core"]),
            pkg("alt-b", "1.0", &[], &[]),
        ]);
        let g = resolve(&idx, &["app".into(), "core".into()]).unwrap();
        assert!(g.packages.iter().any(|p| p.name == "alt-b"));
        assert!(g.packages.iter().all(|p| p.name != "alt-a"));
        assert!(g.packages.iter().all(|p| p.name != "bad-lib"));
    }

    #[test]
    fn respects_versioned_provides() {
        let mut old_prov = pkg("provider-old", "1.0", &[], &[]);
        old_prov.provides = vec!["virt-api=1.0".into()];
        let mut new_prov = pkg("provider-new", "2.0", &[], &[]);
        new_prov.provides = vec!["virt-api=2.1".into()];
        let idx = index(vec![
            pkg("consumer", "1.0", &["virt-api>=2.0"], &[]),
            old_prov,
            new_prov,
        ]);
        let g = resolve(&idx, &["consumer".into()]).unwrap();
        assert!(g.packages.iter().any(|p| p.name == "provider-new"));
        assert!(g.packages.iter().all(|p| p.name != "provider-old"));
    }

    #[test]
    fn detects_virtual_conflicts() {
        let mut postfix = pkg("postfix", "3.9", &[], &["mail-transport-agent"]);
        postfix.provides = vec!["mail-transport-agent".into()];
        let mut exim = pkg("exim4", "4.98", &[], &["mail-transport-agent"]);
        exim.provides = vec!["mail-transport-agent".into()];
        let idx = index(vec![postfix, exim]);
        let err = resolve(&idx, &["postfix".into(), "exim4".into()]).unwrap_err();
        assert!(err.contains("conflict"), "{}", err);
    }

    #[test]
    fn includes_recommends_softly_when_enabled() {
        let mut kmod = pkg("kmod", "34-1", &[], &[]);
        kmod.recommends = vec!["libzstd1".into(), "missing-optional".into()];
        let idx = index(vec![kmod, pkg("libzstd1", "1.5", &[], &[])]);

        let without = resolve(&idx, &["kmod".into()]).unwrap();
        assert!(without.packages.iter().all(|p| p.name != "libzstd1"));

        let with = resolve_with_options(
            &idx,
            &["kmod".into()],
            &ResolveOptions {
                include_recommends: true,
            },
        )
        .unwrap();
        assert!(with.packages.iter().any(|p| p.name == "libzstd1"));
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

    #[test]
    fn detects_gpu_abi_packages_accurately() {
        assert!(detect_gpu_abi_packages(["glibc", "jq", "oniguruma"]).is_empty());
        let found = detect_gpu_abi_packages(["glibc", "mesa", "libdrm", "vulkan-icd-loader", "jq"]);
        assert_eq!(found, vec!["libdrm", "mesa", "vulkan-icd-loader"]);
    }

    #[test]
    fn detects_gui_toolkits_and_parses_host_graphics_domain() {
        assert!(detect_gui_or_gpu_packages(["glibc", "ripgrep", "neovim", "curl"]).is_empty());
        let found =
            detect_gui_or_gpu_packages(["glibc", "gtk4", "qt6-base", "libwayland-client", "jq"]);
        assert_eq!(found, vec!["gtk4", "libwayland-client", "qt6-base"]);

        assert_eq!(
            parse_host_graphics_domain("ID=debian\nVERSION_CODENAME=trixie\n", "x86_64").as_deref(),
            Some("debian:trixie:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain(
                "ID=graftos\nPRETTY_NAME=\"GraftOS (Rootstock: debian:trixie:x86_64)\"\n",
                "x86_64"
            )
            .as_deref(),
            Some("debian:trixie:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain("ID=nixos\nVERSION_ID=\"25.05\"\n", "x86_64").as_deref(),
            Some("nixos:25.05:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain("ID=fedora\nVERSION_ID=42\n", "x86_64").as_deref(),
            Some("fedora:42:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain("ID=\"opensuse-tumbleweed\"\n", "x86_64").as_deref(),
            Some("opensuse:tumbleweed:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain("ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n", "x86_64")
                .as_deref(),
            Some("opensuse:15.6:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain("ID=\"void\"\n", "x86_64").as_deref(),
            Some("void:glibc:x86_64")
        );
        assert_eq!(
            parse_host_graphics_domain_with_libc("ID=\"void\"\n", "x86_64", true).as_deref(),
            Some("void:musl:x86_64")
        );
        let musl_tmp = std::env::temp_dir().join(format!("graft-musl-det-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&musl_tmp);
        std::fs::create_dir_all(&musl_tmp).unwrap();
        assert!(!detect_musl_in_dirs(&[musl_tmp.as_path()]));
        std::fs::write(musl_tmp.join("ld-musl-x86_64.so.1"), b"").unwrap();
        assert!(detect_musl_in_dirs(&[musl_tmp.as_path()]));
        let _ = std::fs::remove_dir_all(&musl_tmp);
        assert!(!domain_matches_host_graphics(
            "arch:latest:x86_64",
            Some("nixos:25.05:x86_64")
        ));
        assert!(domain_matches_host_graphics(
            "debian:trixie:x86_64",
            Some("debian:trixie:x86_64")
        ));
    }

    #[test]
    fn explains_shortest_dependency_paths() {
        let idx = index(vec![
            pkg("app", "1.0", &["liba", "libb"], &[]),
            pkg("liba", "1.0", &["libssl"], &[]),
            pkg("libb", "1.0", &["libc"], &[]),
            pkg("libc", "1.0", &["libssl"], &[]),
            pkg("libssl", "3.0", &[], &[]),
        ]);
        let g = resolve(&idx, &["app".into()]).unwrap();
        let paths = explain_dependency_paths(&g, "libssl", 5, Scheme::Dpkg);
        assert!(
            paths.contains(&vec!["app".into(), "liba".into(), "libssl".into()]),
            "{:?}",
            paths
        );
        assert!(explain_dependency_paths(&g, "missing-pkg", 5, Scheme::Dpkg).is_empty());
    }
}
