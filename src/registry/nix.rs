//! `registry.nix`: siphons prebuilt Nix store paths from a binary cache (cache.nixos.org)
//! without needing Nix itself.
//!
//! * Package names are nixpkgs attribute paths (`jq`, `python3Packages.requests`, `jq^man` for
//!   a specific output). A channel (`nixos-unstable`, `nixos-25.05`, optionally pinned with
//!   `@<release>`) names the Hydra evaluation it was cut from (`src-url`); each requested attribute
//!   is looked up in exactly that evaluation, so the store paths are the channel's own binaries.
//! * A package's closure comes from its `.narinfo` `References`, fetched on demand and cached
//!   forever (store paths are immutable). Every narinfo is verified against the binary cache's
//!   ed25519 signing key, and the downloaded NAR is checked against the signed `NarHash`.
//! * NARs are unpacked to `nix/store/<hash>-<name>/` inside the package, plus `usr/bin` symlinks
//!   to the path's `bin/` entries, so a composed environment is an FHS root whose `/nix/store`
//!   holds the whole closure. Nix binaries only reference `/nix/store`, so they run unpatched
//!   in graft's sandboxes: the Nix ABI domain is self-contained and is normally `isolate`d.

use crate::lang::types::AbiDomain;
use crate::registry::solver::ResolvedGraph;
use crate::registry::version::Constraint;
use crate::registry::{cache_is_fresh, http_get_bytes, PackageMeta, RegistryIndex};
use crate::store::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

const DEFAULT_CACHE: &str = "https://cache.nixos.org";
const DEFAULT_PUBLIC_KEY: &str = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";
const NIX_BASE32: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
/// Prefix of the URL fragment that carries the store path and NAR hash through the lockfile.
const FRAGMENT_PREFIX: &str = "#nix:";

/// Output suffixes recognised in store path names.
const KNOWN_OUTPUTS: &[&str] = &[
    "bin",
    "out",
    "dev",
    "man",
    "doc",
    "info",
    "lib",
    "debug",
    "static",
    "devdoc",
    "dist",
    "data",
    "modules",
    "lib32",
    "examples",
    "tools",
    "python",
    "py",
    "terminfo",
    "sandbox",
    "fixup",
    "devman",
    "getent",
    "shared",
    "bootstrap",
    "nc",
    "udev",
    "test",
];

pub fn binary_cache_url() -> String {
    std::env::var("GRAFT_NIX_CACHE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CACHE.to_string())
}

/// Trusted binary cache keys: `GRAFT_NIX_PUBLIC_KEYS` (space separated `name:base64`) or cache.nixos.org's.
fn trusted_keys() -> Vec<(String, [u8; 32])> {
    let raw =
        std::env::var("GRAFT_NIX_PUBLIC_KEYS").unwrap_or_else(|_| DEFAULT_PUBLIC_KEY.to_string());
    raw.split_whitespace()
        .filter_map(|k| {
            let (name, b64) = k.split_once(':')?;
            let bytes = crate::registry::debian::base64_decode_str(b64)?;
            let arr: [u8; 32] = bytes.try_into().ok()?;
            Some((name.to_string(), arr))
        })
        .collect()
}

/// Decodes Nix's base32 (as used in hashes like `sha256:1wbm...`).
pub fn nix_base32_decode(s: &str) -> Option<Vec<u8>> {
    let len = s.len() * 5 / 8;
    let mut out = vec![0u8; len];
    let bytes = s.as_bytes();
    for n in 0..bytes.len() {
        let c = bytes[bytes.len() - 1 - n];
        let digit = NIX_BASE32.iter().position(|&a| a == c)? as u16;
        let b = n * 5;
        let i = b / 8;
        let j = b % 8;
        if i < len {
            out[i] |= (digit << j) as u8;
        }
        let carry = digit >> (8 - j);
        if i + 1 < len {
            out[i + 1] |= carry as u8;
        } else if carry != 0 {
            return None;
        }
    }
    Some(out)
}

/// `sha256:<nix32|hex>` -> lowercase hex digest.
pub fn nix_hash_to_hex(h: &str) -> Option<String> {
    let body = h.strip_prefix("sha256:")?;
    if body.len() == 64 && body.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(body.to_ascii_lowercase());
    }
    let raw = nix_base32_decode(body)?;
    (raw.len() == 32).then(|| hex::encode(raw))
}

/// Splits `0vvp...-jq-1.8.2-bin` into (hash, name).
pub fn split_store_basename(base: &str) -> Option<(&str, &str)> {
    let (hash, name) = base.split_once('-')?;
    (hash.len() == 32 && hash.bytes().all(|c| NIX_BASE32.contains(&c)) && !name.is_empty())
        .then_some((hash, name))
}

/// Nix `builtins.parseDrvName`: the version starts at the first `-` followed by a non-letter.
pub fn parse_drv_name(name: &str) -> (&str, &str) {
    let b = name.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'-' && i + 1 < b.len() && !b[i + 1].is_ascii_alphabetic() {
            return (&name[..i], &name[i + 1..]);
        }
    }
    (name, "")
}

/// Parses a store path name into (pname, version, output).
pub fn parse_path_name(name: &str) -> (String, String, String) {
    let (pname, rest) = parse_drv_name(name);
    let (version, output) = match rest.rsplit_once('-') {
        Some((v, o)) if KNOWN_OUTPUTS.contains(&o) && !v.is_empty() => (v, o),
        _ => (rest, "out"),
    };
    (pname.to_string(), version.to_string(), output.to_string())
}

/// Nix system double for a graft arch.
pub fn nix_system(arch: &str) -> Result<&'static str, String> {
    match arch {
        "x86_64" => Ok("x86_64-linux"),
        "aarch64" => Ok("aarch64-linux"),
        other => Err(format!(
            "registry.nix has no binary cache for arch '{}' (x86_64, aarch64)",
            other
        )),
    }
}

/// Where a channel's `src-url` (the Hydra evaluation it was cut from) lives.
/// `nixos-unstable` / `nixos-25.05` / `nixpkgs-unstable`, optionally pinned to one release with
/// `@<release name>` (e.g. `nixos-unstable@nixos-27.05pre1131287.78cc855faf43`).
/// Returns (url, immutable, hydra job prefix).
fn src_url_location(release: &str) -> Result<(String, bool, &'static str), String> {
    let (channel, pin) = match release.split_once('@') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        _ => (release, None),
    };
    let job_prefix = if channel.starts_with("nixos-") {
        // nixos/trunk-combined and nixos/release-XX.YY expose packages as `nixpkgs.<attr>.<system>`
        "nixpkgs."
    } else if channel.starts_with("nixpkgs-") {
        // nixpkgs/trunk exposes packages as `<attr>.<system>`
        ""
    } else {
        return Err(format!(
            "registry.nix release must be a channel like \"nixos-unstable\", \"nixos-25.05\" or \
             \"nixpkgs-unstable\" (optionally pinned with \"@<release>\"), got '{}'",
            release
        ));
    };
    match pin {
        None => {
            let base = std::env::var("GRAFT_NIX_CHANNELS")
                .ok()
                .map(|s| s.trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://channels.nixos.org".into());
            // The channel URL itself redirects to its current release directory.
            Ok((format!("{}/{}", base, channel), false, job_prefix))
        }
        Some(p) => {
            let series = if channel.starts_with("nixpkgs-") {
                "nixpkgs".to_string()
            } else {
                format!("nixos/{}", channel.trim_start_matches("nixos-"))
            };
            Ok((
                format!("https://releases.nixos.org/{}/{}/src-url", series, p),
                true,
                job_prefix,
            ))
        }
    }
}

/// The Nix "index" is lazy: a channel has ~150k attributes, so instead of downloading the
/// whole universe, `resolve` asks the channel's Hydra evaluation for exactly the requested
/// attributes. Loading only pins the evaluation (`hydra_eval`).
pub fn load_nix_index(
    domain: &AbiDomain,
    cache_dir: &Path,
    refresh: bool,
) -> Result<RegistryIndex, String> {
    nix_system(&domain.arch)?;
    let (url, immutable, _) = src_url_location(&domain.release)?;
    let tag = domain.release.replace(['/', '@', ':'], "_");
    let cache = cache_dir
        .join("indices")
        .join(format!("nix-{}-src-url", tag));
    let eval = if cache_is_fresh(&cache, immutable, refresh) {
        fs::read_to_string(&cache).map_err(|e| format!("read {}: {}", cache.display(), e))?
    } else {
        let src_url = if immutable {
            url.clone()
        } else {
            eprintln!("  [fetch] {}", url);
            let release_dir = redirect_target(&url)?;
            eprintln!(
                "  [nix] {} -> {}",
                domain.release,
                release_dir.rsplit('/').next().unwrap_or("")
            );
            format!("{}/src-url", release_dir.trim_end_matches('/'))
        };
        let bytes = http_get_bytes(&src_url)?;
        let text = String::from_utf8_lossy(&bytes).trim().to_string();
        write_atomic(&cache, text.as_bytes())?;
        text
    };
    let eval = eval.trim();
    if !(eval.starts_with("https://") && eval.contains("/eval/")) {
        return Err(format!(
            "{} does not name a Hydra evaluation (got '{}')",
            url, eval
        ));
    }
    let mut index = RegistryIndex::new(domain.clone());
    index.cache_dir = Some(cache_dir.to_path_buf());
    index.hydra_eval = Some(eval.to_string());
    Ok(index)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        &sha256_hex(bytes)[..8]
    ));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("commit {}: {}", path.display(), e)
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct NarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: String,
    pub file_hash: String,
    pub file_size: u64,
    pub nar_hash: String,
    pub nar_size: u64,
    pub references: Vec<String>,
    pub sigs: Vec<String>,
}

pub fn parse_narinfo(text: &str) -> Result<NarInfo, String> {
    let mut ni = NarInfo {
        store_path: String::new(),
        url: String::new(),
        compression: "bzip2".into(),
        file_hash: String::new(),
        file_size: 0,
        nar_hash: String::new(),
        nar_size: 0,
        references: Vec::new(),
        sigs: Vec::new(),
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once(": ") else {
            continue;
        };
        match k {
            "StorePath" => ni.store_path = v.to_string(),
            "URL" => ni.url = v.to_string(),
            "Compression" => ni.compression = v.to_string(),
            "FileHash" => ni.file_hash = v.to_string(),
            "FileSize" => ni.file_size = v.parse().unwrap_or(0),
            "NarHash" => ni.nar_hash = v.to_string(),
            "NarSize" => ni.nar_size = v.parse().unwrap_or(0),
            "References" => ni.references = v.split_whitespace().map(str::to_string).collect(),
            "Sig" => ni.sigs.push(v.to_string()),
            _ => {}
        }
    }
    if ni.store_path.is_empty() || ni.url.is_empty() || ni.nar_hash.is_empty() {
        return Err("narinfo is missing StorePath, URL or NarHash".into());
    }
    Ok(ni)
}

impl NarInfo {
    /// The message binary caches sign: `1;<path>;<narHash>;<narSize>;<refs as full paths>`.
    pub fn fingerprint(&self) -> String {
        let refs: Vec<String> = self
            .references
            .iter()
            .map(|r| format!("/nix/store/{}", r))
            .collect();
        format!(
            "1;{};{};{};{}",
            self.store_path,
            self.nar_hash,
            self.nar_size,
            refs.join(",")
        )
    }

    pub fn verify(&self, keys: &[(String, [u8; 32])]) -> Result<(), String> {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let fp = self.fingerprint();
        for sig in &self.sigs {
            let Some((name, b64)) = sig.split_once(':') else {
                continue;
            };
            let Some((_, key)) = keys.iter().find(|(n, _)| n == name) else {
                continue;
            };
            let Some(sig_bytes) = crate::registry::debian::base64_decode_str(b64) else {
                continue;
            };
            let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
                continue;
            };
            let Ok(vk) = VerifyingKey::from_bytes(key) else {
                continue;
            };
            if vk
                .verify(fp.as_bytes(), &Signature::from_bytes(&sig_arr))
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(format!(
            "no trusted signature on narinfo for {} (trusted keys: {}; set GRAFT_NIX_PUBLIC_KEYS for other caches)",
            self.store_path,
            keys.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
        ))
    }

    fn basename(&self) -> &str {
        self.store_path.trim_start_matches("/nix/store/")
    }
}

/// Fetches (or loads the cached, previously verified) narinfo for a store path basename.
fn fetch_narinfo(
    base: &str,
    cache_dir: &Path,
    keys: &[(String, [u8; 32])],
) -> Result<NarInfo, String> {
    let (hash, _) =
        split_store_basename(base).ok_or_else(|| format!("invalid store path '{}'", base))?;
    let cache_file = cache_dir
        .join("indices")
        .join("nix-narinfo")
        .join(format!("{}.narinfo", hash));
    if let Ok(text) = fs::read_to_string(&cache_file) {
        if let Ok(ni) = parse_narinfo(&text) {
            if ni.basename() == base && ni.verify(keys).is_ok() {
                return Ok(ni);
            }
        }
    }
    let url = format!("{}/{}.narinfo", binary_cache_url(), hash);
    let bytes = http_get_bytes(&url).map_err(|e| {
        if e.starts_with("HTTP 404") {
            format!(
                "/nix/store/{} is not in the binary cache {} (not built by Hydra?)",
                base,
                binary_cache_url()
            )
        } else {
            e
        }
    })?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let ni = parse_narinfo(&text)?;
    if ni.basename() != base {
        return Err(format!(
            "narinfo {} describes {}, expected /nix/store/{}",
            url, ni.store_path, base
        ));
    }
    ni.verify(keys)?;
    write_atomic(&cache_file, text.as_bytes())?;
    Ok(ni)
}

/// Splits a requested package into (attribute, output, version constraint):
/// `jq`, `jq^man`, `python3Packages.requests`, `"jq>=1.8"`.
fn parse_request(req: &str) -> (String, Option<String>, Constraint) {
    let c = Constraint::parse(req);
    let (attr, output) = match c.name.split_once('^') {
        Some((a, o)) => (a.to_string(), Some(o.to_string())),
        None => (c.name.clone(), None),
    };
    (attr, output, c)
}

/// Asks the channel's Hydra evaluation which store path `attr` built to (cached forever per eval).
fn hydra_lookup(
    eval: &str,
    job_prefix: &str,
    attr: &str,
    system: &str,
    cache_dir: &Path,
) -> Result<serde_json::Value, String> {
    let eval_id = eval.rsplit('/').next().unwrap_or(eval);
    let job = format!("{}{}.{}", job_prefix, attr, system);
    if job.contains(['/', '?', '#', ' ']) {
        return Err(format!("invalid nixpkgs attribute '{}'", attr));
    }
    let cache_file = cache_dir
        .join("indices")
        .join("nix-hydra")
        .join(eval_id)
        .join(format!("{}.json", job));
    if let Ok(text) = fs::read_to_string(&cache_file) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            return Ok(v);
        }
    }
    let url = format!("{}/job/{}", eval, job);
    eprintln!("  [hydra] {}", url);
    let bytes = http_get_json(&url).map_err(|e| {
        if e.starts_with("HTTP 404") {
            format!(
                "nixpkgs attribute '{}' was not built for {} in {} (not a Hydra job; check the attribute name)",
                attr, system, eval
            )
        } else {
            e
        }
    })?;
    let v: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid Hydra JSON from {}: {}", url, e))?;
    if v.get("buildoutputs").is_none() {
        return Err(format!("Hydra returned no build outputs for {}", url));
    }
    if v.get("buildstatus").and_then(|s| s.as_i64()) != Some(0) {
        return Err(format!(
            "nixpkgs attribute '{}' failed to build on Hydra for {} (no binary available)",
            attr, system
        ));
    }
    write_atomic(&cache_file, &bytes)?;
    Ok(v)
}

/// Returns the `Location` a channel URL redirects to (its current release directory).
fn redirect_target(url: &str) -> Result<String, String> {
    if crate::registry::is_offline() {
        return Err(format!(
            "offline mode (GRAFT_OFFLINE=1): refused network fetch for {}",
            url
        ));
    }
    let agent = crate::registry::http_agent_no_redirect();
    let resp = match agent.head(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(format!("HTTP {} fetching {}", code, url)),
        Err(e) => return Err(format!("HTTP error fetching {}: {}", url, e)),
    };
    match resp.header("location") {
        Some(loc) if (300..400).contains(&resp.status()) => Ok(loc.to_string()),
        _ => Err(format!(
            "{} did not redirect to a release (HTTP {}); is the channel name right?",
            url,
            resp.status()
        )),
    }
}

fn http_get_json(url: &str) -> Result<Vec<u8>, String> {
    if crate::registry::is_offline() {
        return Err(format!(
            "offline mode (GRAFT_OFFLINE=1): refused network fetch for {}",
            url
        ));
    }
    let agent = crate::registry::http_agent();
    let mut last = String::new();
    for attempt in 0..3u64 {
        match agent.get(url).set("Accept", "application/json").call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                resp.into_reader()
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("error reading {}: {}", url, e))?;
                return Ok(buf);
            }
            Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) && code != 429 => {
                return Err(format!("HTTP {} fetching {}", code, url));
            }
            Err(e) => last = format!("HTTP error fetching {}: {}", url, e),
        }
        std::thread::sleep(std::time::Duration::from_millis(500 << attempt));
    }
    Err(last)
}

/// Resolves one requested package to (graph name, store path basename).
fn pick_root(
    index: &RegistryIndex,
    req: &str,
    cache_dir: &Path,
) -> Result<(String, String), String> {
    let (attr, output, c) = parse_request(req);
    // Escape hatch: a literal store path (`nix."0vvp...-jq-1.8.2-bin"`).
    if let Some((_, name)) = split_store_basename(attr.trim_start_matches("/nix/store/")) {
        let (pname, _, _) = parse_path_name(name);
        return Ok((pname, attr.trim_start_matches("/nix/store/").to_string()));
    }
    let eval = index
        .hydra_eval
        .as_deref()
        .ok_or_else(|| "nix index was not loaded with a Hydra evaluation".to_string())?;
    let (_, _, job_prefix) = src_url_location(&index.domain.release)?;
    let system = nix_system(&index.domain.arch)?;
    let build = hydra_lookup(eval, job_prefix, &attr, system, cache_dir)?;
    let outputs = build["buildoutputs"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let chosen = match &output {
        Some(o) => o.clone(),
        None if outputs.contains_key("bin") => "bin".to_string(),
        None => "out".to_string(),
    };
    let path = outputs
        .get(&chosen)
        .and_then(|o| o["path"].as_str())
        .ok_or_else(|| {
            format!(
                "nixpkgs attribute '{}' has no output '{}' (outputs: {})",
                attr,
                chosen,
                outputs.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })?;
    let base = path.trim_start_matches("/nix/store/").to_string();
    if c.op.is_some() {
        let nixname = build["nixname"].as_str().unwrap_or("");
        let (_, ver) = parse_drv_name(nixname);
        if !c.matches(ver) {
            return Err(format!(
                "nixpkgs attribute '{}' is version {} in {}, which does not satisfy '{}'",
                attr, ver, index.domain, req
            ));
        }
    }
    let name = match output {
        Some(_) => c.name.clone(),
        None => attr,
    };
    Ok((name, base))
}

/// Resolves requested Nix packages to their full store path closures.
pub fn resolve(index: &RegistryIndex, requested: &[String]) -> Result<ResolvedGraph, String> {
    let cache_dir = index
        .cache_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("graft-nix-cache"));
    let keys = trusted_keys();
    if keys.is_empty() {
        return Err("GRAFT_NIX_PUBLIC_KEYS contains no valid `name:base64` ed25519 keys".into());
    }

    // basename -> package name in the resolved graph (roots keep the requested name).
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    let mut roots = Vec::new();
    let picked: Vec<Result<(String, String), String>> = std::thread::scope(|s| {
        let handles: Vec<_> = requested
            .iter()
            .map(|req| {
                let cache_dir = &cache_dir;
                s.spawn(move || pick_root(index, req, cache_dir))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("nix lookup worker panicked".into()))
            })
            .collect()
    });
    for r in picked {
        let (name, base) = r?;
        names.entry(base).or_insert_with(|| name.clone());
        taken.insert(name.clone());
        if !roots.contains(&name) {
            roots.push(name);
        }
    }

    // Breadth-first narinfo walk, fetching each frontier in parallel.
    let mut infos: BTreeMap<String, NarInfo> = BTreeMap::new();
    let mut frontier: Vec<String> = names.keys().cloned().collect();
    while !frontier.is_empty() {
        let fetched: Vec<Result<NarInfo, String>> = std::thread::scope(|s| {
            frontier
                .chunks(frontier.len().div_ceil(16).max(1))
                .map(|chunk| {
                    let cache_dir = &cache_dir;
                    let keys = &keys;
                    s.spawn(move || {
                        chunk
                            .iter()
                            .map(|b| fetch_narinfo(b, cache_dir, keys))
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .flat_map(|h| {
                    h.join()
                        .unwrap_or_else(|_| vec![Err("narinfo worker panicked".into())])
                })
                .collect()
        });
        let mut next = BTreeSet::new();
        for r in fetched {
            let ni = r?;
            for dep in &ni.references {
                if !infos.contains_key(dep) && !names.contains_key(dep) && dep != ni.basename() {
                    next.insert(dep.clone());
                }
            }
            infos.insert(ni.basename().to_string(), ni);
        }
        for b in &next {
            let name = dep_name(b, &taken);
            taken.insert(name.clone());
            names.insert(b.clone(), name);
        }
        frontier = next
            .into_iter()
            .filter(|b| !infos.contains_key(b))
            .collect();
    }

    let cache = binary_cache_url();
    let mut packages: Vec<PackageMeta> = infos
        .values()
        .map(|ni| {
            let base = ni.basename();
            let (_, pname_ver) = split_store_basename(base).unwrap_or(("", base));
            let (_, ver, _) = parse_path_name(pname_ver);
            let nar_hex = nix_hash_to_hex(&ni.nar_hash).unwrap_or_default();
            PackageMeta {
                name: names[base].clone(),
                version: if ver.is_empty() { "0".into() } else { ver },
                arch: "x86_64-linux".into(),
                description: ni.store_path.clone(),
                license: String::new(),
                size: ni.file_size,
                installed_size: ni.nar_size,
                upstream_checksum: nix_hash_to_hex(&ni.file_hash).unwrap_or_default(),
                download_url: format!(
                    "{}/{}{}{}:{}",
                    cache, ni.url, FRAGMENT_PREFIX, base, nar_hex
                ),
                depends: ni
                    .references
                    .iter()
                    .filter(|r| r.as_str() != base)
                    .map(|r| names.get(r).cloned().unwrap_or_else(|| r.clone()))
                    .collect(),
                recommends: Vec::new(),
                provides: Vec::new(),
                provider_priority: 0,
                conflicts: Vec::new(),
                essential: false,
                source: None,
                source_version: None,
            }
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ResolvedGraph { packages, roots })
}

/// Readable, unique graph name for a dependency path: `glibc`, `oniguruma-lib`, falling back
/// to a hash-qualified name when two paths share it (e.g. two glibc builds in one closure).
fn dep_name(base: &str, taken: &BTreeSet<String>) -> String {
    let Some((hash, name)) = split_store_basename(base) else {
        return base.to_string();
    };
    let (pname, _, output) = parse_path_name(name);
    let short = if output == "out" {
        pname.clone()
    } else {
        format!("{}-{}", pname, output)
    };
    if !taken.contains(&short) {
        return short;
    }
    let with_output = format!("{}-{}", pname, output);
    if !taken.contains(&with_output) {
        return with_output;
    }
    format!("{}-{}", short, &hash[..8])
}

/// `https://cache/nar/x.nar.zst#nix:<basename>:<narhash hex>` -> (basename, nar hex).
pub fn parse_nar_url(url: &str) -> Option<(&str, &str)> {
    let (_, frag) = url.split_once(FRAGMENT_PREFIX)?;
    let (base, hash) = frag.rsplit_once(':')?;
    split_store_basename(base)?;
    Some((base, hash))
}

pub fn is_nar_url(url: &str) -> bool {
    url.contains(FRAGMENT_PREFIX)
}

/// Decompresses a downloaded NAR, verifies its signed `NarHash`, and converts it into a tar
/// stream laid out as `nix/store/<basename>/...` plus `usr/bin/<x> -> /nix/store/<basename>/bin/<x>`.
pub fn nar_download_to_tar(url: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let (base, nar_hex) =
        parse_nar_url(url).ok_or_else(|| format!("malformed nix NAR url '{}'", url))?;
    let path_part = url.split('#').next().unwrap_or(url);
    let nar = if path_part.ends_with(".zst") {
        let mut out = Vec::new();
        ruzstd::StreamingDecoder::new(Cursor::new(bytes))
            .map_err(|e| format!("zstd init error: {}", e))?
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd decode error: {}", e))?;
        out
    } else if path_part.ends_with(".xz") {
        let mut out = Vec::new();
        lzma_rs::xz_decompress(&mut Cursor::new(bytes), &mut out)
            .map_err(|e| format!("xz decode error: {}", e))?;
        out
    } else if path_part.ends_with(".nar") {
        bytes.to_vec()
    } else {
        return Err(format!(
            "unsupported NAR compression for '{}' (zstd, xz or none)",
            path_part
        ));
    };
    let got = sha256_hex(&nar);
    if !nar_hex.is_empty() && got != nar_hex {
        return Err(format!(
            "NarHash mismatch for /nix/store/{}: signed {}, got {}",
            base, nar_hex, got
        ));
    }
    nar_to_tar(&nar, base)
}

enum NarNode {
    File { executable: bool, contents: Vec<u8> },
    Symlink(String),
    Dir(Vec<(String, NarNode)>),
}

struct NarReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> NarReader<'a> {
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        if self.pos + 8 > self.buf.len() {
            return Err("truncated NAR".into());
        }
        let len = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap()) as usize;
        self.pos += 8;
        let padded = len.div_ceil(8) * 8;
        if self.pos + padded > self.buf.len() {
            return Err("truncated NAR".into());
        }
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += padded;
        Ok(out)
    }

    fn str(&mut self) -> Result<&'a str, String> {
        std::str::from_utf8(self.bytes()?).map_err(|_| "non-UTF-8 token in NAR".to_string())
    }

    fn expect(&mut self, tok: &str) -> Result<(), String> {
        let got = self.str()?;
        if got != tok {
            return Err(format!("malformed NAR: expected '{}', got '{}'", tok, got));
        }
        Ok(())
    }

    fn node(&mut self, depth: usize) -> Result<NarNode, String> {
        if depth > 256 {
            return Err("NAR nesting too deep".into());
        }
        self.expect("(")?;
        self.expect("type")?;
        let node = match self.str()? {
            "regular" => {
                let mut executable = false;
                let mut tok = self.str()?;
                if tok == "executable" {
                    self.expect("")?;
                    executable = true;
                    tok = self.str()?;
                }
                if tok != "contents" {
                    return Err(format!("malformed NAR: expected 'contents', got '{}'", tok));
                }
                let contents = self.bytes()?.to_vec();
                self.expect(")")?;
                NarNode::File {
                    executable,
                    contents,
                }
            }
            "symlink" => {
                self.expect("target")?;
                let t = self.str()?.to_string();
                self.expect(")")?;
                NarNode::Symlink(t)
            }
            "directory" => {
                let mut entries = Vec::new();
                loop {
                    match self.str()? {
                        ")" => break,
                        "entry" => {
                            self.expect("(")?;
                            self.expect("name")?;
                            let name = self.str()?.to_string();
                            if name.is_empty()
                                || name == "."
                                || name == ".."
                                || name.contains('/')
                                || name.contains('\0')
                            {
                                return Err(format!("unsafe NAR entry name '{}'", name));
                            }
                            self.expect("node")?;
                            let child = self.node(depth + 1)?;
                            self.expect(")")?;
                            entries.push((name, child));
                        }
                        other => return Err(format!("malformed NAR directory token '{}'", other)),
                    }
                }
                NarNode::Dir(entries)
            }
            other => return Err(format!("unknown NAR node type '{}'", other)),
        };
        Ok(node)
    }
}

pub fn nar_to_tar(nar: &[u8], base: &str) -> Result<Vec<u8>, String> {
    let mut r = NarReader { buf: nar, pos: 0 };
    r.expect("nix-archive-1")?;
    let root = r.node(0)?;

    let mut builder = tar::Builder::new(Vec::new());
    let root_rel = PathBuf::from("nix/store").join(base);
    for d in ["nix", "nix/store"] {
        append_dir(&mut builder, Path::new(d))?;
    }
    append_node(&mut builder, &root_rel, &root)?;

    // Expose the path's own executables on the FHS `PATH`.
    if let NarNode::Dir(entries) = &root {
        for sub in ["bin", "sbin"] {
            if let Some((_, NarNode::Dir(bins))) = entries.iter().find(|(n, _)| n == sub) {
                append_dir(&mut builder, Path::new("usr"))?;
                append_dir(&mut builder, Path::new("usr/bin"))?;
                for (name, _) in bins {
                    let target = format!("/nix/store/{}/{}/{}", base, sub, name);
                    append_symlink(&mut builder, &Path::new("usr/bin").join(name), &target)?;
                }
            }
        }
    }
    builder
        .into_inner()
        .map_err(|e| format!("tar finish: {}", e))
}

fn header(kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(1);
    h
}

fn append_dir(b: &mut tar::Builder<Vec<u8>>, p: &Path) -> Result<(), String> {
    let mut h = header(tar::EntryType::Directory, 0o555, 0);
    b.append_data(&mut h, p, std::io::empty())
        .map_err(|e| format!("tar dir {}: {}", p.display(), e))
}

fn append_symlink(b: &mut tar::Builder<Vec<u8>>, p: &Path, target: &str) -> Result<(), String> {
    let mut h = header(tar::EntryType::Symlink, 0o777, 0);
    b.append_link(&mut h, p, target)
        .map_err(|e| format!("tar symlink {}: {}", p.display(), e))
}

fn append_node(b: &mut tar::Builder<Vec<u8>>, p: &Path, node: &NarNode) -> Result<(), String> {
    match node {
        NarNode::File {
            executable,
            contents,
        } => {
            let mut h = header(
                tar::EntryType::Regular,
                if *executable { 0o555 } else { 0o444 },
                contents.len() as u64,
            );
            b.append_data(&mut h, p, contents.as_slice())
                .map_err(|e| format!("tar file {}: {}", p.display(), e))
        }
        NarNode::Symlink(t) => append_symlink(b, p, t),
        NarNode::Dir(entries) => {
            append_dir(b, p)?;
            for (name, child) in entries {
                append_node(b, &p.join(name), child)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_and_hash_conversion() {
        // `nix hash convert --to base16 sha256:1wbmkzlwibciq5nmnnsyyn9z20k60rwcf2nmn6q6xad0fysr8jqb`
        let hex =
            nix_hash_to_hex("sha256:1wbmkzlwibciq5nmnnsyyn9z20k60rwcf2nmn6q6xad0fysr8jqb").unwrap();
        assert_eq!(hex.len(), 64);
        assert_eq!(nix_hash_to_hex(&format!("sha256:{}", hex)).unwrap(), hex);
        // Round trip through an encoder.
        let raw = hex::decode(&hex).unwrap();
        assert_eq!(
            nix_base32_encode(&raw),
            "1wbmkzlwibciq5nmnnsyyn9z20k60rwcf2nmn6q6xad0fysr8jqb"
        );
        assert!(nix_base32_decode("e!!").is_none());
    }

    fn nix_base32_encode(bytes: &[u8]) -> String {
        let len = (bytes.len() * 8).div_ceil(5);
        let mut s = String::new();
        for n in (0..len).rev() {
            let b = n * 5;
            let i = b / 8;
            let j = b % 8;
            let c = (bytes[i] as u16 >> j)
                | if i + 1 < bytes.len() {
                    (bytes[i + 1] as u16) << (8 - j)
                } else {
                    0
                };
            s.push(NIX_BASE32[(c & 0x1f) as usize] as char);
        }
        s
    }

    #[test]
    fn store_path_names_parse_like_nix() {
        assert_eq!(
            parse_path_name("jq-1.8.2-bin"),
            ("jq".into(), "1.8.2".into(), "bin".into())
        );
        assert_eq!(
            parse_path_name("jq-1.8.2"),
            ("jq".into(), "1.8.2".into(), "out".into())
        );
        assert_eq!(
            parse_path_name("glibc-2.44-57"),
            ("glibc".into(), "2.44-57".into(), "out".into())
        );
        assert_eq!(
            parse_path_name("oniguruma-6.9.10-lib"),
            ("oniguruma".into(), "6.9.10".into(), "lib".into())
        );
        assert_eq!(
            parse_path_name("python3.13-jq-1.13.0-dist"),
            ("python3.13-jq".into(), "1.13.0".into(), "dist".into())
        );
        assert_eq!(
            parse_path_name("tree-sitter-zig-1.1.2-unstable-2025-09-10"),
            (
                "tree-sitter-zig".into(),
                "1.1.2-unstable-2025-09-10".into(),
                "out".into()
            )
        );
        assert_eq!(parse_drv_name("hello"), ("hello", ""));
        assert!(split_store_basename("0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin").is_some());
        assert!(split_store_basename("short-jq").is_none());
    }

    const JQ_BIN: &str = "StorePath: /nix/store/0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin
URL: nar/170dvad2jnqk5g589xd6l2m6cypbjwg9jhrvn3rbwk2b00r2x29c.nar.zst
Compression: zstd
FileHash: sha256:0ys6q10igwdmcqqvwc45is8q3jxaymq7673w9bc2vh1w6xkbcdai
FileSize: 10990
NarHash: sha256:170dvad2jnqk5g589xd6l2m6cypbjwg9jhrvn3rbwk2b00r2x29c
NarSize: 35680
References: 0npvzld02rhg4b3fwyliggd8n2ibkxyn-jq-1.8.2 0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin 754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57 mn2bahnyi5xrjsf1a0m8c2dijzzv2wml-oniguruma-6.9.10-lib
Deriver: 5c9g00v8bsa7nh8hy7jc0akirfxp04i4-jq-1.8.2.drv
Sig: cache.nixos.org-1:ixVHiX6p79Oa7Hb9JRCKhXUj3VKHXSNzo8Oj7GvHrpF81ZxEFl6IfttSykgsYUNQ2AP6tpoA3g3qZWADBW1vBQ==
";

    #[test]
    fn narinfo_signature_verifies_and_rejects_tampering() {
        let keys = trusted_keys();
        let ni = parse_narinfo(JQ_BIN).unwrap();
        assert_eq!(ni.references.len(), 4);
        ni.verify(&keys)
            .expect("real cache.nixos.org signature must verify");

        let mut forged = ni.clone();
        forged.nar_hash = "sha256:0000000000000000000000000000000000000000000000000000".into();
        assert!(forged.verify(&keys).is_err());
        let mut extra_ref = ni.clone();
        extra_ref
            .references
            .push("00000000000000000000000000000000-evil".into());
        assert!(extra_ref.verify(&keys).is_err());
    }

    fn nar_str(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s);
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
    }

    #[test]
    fn nar_converts_to_store_tree_with_bin_links() {
        let mut nar = Vec::new();
        for t in [
            &b"nix-archive-1"[..],
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"bin",
            b"node",
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"hello",
            b"node",
            b"(",
            b"type",
            b"regular",
            b"executable",
            b"",
            b"contents",
        ] {
            nar_str(&mut nar, t);
        }
        nar_str(&mut nar, b"#!/bin/sh\necho hi\n");
        for t in [
            &b")"[..],
            b")",
            b")",
            b")",
            b"entry",
            b"(",
            b"name",
            b"lib",
            b"node",
            b"(",
            b"type",
            b"symlink",
            b"target",
            b"/nix/store/x",
            b")",
            b")",
            b")",
        ] {
            nar_str(&mut nar, t);
        }
        let base = "0vvpq4547vfdln9nqsxvk8fmhvjl72np-hello-1.0";
        let tar_bytes = nar_to_tar(&nar, base).unwrap();
        let mut ar = tar::Archive::new(Cursor::new(tar_bytes));
        let mut seen = BTreeMap::new();
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().to_string();
            let link = e
                .link_name()
                .unwrap()
                .map(|l| l.to_string_lossy().to_string());
            seen.insert(p, (e.header().mode().unwrap(), link));
        }
        let exe = format!("nix/store/{}/bin/hello", base);
        assert_eq!(seen[&exe].0, 0o555);
        assert_eq!(
            seen["usr/bin/hello"].1.as_deref(),
            Some(format!("/nix/store/{}/bin/hello", base).as_str())
        );
        assert_eq!(
            seen[&format!("nix/store/{}/lib", base)].1.as_deref(),
            Some("/nix/store/x")
        );

        // Unsafe names are refused.
        let mut evil = Vec::new();
        for t in [
            &b"nix-archive-1"[..],
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"..",
            b"node",
        ] {
            nar_str(&mut evil, t);
        }
        assert!(nar_to_tar(&evil, base).is_err());
    }

    #[test]
    fn nar_urls_and_pins() {
        let u = "https://cache.nixos.org/nar/abc.nar.zst#nix:0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin:deadbeef";
        assert_eq!(
            parse_nar_url(u),
            Some(("0vvpq4547vfdln9nqsxvk8fmhvjl72np-jq-1.8.2-bin", "deadbeef"))
        );
        assert!(is_nar_url(u));
        let (u, imm, prefix) = src_url_location("nixos-unstable").unwrap();
        assert!(u.ends_with("/nixos-unstable") && !imm && prefix == "nixpkgs.");
        let (pinned, immutable, _) =
            src_url_location("nixos-25.05@nixos-25.05.813814.ac62194c3917").unwrap();
        assert!(immutable);
        assert_eq!(
            pinned,
            "https://releases.nixos.org/nixos/25.05/nixos-25.05.813814.ac62194c3917/src-url"
        );
        assert_eq!(src_url_location("nixpkgs-unstable").unwrap().2, "");
        assert!(src_url_location("trixie").is_err());
        let (a, o, _) = parse_request("jq^man");
        assert_eq!((a.as_str(), o.as_deref()), ("jq", Some("man")));
        let (a, o, c) = parse_request("python3Packages.requests>=2");
        assert_eq!(
            (a.as_str(), o, c.op.is_some()),
            ("python3Packages.requests", None, true)
        );
        let mut taken = BTreeSet::new();
        taken.insert("glibc".to_string());
        taken.insert("glibc-out".to_string());
        assert_eq!(
            dep_name("754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57", &taken),
            "glibc-754mnxii"
        );
        assert_eq!(
            dep_name(
                "mn2bahnyi5xrjsf1a0m8c2dijzzv2wml-oniguruma-6.9.10-lib",
                &taken
            ),
            "oniguruma-lib"
        );
    }
}
