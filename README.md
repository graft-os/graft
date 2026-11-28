# `graft`

> A next-gen functional package manager in Rust that **grafts existing Linux distro registries** onto a **statically typed functional DSL**, a **Content-Addressed Store (CAS)**, and **zero-patch FHS execution**.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

---

## Why `graft`?

Nix proved that purely functional, declarative environments are the right foundation—but left three big pain points:
1. **Untyped bespoke DSL** with confusing override mechanisms (`rec`, `with`, `override`, `overrideAttrs`, `finalAttrs`, `overlays`) and painful error traces.
2. **Rebuilding the entire world** because ELF binaries must be rewritten with `/nix/store/<hash>` paths (`patchelf`).
3. **Slow monorepo evaluation** without native multi-distro binary reuse.

**Graft** takes a different approach:
- **Keep a dedicated functional DSL—just make it modern.** Static structural types, lazy self-referential open records (`self` / `super`), one unified deep-merge operator (`&`), local module imports, `match` pattern matching, first-class `cmd "..."` templates, and Unison-style canonical AST hashing.
- **Siphon existing distro registries (no recompiling the world).** Pull prebuilt binaries directly from **Alpine Linux** (`.apk`), **Debian** (`.deb`), and **Arch Linux** (`.pkg.tar.zst`) into a file-level deduplicated CAS store pinned by `graft.lock`.
- **Compile-time ABI Domain Safety (`Pkg<Domain>`).** Mixing incompatible libc ecosystems (e.g., Alpine `musl` + Debian `glibc`) in the same FHS environment (`compose [...]`) is rejected **at type-check time**. Wrapping cross-distro tools with `isolate(...)` produces a domain-erased `App` shim so Alpine and Debian binaries run side-by-side in one shell with **zero `patchelf`**.

---

## Architecture

```text
  .graft source (Functional Typed DSL)
        │
        ▼  Parser + Structural Type Checker (Pkg<AbiDomain> phantom types)
        │  Strict Evaluator + Lazy Open Records (self / super / &)
        ▼
  Foreign Registry Siphons ───► Alpine (APKINDEX) │ Debian (Packages.gz) │ Arch (core/extra.db)
        │
        ▼  Unified Transitive Solver (provides / OR-deps) ──► graft.lock
        │
        ▼  Content-Addressed Store (~/.graft/)
           • objects/<2hex>/<sha256>-<mode>  (file-level hardlink deduplication)
           • packages/<pkg-sha256>/          (immutable unpacked archives)
           • envs/<env-sha256>/rootfs/       (zero-copy hardlinked virtual FHS)
           • builds/<input-hash>/out/        (cached custom builds + CA output hash)
        │
        ▼  Zero-Patch FHS Runtime
           bwrap (user+mount ns) ─► unshare --root ─► direct ld-musl/ld-linux fallback
           + isolate(...) shims for cross-distro mixing
```

---

## Language Highlights

### 1. Unified Open Records & Merge (`&`) — No `overrideAttrs` boilerplate
```ml
let basePkg = {
  name = "ripgrep",
  version = "14.1.0",
  tag = "${self.name}-${self.version}",
  flags = ["--release"],
}

-- Overriding `version` automatically recomputes `self.tag`!
let updatedPkg = basePkg & {
  version = "15.0.0",
  flags = super.flags ++ ["--locked"],
}
```

### 2. Compile-Time ABI Domain Safety
```ml
import alpine from registry.alpine { release = "3.21", arch = "x86_64" }
import debian from registry.debian { release = "bookworm", arch = "x86_64" }

-- ❌ Compile-time Type Error! (cannot mix musl & glibc in one FHS)
let broken = compose [ alpine.jq, debian.gcc ]

-- ✅ Safe! Alpine FHS + isolated Debian glibc tool side-by-side
let working = shell {
  env = compose alpine.{ busybox, jq },
  tools = [ isolate debian.mawk ],
}
```

### 3. Local Modules, Pattern Matching & Custom Builds
```ml
import common from "./common.graft"
import alpine from registry.alpine { release = "3.21", arch = "x86_64" }

let default = build {
  name = "feature-report",
  toolchain = compose alpine.{ busybox, jq },
  src = ./data.json,
  run = cmd "jq -r '.project' \"$SRC\" > \"$OUT/REPORT.md\"",
}
```

---

## Quick Start

```bash
# 1. Run unit tests
cargo test

# 2. Evaluate open record overrides & Unison-style canonical AST hashes
cargo run -- eval examples/override.graft --hashes

# 3. Local module imports + pattern matching
cargo run -- eval examples/module_match.graft

# 4. Trigger compile-time ABI domain mismatch error
cargo run -- check examples/type_error.graft

# 5. `nix run`-style direct execution (ad-hoc registry packages, builds, or apps!)
cargo run -- run alpine#jq -- --version
cargo run -- run examples/run_app.graft -- Alice
cargo run -- run examples/run_app.graft#jq -- --version

# 6. `nix develop`-style dev shells (with `hook` / `shellHook`, `-c`, or build toolchains!)
cargo run -- develop examples/devshell.graft
cargo run -- develop examples/devshell.graft -c sh -c 'echo "$GREETING (hook=$GRAFT_HOOK_READY)"'
cargo run -- develop examples/run_app.graft#dev
cargo run -- develop                     # auto-discovers ./graft.graft and loads its build toolchain!
cargo run -- develop alpine#jq,curl      # ad-hoc interactive dev shell

# 7. Mix Alpine (musl) jq + Debian Bookworm (glibc) mawk in ONE pipeline!
cargo run -- run examples/cross_distro.graft -- sh -c 'echo "{\"v\":\"cross-distro\"}" | jq -r .v | mawk "{ print toupper(\$0) }"'

# 8. Run a declarative sandboxed build with CA output hashing
cargo run -- build examples/custom_build.graft

# 9. Self-install `graft` into ~/.graft/profile/bin (or install any package/build!)
cargo run -- self-install
cargo run -- profile list
# Or build & install graft from its self-hosting recipe:
# graft install graft.graft

# 10. Lock & replay offline
cargo run -- lock examples/devshell.graft -o graft.lock
cargo run -- run examples/devshell.graft --locked -- jq --version

# 11. Inspect CAS deduplication stats
cargo run -- store
```

---

## Integrity, Reproducibility & Hermeticity

- **Immutable CAS**: rootfs trees are hardlinked from `objects/`; every writer creates fresh inodes.
  `graft store verify [--repair]` re-hashes all blobs and evicts anything corrupted.
- **Verified indices**: Debian `InRelease` → `Packages.gz` SHA256 chain is always checked; the
  OpenPGP signature is verified with `gpgv` when `GRAFT_DEBIAN_KEYRING` (or the system Debian keyring)
  is available (`GRAFT_REQUIRE_SIGNATURES=1` makes it mandatory).
- **Pinned snapshots**: `registry.debian { release = "trixie@20251101T000000Z" }` resolves against
  `snapshot.debian.org`, so `graft.lock` URLs never disappear after point releases.
- **Real solver**: dpkg version ordering, versioned dependencies (`libc6 (>= 2.36)`), Debian
  `Conflicts`/`Breaks`, virtual packages prefer already-selected providers.
- **Hermetic builds**: build sandboxes have no network by default (`network = true` opts in and is
  cached separately); the unshare fallback mounts the toolchain root read-only.
- Package names that aren't identifiers can be quoted: `arch.{ "wlroots0.20", gcc }`.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
