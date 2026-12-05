# `graft`

> A functional package manager in Rust that **grafts Debian (and optional Arch/Alpine) registries** onto a **statically typed functional DSL**, a **read-only Content-Addressed Store (CAS)**, and **zero-patch FHS sandboxes**.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

---

## Why `graft`?

Nix proved that purely functional, declarative environments are the right foundation—but left three big pain points:
1. **Untyped bespoke DSL** with confusing override mechanisms (`rec`, `with`, `override`, `overrideAttrs`, `finalAttrs`, `overlays`) and painful error traces.
2. **Rebuilding the entire world** because ELF binaries must be rewritten with `/nix/store/<hash>` paths (`patchelf`).
3. **Slow monorepo evaluation** without native binary reuse from stable upstream distributions.

**Graft** takes a different approach:
- **Modern statically typed functional DSL.** Structural types, lazy self-referential open records (`self` / `super`), one unified deep-merge operator (`&`), local module imports, `match` pattern matching, data-last `|>` pipelines, dedented multiline `"""..."""` strings, first-class `cmd "..."` templates, string/list/record builtins (`map`, `filter`, `any`, `all`, `foldl`, `range`, `optionals`, `sort`, `reverse`, `head`, `tail`, `unique`, `flatten`, `contains`, `has`, `getOr`, `keys`, `values`, `fromEntries`, `mapValues`, `split`, `join`, `replace`, `trim`, `upper`, `lower`), call-site checking of unannotated lambdas (`map(\x -> x + 1, ["a"])` is a compile-time error), multi-error `graft check`, and Unison-style canonical AST hashing.
- **Debian-first binary siphoning (no recompiling the world).** Pull prebuilt binaries from **Debian 13 (`trixie`)** (with automatic `-updates` & `-security` support, plus **Arch Linux**, **Alpine Linux**, **Fedora**, **openSUSE**, and **Void Linux** providers) into a kernel-enforced read-only, file-level deduplicated CAS store pinned by `graft.lock`.
- **Borrow from every ecosystem, still without rebuilding it.** Third-party apt repositories (Docker, VS Code, NVIDIA, PPAs) and pacman repositories (Chaotic-AUR) layer onto a registry with `repos = [...]` (signature-verified with the vendor's key); **Ubuntu** and **CachyOS** (x86-64-v3/v4 optimized, over Arch) are first-class registries; **`registry.nix`** siphons signed prebuilt store paths from cache.nixos.org *without Nix installed*; **`pkgbuild { ... }`** builds vendored AUR or official Arch `PKGBUILD`s with `makepkg` in a sandboxed toolchain resolved from their `.SRCINFO`; and **`archive { ... }` / `github { ... }`** stream-fetch SHA-256-pinned (and optional `gpgv`-signed) prebuilt `.tar.zst`/`.tar.xz`/`.tar.gz` release tarballs straight into the CAS.
- **Compile-time ABI Domain Safety (`Pkg<Domain>`).** Mixing incompatible ecosystems (e.g., Debian `glibc` + Arch `glibc` or Alpine `musl`) in the same FHS environment (`compose [...]`) is rejected **at type-check time**. Wrapping foreign CLI tools with `isolate(...)` produces a domain-erased `App` shim so CLI tools run side-by-side with **zero `patchelf`** (for GPU/Mesa/GUI apps, stay within your primary ABI domain or build with your primary toolchain).

📖 **Language reference:** [docs/language.md](docs/language.md) — syntax, types, records/`self`/`super`, every builtin, and tooling.

📖 **Machine record:** [docs/world.md](docs/world.md) — `graft status` / `add` / `adopt` / `apply`: install with ordinary commands (apt, dnf, cargo, Node.js, `npm install -g`, self-updating tools like rustup or Claude Code) and graft writes down what you asked for.

---

## Architecture

```text
  .graft source (Functional Typed DSL)
        │
        ▼  Parser + Structural Type Checker (Pkg<AbiDomain> phantom types)
        │  Strict Evaluator + Lazy Open Records (self / super / &)
        ▼
  Upstream Registry Siphons ───► Debian (InRelease + Packages.gz + updates/security)
                                 │ Arch (core/extra/multilib.db) │ Alpine (APKINDEX)
        │
        ▼  Constraint-Aware Backtracking Solver (OR-deps, versioned provides, conflicts) ──► graft.lock
        │
        ▼  Read-Only Content-Addressed Store (~/.graft/)
           • objects/<2hex>/<sha256>-<ro-mode>  (0444/0555 kernel-immutable hardlink blobs)
           • packages/<pkg-sha256>/             (immutable unpacked archives)
           • envs/<env-sha256>/rootfs/          (zero-copy hardlinked virtual FHS)
           • builds/<input-hash>/out/           (cached hermetic builds + CA output hash)
        │
        ▼  Zero-Patch FHS Runtime
           bwrap (user+mount ns) ─► unshare (ro-bind rootfs + tmpfs /tmp,/var/tmp,/dev + /work)
           ─► direct ld-linux/ld-musl fallback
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
import debian from registry.debian { release = "trixie", arch = "x86_64" }
import arch   from registry.arch   { release = "latest", arch = "x86_64" }

-- ❌ Compile-time Type Error! (cannot mix incompatible ABI domains in one FHS)
let broken = compose [ debian.jq, arch.gcc ]

-- ✅ Safe! Debian Trixie FHS + isolated Arch CLI tool side-by-side
let working = shell {
  env = compose debian.{ bash, coreutils, mawk },
  tools = [ isolate arch.jq ],
}
```

### 3. Local Modules, Pattern Matching & Custom Builds
```ml
import common from "./common.graft"
import debian from registry.debian { release = "trixie", arch = "x86_64" }

let default = build {
  name = "feature-report",
  toolchain = compose debian.{ bash, coreutils, jq },
  src = ./data.json,
  run = cmd "jq -r '.project' \"$SRC\" > \"$OUT/REPORT.md\"",
}
```

### 4. Third-party repos, Nix, CachyOS and PKGBUILDs
```ml
import debian  from registry.debian {
  repos = [{ name = "docker", url = "https://download.docker.com/linux/debian",
             suite = "trixie", components = ["stable"], key = ./keys/docker.asc }],
}
import nix     from registry.nix { release = "nixos-unstable" }
import cachyos from registry.cachyos { release = "v3" }
import arch    from registry.arch {}

let default = shell {
  env = compose debian.{ bash, coreutils, docker-ce-cli },   -- Debian + Docker's apt repo
  tools = [ isolate nix.ripgrep, isolate cachyos.fastfetch ], -- Nix + CachyOS binaries
}

-- `graft pkgbuild fetch aur:yay-bin` vendors the recipe into ./pkgbuilds/yay-bin
let yay = pkgbuild { src = ./pkgbuilds/yay-bin, registry = arch, main = "yay" }

-- Prebuilt GitHub Release tarball (e.g. LLVM 23) composed with Debian Trixie
let llvm = github {
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  asset = { x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst", aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst" },
  sha256 = { x86_64 = "<sha256>", aarch64 = "<sha256>" },
  strip = 1,
  domain = debian,
}
```

### 5. Data-last Pipelines (`|>`)
```ml
-- `x |> f(a)` is `f(a, x)`: it type-checks and hashes exactly like the nested call
let tools = ["jq", "curl", "git", "bat"]
  |> filter(\t -> t != "bat")
  |> map(\t -> upper t)
  |> sort

let fizzbuzz = range(1, 100) |> filter(\x -> x % 15 == 0) |> any(\x -> x > 90)

-- Generate records from data (like Nix `listToAttrs`)
let gettys = range(1, 4)
  |> map(\n -> { name = "getty-tty${toString n}", value = { exec = cmd "agetty tty${toString n}" } })
  |> fromEntries
let labels = { http = 80, https = 443 } |> mapValues(\name, port -> "${name}:${toString port}")
```

---

## Quick Start

```bash
# 1. Run unit tests
cargo test

# 2. Evaluate open record overrides & Unison-style canonical AST hashes
cargo run -- eval examples/override.graft --hashes

# 2b. Interactive REPL (`:t expr`, `:env`, `:load file`, `:reset`, `:q`)
cargo run -- repl examples/override.graft

# 2c. Format .graft files (comments kept; each item must round-trip to the same AST)
cargo run -- fmt examples/*.graft
cargo run -- fmt --check graft.graft     # CI mode
cargo run -- fmt --diff examples/*.graft  # show a unified diff of what would change
cat graft.graft | cargo run -- fmt -     # stdin -> stdout (editor format-on-save)

# 3. Local module imports + pattern matching
cargo run -- eval examples/module_match.graft

# 4. Trigger compile-time ABI domain mismatch error
cargo run -- check examples/type_error.graft
cargo run -- check --format json examples/*.graft     # editor/tooling diagnostics (line/column/help)
cargo run -- check --format github graft.graft        # GitHub Actions inline PR annotations

# 5. `nix run`-style direct execution (ad-hoc Debian packages, builds, or apps!)
cargo run -- run debian#jq -- --version
cargo run -- run examples/run_app.graft -- Alice
cargo run -- run examples/run_app.graft#jq -- --version

# 6. Next-gen dev shells: ergonomic FHS (real $HOME & $PWD), `--pure` sandbox, `graft env` / `direnv`, and built-in `graft task`!
cargo run -- develop examples/devshell.graft            # FHS env + real $HOME/$PWD; host commands (your editor) as fallback
cargo run -- develop examples/devshell.graft --pure     # strict hermetic sandbox (/work, HOME=/tmp, --clearenv)
cargo run -- develop examples/devshell.graft --host     # your host shell & editor + the env's bins/vars/scripts
cargo run -- develop examples/devshell.graft -e CUSTOM=1 -c sh -c 'echo "$GREETING (hook=$GRAFT_HOOK_READY custom=$CUSTOM)"'
cargo run -- develop examples/build_dag.graft -c sh -c 'echo "$INPUT_CODEGEN" && gen-banner'
cargo run -- develop examples/run_app.graft             # auto-picks `dev` Shell over `default` Build!
cargo run -- develop                                    # auto-discovers ./graft.graft#dev
cargo run -- develop debian#jq,curl                     # ad-hoc interactive Debian Trixie dev shell
eval "$(cargo run -q -- env examples/devshell.graft)"   # instant zero-container host/IDE activation
cargo run -- env --direnv                               # print ready-to-use `.envrc` for direnv
cargo run -- task                                       # list project tasks declared in `shell.scripts`
cargo run -- task test --host                           # run a task on host alongside local rustup/IDE

# 7. Mix Debian Trixie mawk + isolated Arch CLI jq in ONE pipeline!
cargo run -- run examples/cross_distro.graft -- sh -c 'echo "{\"v\":\"cross-distro\"}" | jq -r .v | mawk "{ print toupper(\$0) }"'

# 8. Run a declarative sandboxed build (with `-o result` symlink or multi-stage CA DAG!)
cargo run -- build examples/custom_build.graft -o result
cargo run -- build examples/build_dag.graft
cargo run -- run examples/build_dag.graft

# 9. Scaffold, inspect closures (`--why`, `--json`), search, install, upgrade, diff & prune
cargo run -- doctor --json
cargo run -- init                        # auto-detects Rust / Python / Node / generic Debian Trixie template
cargo run -- tree debian#git --why perl  # explain why any transitive dependency is included
cargo run -- search ripgrep --json
cargo run -- info debian#jq
cargo run -- install debian#jq
cargo run -- profile list
cargo run -- upgrade jq                  # fast SHA256-verified refresh + atomic upgrade
cargo run -- remove jq
cargo run -- profile diff 1 2
cargo run -- profile rollback
cargo run -- gc --keep-generations 1     # prune old generations; keep what projects use under their current graft.lock
cargo run -- self-install
# Or build & install graft from its self-hosting recipe:
# graft install graft.graft

# 9a. Keep track of what you install outside devshells (docs/world.md)
cargo run -- status                      # tracked / untracked / missing (apt, dnf, cargo, npm -g, ~/.local/bin, ...)
cargo run -- yolo                        # graft proposes everything it would tidy up; you answer y/n
cargo run -- ui                          # the same in a browser dashboard: upgrade/remove/adopt/install with a click
cargo run -- upgrade apt                 # apt update + upgrade (`upgrade apt:htop` for one package)
cargo run -- upgrade dnf                 # dnf upgrade --refresh (`upgrade dnf:htop` for one package)
cargo run -- adopt --all                 # record what is already installed in ~/.config/graft/world.graft
cargo run -- add node@24 npm:pnpm        # nodejs.org build + isolated global npm tool, both recorded
npm install -g typescript                # the graft-managed npm records this as `graft add npm:typescript`
cargo run -- remove claude               # run its uninstaller or delete the paths it owns
cargo run -- apply --dry-run             # what a new machine would install from the record
cargo run -- home status                 # who owns every dotfile in ~, ~/.config, ~/.local, ~/.cache (docs/home-files.md)
cargo run -- home claim ~/.gemini agy    # teach it what it cannot work out
cargo run -- home clean --cache          # orphans and caches -> trash (`home restore` undoes it)
cargo run -- home track ~/.config/nvim   # keep a config in ~/.config/graft/dotfiles (git-friendly), symlinked back

# 9b. Other ecosystems: Nix binary cache, CachyOS, Ubuntu, extra repos, PKGBUILDs
cargo run -- run nix#jq -- --version            # cache.nixos.org, no Nix required
cargo run -- info nix#ripgrep
cargo run -- run cachyos:v3#fastfetch
cargo run -- develop examples/nix_and_cachyos.graft -c sh -c 'rg --version; fastfetch --version'
cargo run -- develop examples/extra_repos.graft -c docker --version
cargo run -- pkgbuild fetch aur:yay-bin          # vendor ./pkgbuilds/yay-bin (review it!)
cargo run -- build examples/pkgbuild.graft && cargo run -- run examples/pkgbuild.graft

# 9c. Vulnerability audit (OSV for Debian/Ubuntu/Alpine/openSUSE, Arch security tracker for Arch/CachyOS, updateinfo.xml for Fedora)
cargo run -- audit                               # ./graft.lock (or resolve ./graft.graft)
cargo run -- audit 'debian#openssl,curl' --min-severity high
cargo run -- audit graft.lock --fixable --json   # CI: exits 1 on fixable >= --fail-on (high)

# 10. Lock, CI-check & replay offline (defaults to `graft.lock` next to the `.graft` file; supports full Build DAGs too!)
cargo run -- lock examples/devshell.graft
cargo run -- lock examples/devshell.graft --check
cargo run -- lock graft.graft --arch x86_64 --arch aarch64   # every target, both machines, one graft.lock
GRAFT_OFFLINE=1 cargo run -- run examples/devshell.graft --locked -- jq --version

# 11. Inspect CAS deduplication stats, verify integrity & clean cached indices
cargo run -- store
cargo run -- store verify
cargo run -- store clean-cache
```

---

## Integrity, Reproducibility & Hermeticity

- **Kernel-Immutable CAS**: all files in `objects/` are stored read-only (`0444`/`0555`), so hardlinked rootfs trees can never be mutated in place. `graft store verify [--repair]` re-hashes all blobs and evicts anything corrupted.
- **Verified Debian indices**: Debian `InRelease` → `Packages.gz`/`Packages.xz` SHA256 chains are always verified across `trixie`, `trixie-updates`, and `trixie-security`; OpenPGP signatures are verified with `gpgv` when `GRAFT_DEBIAN_KEYRING` (or the system Debian keyring) is available (`GRAFT_REQUIRE_SIGNATURES=1` makes it mandatory).
- **Offline & Mirror Controls**: set `GRAFT_OFFLINE=1` to forbid all network calls and use local caches/locks exclusively; override mirrors via `GRAFT_DEBIAN_MIRROR`, `GRAFT_DEBIAN_SECURITY_MIRROR`, `GRAFT_UBUNTU_MIRROR`, `GRAFT_UBUNTU_SECURITY_MIRROR`, `GRAFT_ARCH_MIRROR`, `GRAFT_CACHYOS_MIRROR`, `GRAFT_ALPINE_MIRROR`, `GRAFT_FEDORA_MIRROR` (and `GRAFT_FEDORA_ARCHIVE_MIRROR` for end-of-life releases), `GRAFT_OPENSUSE_MIRROR` (and `GRAFT_OPENSUSE_ARCHIVE_MIRROR` for end-of-life Leap releases), `GRAFT_VOID_MIRROR`, or `GRAFT_NIX_CACHE` (and index cache TTL via `GRAFT_INDEX_TTL_SECS`).
- **Verified Fedora, openSUSE, and Void sources**: `repomd.xml` → `primary.xml` → package digests (SHA-256 or SHA-512) are always checked. Fedora RPM packages are verified with `gpgv` (OpenPGP header signature + mandatory `PAYLOADDIGEST` check over the compressed payload) when `GRAFT_FEDORA_KEYRING` (or the host `/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-<rel>-primary`) is available. openSUSE verifies `repomd.xml.asc` and RPM packages against `GRAFT_OPENSUSE_KEYRING` (or host `/usr/lib/rpm/gnupg/keys/`), and an extra RPM repo with a `key` must verify. Every official Void package is checked against its `.sig2` RSA signature using the pinned Void signing key (`GRAFT_VOID_PUBKEY` overrides it; needs host `openssl`), and Void overlay `repos` can pin a PEM `key` to require `.sig2` verification too. `GRAFT_REQUIRE_SIGNATURES=1` turns any unverifiable index or package into an error.
- **Exact vulnerability audits**: because environments contain the distributions' own unmodified binaries, `graft audit` matches each package's *source* package and version (recorded in `graft.lock`) against that distribution's advisories, reporting the fixed version when one exists.
- **Verified third-party and Nix sources**: an extra apt repo with a `key` must pass `gpgv` (InRelease, or Release + Release.gpg); every Nix narinfo must carry a valid ed25519 signature from a trusted key (`GRAFT_NIX_PUBLIC_KEYS`, default cache.nixos.org's) and each NAR is checked against the signed `NarHash`.
- **Pinned snapshots**: `registry.debian { release = "trixie@20251101T000000Z" }` resolves against `snapshot.debian.org` and `registry.opensuse { release = "tumbleweed@20261130" }` resolves against `download.opensuse.org/history/<date>/tumbleweed/repo/oss`, so `graft.lock` URLs remain reproducible. A Debian snapshot pin still downloads each `.deb` from `deb.debian.org` (or `GRAFT_DEBIAN_MIRROR`) while that version is current there and its SHA-256 matches, and from `snapshot.debian.org` only once it is gone, so testing and sid pins (`forky@…`) stay fast without going stale.
- **Constraint-aware backtracking solver**: dpkg version ordering, version intersection/re-selection, OR-dependency backtracking on transitive conflicts, versioned `Provides`, bidirectional concrete & virtual `Conflicts`/`Breaks`, and optional `Recommends`.
- **Hermetic sandboxes**: builds disable network by default (`network = true` opts in with `/etc/resolv.conf` bound and a separate cache namespace); both `bwrap` and `unshare` mount the rootfs read-only with isolated `tmpfs` `/tmp`, `/var/tmp` & `/dev` and bind `$PWD` at `/work` (dev shells also see the host's `/dev/kvm`).
- **Clean binary exposure**: `graft install`, `graft home`, and `isolate(...)` expose only the binaries of requested root packages (never leaking dependency tools like `ldd`/`iconv`), handling dynamic ELFs, static ELFs, symlinks, and `#!` scripts.
- Package names that aren't identifiers can be quoted: `debian.{ "libstdc++6", gcc }`.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
