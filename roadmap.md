# Roadmap

Known gaps and follow-up work, mostly from the review of the Fedora, openSUSE, and Void Linux
providers (`cabc02b`, `7e77ab8`, `ad5c59e`). Each item says what is wrong today, why it matters,
and where to start. Items marked **(verified)** were checked against the live mirrors on
2026-11-30.

Priorities:

- **P0**: wrong results, or a security property users would assume holds
- **P1**: real functional gaps
- **P2**: robustness, maintenance, and polish

---

## P0: Correctness and security

### ~~Fedora package signatures are not verified~~ (implemented)
Implemented in `crates/graft-core/src/registry/rpm.rs` and `crates/graft-core/src/store/mod.rs`: RPM packages are verified with `gpgv`
against the OpenPGP signature header (`RSAHEADER` / `DSAHEADER` / `OPENPGP` / legacy `PGP`/`GPG`)
over the main header bytes, followed by mandatory `PAYLOADDIGEST` (tag 5092, SHA-256/384/512)
verification over the compressed payload. Uses `GRAFT_FEDORA_KEYRING` (falling back to host
`/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-<rel>-primary` on official mirrors) and applies the same check
to openSUSE (`GRAFT_OPENSUSE_KEYRING` / `/usr/lib/rpm/gnupg/keys/`) as defense in depth. Follow-up:
consider pinning official Fedora/openSUSE keys in source like Void.

### ~~Void `alternatives` are ignored (e.g. `/usr/bin/sh`, `awk`)~~ (implemented)
Implemented in `crates/graft-core/src/registry/void.rs`, `crates/graft-core/src/store/lockfile.rs`, and `crates/graft-core/src/store/mod.rs`: `alternatives`
dicts are parsed into `PackageMeta`/`LockedPackage` and materialized as rootfs symlinks with
deterministic group ownership (and exposed in `collect_root_bins`). When several packages provide
one group, the alphabetically first package name owns it; real `xbps-alternatives` gives it to the
first package installed, so the owner can differ (e.g. `sh` -> `bash` rather than `dash`). Follow-up:
prefer explicitly requested root packages, or allow an explicit per-group override.

### ~~Sandbox extra packages fail silently~~ (implemented)
Implemented in `crates/graft-core/src/runtime/sandbox.rs`: `augment_sandbox_env` now warns whenever requested extra
packages are absent from the provider index (while also accepting virtual `provides`), and unit tests
verify every provider's GPU/fcitx5/ibus list against index fixtures.

### Rolling releases are not reproducible from `graft.lock`
Tumbleweed and Void `current` delete superseded packages, and so does Fedora `updates`. A
`graft.lock` made today can stop working on a fresh machine within days. Debian (via
snapshot.debian.org) and Arch (via the Arch Linux Archive) avoid this with pinned snapshots.

- **openSUSE (implemented)**: `release = "tumbleweed@YYYYMMDD"` now resolves against
  `download.opensuse.org/history/<date>/tumbleweed/repo/oss` with immutable index caching.
- Fedora: check whether Koji (`kojipkgs.fedoraproject.org`) URLs can serve as a stable
  per-package fallback.
- Void has no official archive. At minimum, document the limitation. Optionally let the lock
  record a mirror plus a local cache, or support a user-provided archive mirror.

---

## P1: Functional gaps

### ~~Vulnerability audit for Fedora and Void~~ (implemented for Fedora; Void documented)
`graft audit` now covers debian, ubuntu, alpine, arch, opensuse, **and fedora**:

- **Fedora (implemented)**: `graft audit` fetches and verifies Fedora's official RPM-MD
  `updateinfo.xml` security advisories from the release's `updates` repository (with archive
  fallback for EOL releases) and compares RPM EVRs (`Scheme::Rpm`) cleanly against fixed versions.
- **Void (documented)**: Void publishes no machine-readable advisory feed; `graft audit` reports a
  clear skipped reason. `source_version` is populated from `pkgver` when `sourcepkg` is present.

### Leap 16.0 update repository path
`update/leap/16.0/oss` returns 404 **(verified)**. It is optional, so the solve still works, but
Leap 16.0 environments currently get **no updates**. Find the real Leap 16 update layout and fix
`rpm_repo_plan`.

### ~~End-of-life openSUSE Leap releases~~ (implemented)
Implemented in `crates/graft-core/src/registry/rpm.rs`: Leap repositories now fall back to the discontinued archive
mirror (`OPENSUSE_ARCHIVE_MIRROR` / `GRAFT_OPENSUSE_ARCHIVE_MIRROR`) with immutable caching.

### Default Fedora release will go stale again
The default is hard-coded (`"44"` in `default_release_for_provider` and in the host-graphics
fallback in `solver.rs`). The archive fallback keeps old defaults working, but they silently age.
Options: resolve "latest stable" from Fedora's release metadata (`fedoraproject.org/releases.json`)
at lock time and record it in `graft.lock`, or add a CI check that fails when the default is EOL.
Changing the default also changes what an unpinned `registry.fedora {}` locks to, so mention it
in release notes.

### ~~Signing for Void overlay `repos`~~ (implemented)
Implemented in `crates/graft-core/src/lang/eval.rs` and `crates/graft-core/src/registry/void.rs`: `registry.void` overlay `repos`
accept `key` (PEM public key path) verified against `<pkg>.xbps.sig2`; overlay repos without `key`
warn once and error under `GRAFT_REQUIRE_SIGNATURES=1`.

### ~~openSUSE keyring has no default~~ (partially implemented)
`GRAFT_OPENSUSE_KEYRING` now falls back to host `/usr/lib/rpm/gnupg/keys/` on openSUSE hosts
(supporting both single files and directories of `.asc`/`.gpg` keys). Follow-up: consider pinning
official openSUSE signing keys in source for non-openSUSE hosts.

### ~~Void signing key rotation~~ (implemented)
Implemented in `crates/graft-core/src/registry/void.rs`: `index-meta.plist` is parsed alongside `index.plist` and,
when the advertised public key differs from the pinned `VOID_SIGNING_KEY_PEM`, graft warns and
reports a clear key-rotation diagnostic pointing to `GRAFT_VOID_PUBKEY`.

### ~~Host graphics domain on musl Void~~ (implemented)
Implemented in `crates/graft-core/src/registry/solver.rs`: `detect_host_graphics_domain` detects `ld-musl-*.so.1`
under `/lib` or `/usr/lib` and maps musl Void hosts to `void:musl:<arch>`.

---

### World record follow-ups
`graft status` / `add` / `adopt` / `remove` / `forget` / `apply` (`crates/graft-world/src/`,
`src/commands/world.rs`, [docs/world.md](docs/world.md)) shipped with these gaps:
- Node.js tarballs are checked against `SHASUMS256.txt` over HTTPS only; verify
  `SHASUMS256.txt.sig` against the Node.js release keys, as the distro providers do with `gpgv`.
- Node.js releases and npm prefixes live under `~/.graft/world`, outside the CAS, and `graft gc`
  does not know them (unused Node.js releases are pruned by the world commands instead).
- Rolling back a profile generation can bring back shims whose npm prefix was deleted.
- `graft adopt` knows four tools (`rustup`, `claude`, `codex`, `agy`); others need
  `--installer` and `--owns` by hand.
- npm options given to `npm install -g` (`--registry`, ...) apply to that install but are not
  kept in the world record, so `graft apply` does not repeat them.
- `graft home status` knows owners from a hand-written catalog (`crates/graft-world/src/catalog.rs`); importing
  a community database such as xdg-ninja's would cover far more programs.
- The trash lives in the graft store, so cleaning only frees space after `graft home empty-trash`,
  and an entry on another filesystem than the store cannot be moved.
- Tracked dotfiles are absolute symlinks into `~/.config/graft/dotfiles`; templating per machine
  (hostnames, paths) and encrypting secrets (as chezmoi does with age) are not supported.
- Owners are inferred, never observed: a program run through `graft run` could get its own home
  view (as Flatpak does with `~/.var/app`) so its files are attributed exactly.

## P2: Robustness and maintenance

### RPM dependency semantics are approximated (partially improved)
In `crates/graft-core/src/registry/rpm.rs`:

- ~~`and` / `with` inside an `or` branch keeps only the left term.~~ **(implemented)** Exact CNF
  distribution (`(A or (B and C))` → `A|B` and `A|C`, bounded to 64 clauses).
- ~~Rich (parenthesized) `Conflicts` are ignored.~~ **(implemented)** Disjunctive rich conflicts
  (`(A or B)`) and parenthesized atoms are translated into conflicts.
- ~~`Obsoletes` are ignored.~~ **(implemented)** Non-self `<rpm:obsoletes>` entries are recorded
  as conflicts.
- Remaining: `(A if B)` without `else` is dropped (treated as an optional enhancement), `without`
  keeps only the left side, weak deps (`Suggests`, `Supplements`, `Enhances`) are ignored, and an
  epoch-less requirement is compared as epoch 0.

### ~~XBPS semantics~~ (mostly implemented)
- ~~Versions are ordered with dpkg's `verrevcmp`~~ **(implemented)**: `Scheme::Xbps` now uses the
  XBPS/NetBSD dewey comparator (`alpha` < `beta` < `pre` == `rc` < release < letter < next point,
  `pl` as dot separator, arbitrary-length numeric components).
- ~~`replaces` is not used as an implicit conflict~~ **(implemented)**: non-self `replaces` entries
  in `index.plist` are recorded as implicit conflicts while never satisfying `provides`.
- `shlib-requires` remains unused (Void's `run_depends` already records the owning packages).

### RPM extraction details (partially implemented)
- **File capabilities (partially implemented)**: RPM `FILECAPS` (tag 5010) are now extracted into
  `.graft-caps.json` and exposed via `Store::load_package_file_caps` for image builders; unprivileged
  CAS sandboxes do not apply Linux xattr capabilities directly.
- **Device nodes and FIFOs (documented)**: skipped in `extract_cpio_reader`, consistent with tar
  extraction for unprivileged CAS stores.
- `%pre` / `%post` scriptlets are not run. Note which packages need their effects (ldconfig,
  alternatives, systemd presets) and whether graft's rootfs assembly covers them.

### Replace external tools with pure Rust where reasonable
Signature checks shell out to `gpgv` (apt, rpm, remote `archive`/`github` `.sig` files) and `openssl` (Void), and degrade to warnings
when those tools are missing (or error when an explicit `key` is pinned). The `rsa` crate (with `sha2`, already a dependency) would make Void
verification self-contained. An OpenPGP crate could do the same for gpgv, at a much higher
dependency cost. Follow-up for remote archives: optional Sigstore bundle (`.jsonl`) verification alongside detached OpenPGP `.sig` files.

### ~~Hand-written XML scanner~~ (hardened)
`XmlScanner` in `crates/graft-core/src/registry/rpm.rs` now scans tags quote-aware (handling raw `>` inside quoted
attribute values) and skips DOCTYPE internal subsets (`<!DOCTYPE ... [ ... ]>`), comments, and
CDATA cleanly. Follow-up: fuzz against full distro `primary.xml` files or migrate to `quick-xml`
if more XML features are ever needed.

### ~~Live-mirror smoke tests~~ (implemented)
Added weekly non-blocking `.github/workflows/live-mirror-smoke.yml` (plus `workflow_dispatch`)
that resolves packages across live Debian, Arch, Alpine, Fedora (failing if the default release
hits EOL archive fallback), openSUSE, and Void (`GRAFT_REQUIRE_SIGNATURES=1`) mirrors and runs
`graft audit fedora#jq`.

### ~~Integration test coverage for failure paths~~ (implemented)
Implemented in `tests/cli_integration.rs` (`cli_mock_http_failure_paths_and_signatures`), covering
missing/bad Void `.sig2` (official and overlay `key` repos), bad openSUSE `repomd.xml.asc`,
`GRAFT_REQUIRE_SIGNATURES=1` with Fedora (unsigned failure, signed success, and `PAYLOADDIGEST`
tamper rejection), SHA-256 and SHA-512 primary digest mismatches, and end-to-end Void `alternatives`.
