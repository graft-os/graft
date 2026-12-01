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
Implemented in `src/registry/rpm.rs` and `src/store/mod.rs`: RPM packages are verified with `gpgv`
against the OpenPGP signature header (`RSAHEADER` / `DSAHEADER` / `OPENPGP` / legacy `PGP`/`GPG`)
over the main header bytes, followed by mandatory `PAYLOADDIGEST` (tag 5092, SHA-256/384/512)
verification over the compressed payload. Uses `GRAFT_FEDORA_KEYRING` (falling back to host
`/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-<rel>-primary` on official mirrors) and applies the same check
to openSUSE (`GRAFT_OPENSUSE_KEYRING` / `/usr/lib/rpm/gnupg/keys/`) as defense in depth. Follow-up:
consider pinning official Fedora/openSUSE keys in source like Void.

### ~~Void `alternatives` are ignored (e.g. `/usr/bin/sh`, `awk`)~~ (implemented)
Implemented in `src/registry/void.rs`, `src/store/lockfile.rs`, and `src/store/mod.rs`: `alternatives`
dicts are parsed into `PackageMeta`/`LockedPackage` and materialized as rootfs symlinks with
deterministic first-provider-wins group ownership (and exposed in `collect_root_bins`).

### ~~Sandbox extra packages fail silently~~ (implemented)
Implemented in `src/runtime/sandbox.rs`: `augment_sandbox_env` now warns whenever requested extra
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

### Vulnerability audit for Fedora and Void
`graft audit` covers debian, ubuntu, alpine, arch, and opensuse. OSV has no Fedora or Void
ecosystem.

- Fedora: consider Bodhi security updates or Fedora's OVAL/CSAF data, keyed by `source` (from
  `sourcerpm`).
- Void: no advisory feed exists. Document the limitation, or match against upstream CVEs by
  `sourcepkg` + version (lower precision).
- ~~Void `source_version` is always `None` today.~~ **(implemented)** Populated from `pkgver`
  when `sourcepkg` is present.

### Leap 16.0 update repository path
`update/leap/16.0/oss` returns 404 **(verified)**. It is optional, so the solve still works, but
Leap 16.0 environments currently get **no updates**. Find the real Leap 16 update layout and fix
`rpm_repo_plan`.

### ~~End-of-life openSUSE Leap releases~~ (implemented)
Implemented in `src/registry/rpm.rs`: Leap repositories now fall back to the discontinued archive
mirror (`OPENSUSE_ARCHIVE_MIRROR` / `GRAFT_OPENSUSE_ARCHIVE_MIRROR`) with immutable caching.

### Default Fedora release will go stale again
The default is hard-coded (`"44"` in `default_release_for_provider` and in the host-graphics
fallback in `solver.rs`). The archive fallback keeps old defaults working, but they silently age.
Options: resolve "latest stable" from Fedora's release metadata (`fedoraproject.org/releases.json`)
at lock time and record it in `graft.lock`, or add a CI check that fails when the default is EOL.
Changing the default also changes what an unpinned `registry.fedora {}` locks to, so mention it
in release notes.

### ~~Signing for Void overlay `repos`~~ (implemented)
Implemented in `src/lang/eval.rs` and `src/registry/void.rs`: `registry.void` overlay `repos`
accept `key` (PEM public key path) verified against `<pkg>.xbps.sig2`; overlay repos without `key`
warn once and error under `GRAFT_REQUIRE_SIGNATURES=1`.

### ~~openSUSE keyring has no default~~ (partially implemented)
`GRAFT_OPENSUSE_KEYRING` now falls back to host `/usr/lib/rpm/gnupg/keys/` on openSUSE hosts
(supporting both single files and directories of `.asc`/`.gpg` keys). Follow-up: consider pinning
official openSUSE signing keys in source for non-openSUSE hosts.

### ~~Void signing key rotation~~ (implemented)
Implemented in `src/registry/void.rs`: `index-meta.plist` is parsed alongside `index.plist` and,
when the advertised public key differs from the pinned `VOID_SIGNING_KEY_PEM`, graft warns and
reports a clear key-rotation diagnostic pointing to `GRAFT_VOID_PUBKEY`.

### ~~Host graphics domain on musl Void~~ (implemented)
Implemented in `src/registry/solver.rs`: `detect_host_graphics_domain` detects `ld-musl-*.so.1`
under `/lib` or `/usr/lib` and maps musl Void hosts to `void:musl:<arch>`.

---

## P2: Robustness and maintenance

### RPM dependency semantics are approximated
In `rpm.rs`:

- `(A if B)` without `else` is dropped (treated as an optional enhancement).
- `and` / `with` inside an `or` branch keeps only the left term.
- `without` keeps only the left side.
- Rich (parenthesized) `Conflicts` are ignored.
- `Obsoletes`, `Suggests`, `Supplements`, and `Enhances` are ignored.
- An epoch-less requirement is compared as epoch 0. rpm's own rules for a missing epoch differ in
  edge cases.

Each of these can pick a different closure than dnf or zypper would. Add fixtures taken from
real Fedora/openSUSE packages that use each construct.

### XBPS semantics
- Versions are ordered with dpkg's `verrevcmp`, an approximation of xbps' dewey comparison.
  Compare the two on real Void version pairs (alpha suffixes, `rc`, `pre`) and implement the
  xbps algorithm if they diverge.
- `replaces` no longer counts as `provides` (correct), but it is also not used as an implicit
  conflict, as xbps does.
- `shlib-requires` is unused; resolution relies on `run_depends` alone.

### RPM extraction details
- File capabilities (the RPM `FILECAPS` header, e.g. `ping`) and other xattrs are not applied.
  Check which Fedora/openSUSE binaries depend on them.
- Device nodes and FIFOs in cpio payloads are skipped, consistent with the other formats, but
  undocumented.
- `%pre` / `%post` scriptlets are not run. Note which packages need their effects (ldconfig,
  alternatives, systemd presets) and whether graft's rootfs assembly covers them.

### Replace external tools with pure Rust where reasonable
Signature checks shell out to `gpgv` (apt, rpm) and `openssl` (Void), and degrade to warnings
when those tools are missing. The `rsa` crate (with `sha2`, already a dependency) would make Void
verification self-contained. An OpenPGP crate could do the same for gpgv, at a much higher
dependency cost.

### Hand-written XML scanner
`rpm.rs` has its own streaming XML scanner. It handles the createrepo_c / libxml2 output it was
tested on, but not arbitrary XML (for example, a raw `>` inside an attribute value, or entity
declarations). Consider `quick-xml`, or at least fuzz the scanner against real
`primary.xml` files.

### Live-mirror smoke tests
All Fedora/openSUSE/Void tests use synthetic fixtures or a mock HTTP server. The bugs found in
this review (Fedora 42 being EOL, sha512 in Tumbleweed, the Leap 16 update path, wrong package
names) were only visible against the real mirrors. Add a scheduled (non-blocking) CI job that
resolves a few packages from each provider and checks the signature paths, so breakage shows up
before users hit it.

### ~~Integration test coverage for failure paths~~ (implemented)
Implemented in `tests/cli_integration.rs` (`cli_mock_http_failure_paths_and_signatures`), covering
missing/bad Void `.sig2` (official and overlay `key` repos), bad openSUSE `repomd.xml.asc`,
`GRAFT_REQUIRE_SIGNATURES=1` with Fedora (unsigned failure, signed success, and `PAYLOADDIGEST`
tamper rejection), SHA-256 and SHA-512 primary digest mismatches, and end-to-end Void `alternatives`.
