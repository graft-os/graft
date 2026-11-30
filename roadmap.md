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

### Fedora package signatures are not verified
Fedora does not sign `repomd.xml` (only packages) **(verified: `repomd.xml.asc` returns 404)**.
Today the whole Fedora chain (repomd → primary → package sha256) therefore rests on TLS alone,
and under `GRAFT_REQUIRE_SIGNATURES=1` Fedora cannot be used at all.

- Verify the OpenPGP signature in the RPM signature header (tag 268 `RSAHEADER`, or the
  EdDSA/v6 equivalents) over the main header bytes, using `gpgv` like the apt path does.
- Then check the main header's `PAYLOADDIGEST` (tag 5092) against the compressed payload. A
  header-only signature without this check lets an attacker swap the payload.
- Keys: `GRAFT_FEDORA_KEYRING`, falling back to the host's
  `/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-<rel>-primary`. Consider pinning keys the way the Void key
  is pinned.
- Where: `Store::extract_rpm_reader` already walks both headers (`skip_rpm_header`). It needs to
  keep the bytes instead of skipping them.
- Apply the same check to openSUSE as defense in depth (its packages are signed too).

### Void `alternatives` are ignored (e.g. `/usr/bin/sh`, `awk`) (verified)
Void provides common commands through the XBPS `alternatives` dict rather than package files:
`dash` ships `sh:/usr/bin/dash`, `gawk` ships `awk`, and so on (223 packages in `current`). The
`alternatives` dict is skipped in `void::parse_xbps_index_plist`, so a Void environment can be
missing `/usr/bin/sh` even though its dependencies resolve.

- Parse `alternatives` (group → `link:target` list) into `PackageMeta`, or into a side table.
- When assembling the rootfs, create the symlinks for the first provider of each group, following
  xbps-alternatives' "first installed wins" rule (or a deterministic order).

### Sandbox extra packages fail silently
`sandbox_extra_packages` adds a package only if the name exists in the index, and silently drops
it otherwise. A typo therefore makes a GPU or input-method frontend quietly disappear (two such
names, Void `ibus-gtk3` and openSUSE `fcitx5-qt`, have been fixed). Check every per-provider name
against an index fixture in tests, and warn when a requested extra package is missing
(`src/runtime/sandbox.rs`).

### Rolling releases are not reproducible from `graft.lock`
Tumbleweed and Void `current` delete superseded packages, and so does Fedora `updates`. A
`graft.lock` made today can stop working on a fresh machine within days. Debian (via
snapshot.debian.org) and Arch (via the Arch Linux Archive) avoid this with pinned snapshots.

- openSUSE: support `release = "tumbleweed@YYYYMMDD"` via
  `download.opensuse.org/history/<date>/tumbleweed/repo/oss`.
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
- Void `source_version` is always `None` today. Fill it from `pkgver` when `sourcepkg` names the
  same template.

### Leap 16.0 update repository path
`update/leap/16.0/oss` returns 404 **(verified)**. It is optional, so the solve still works, but
Leap 16.0 environments currently get **no updates**. Find the real Leap 16 update layout and fix
`rpm_repo_plan`.

### End-of-life openSUSE Leap releases
Fedora now falls back to `archives.fedoraproject.org`. Leap has no such fallback; check where
`download.opensuse.org` moves EOL Leap trees and reuse the `RpmRepo::fallback` mechanism.

### Default Fedora release will go stale again
The default is hard-coded (`"44"` in `default_release_for_provider` and in the host-graphics
fallback in `solver.rs`). The archive fallback keeps old defaults working, but they silently age.
Options: resolve "latest stable" from Fedora's release metadata (`fedoraproject.org/releases.json`)
at lock time and record it in `graft.lock`, or add a CI check that fails when the default is EOL.
Changing the default also changes what an unpinned `registry.fedora {}` locks to, so mention it
in release notes.

### Signing for Void overlay `repos`
Only packages from the configured Void mirror are signature-checked. Overlay `repos` are TLS-only
and cannot take a `key`. Allow `key` (a PEM public key) for `registry.void` repos, verify their
`.sig2` files with it, and treat a missing key like apt's `Unsigned` policy (warn, or error under
`GRAFT_REQUIRE_SIGNATURES=1`).

### openSUSE keyring has no default
`GRAFT_OPENSUSE_KEYRING` must be set for verification; otherwise the index is TLS-only (with a
warning). Do not trust `repomd.xml.key` from the same server. Either pin the openSUSE signing
key(s) in the source (as with Void), or auto-detect the host's `/usr/lib/rpm/gnupg/keys/` on
openSUSE hosts.

### Void signing key rotation
The pinned key (`VOID_SIGNING_KEY_PEM`, sha256 `82245eb3…`) will eventually rotate. When the key
in `index-meta.plist` differs from the pinned one, print a clear diagnostic ("Void signing key
changed; update graft or set `GRAFT_VOID_PUBKEY`") instead of a generic "verification FAILED".

### Host graphics domain on musl Void
`parse_host_graphics_domain` maps `ID=void` to `void:glibc:<arch>` unconditionally. On a musl
Void host this is wrong. Detect musl, for example via `/lib/ld-musl-*.so.1` or `ldd --version`.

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

### Integration test coverage for failure paths
The mock e2e test covers the Fedora archive fallback and a valid Void `.sig2`. Still missing:

- A wrong or missing `.sig2` makes `graft lock` fail.
- A bad `repomd.xml.asc` with a configured key fails.
- `GRAFT_REQUIRE_SIGNATURES=1` with Fedora fails.
- A primary digest mismatch (sha256 and sha512) fails.
