# The Graft language

Graft files (`*.graft`) are a statically typed, purely functional, lazily evaluated
configuration language. A file is a sequence of top-level items; every `let` becomes a
field of the file's module (what `import x from "./file.graft"` returns).

```ml
-- comments start with `--` (or `#`) and run to the end of the line
import debian from registry.debian { release = "trixie", arch = "x86_64" }
import common from "./common.graft"

let name = "demo"
let default = shell { env = compose debian.{ bash, jq } }
```

Run `graft check file.graft` to type-check, `graft eval file.graft` to evaluate,
`graft fmt file.graft` to format, and `graft repl` to experiment.

## Values and types

| Type | Literals / producers |
| --- | --- |
| `Int` | `42`, `-7` (64-bit; overflow is an error) |
| `Bool` | `true`, `false` |
| `String` | `"text ${expr}"`, multiline `"""..."""` (dedented, raw) |
| `Path` | `./src`, `../data.json` (relative to the file) |
| `Cmd` | `cmd "make -C ${src}"` — a command template that tracks referenced packages |
| `List<T>` | `[1, 2, 3]` (elements must share a type) |
| `{ a: T, .. }` | records `{ a = 1, b.c = 2 }` (`b.c = 2` is `b = { c = 2 }`) |
| `fn(A, B) -> C` | `\x, y -> x + y`, `fn(x: Int) -> x * 2` |
| `Pkg<Domain>` | `debian.jq`, `debian."libstdc++6"` |
| `Env<Domain>` | `compose [debian.bash, debian.jq]`, `compose debian.{ bash, jq }` |
| `App` | `isolate arch.neovim` (CLI loader shim) or `sandbox arch.firefox` (FHS namespace app) |
| `Shell`, `Build`, `System`, `Home` | `shell { ... }`, `build { ... }`, `system { ... }`, `home { ... }` |

Annotations are optional: `let port: Int = 8080`, `fn(name: String, n: Int) -> ...`.
Unannotated lambdas are checked at every call site, so `map(\x -> x ++ "!", [1])` is a
compile-time error.

**ABI domains.** A package's type carries its registry (`debian:trixie:x86_64`). `compose`
and `&` on environments reject mixing domains at type-check time; wrap foreign tools in
`isolate` to run them side by side.

## Expressions

```ml
let a = 1 + 2 * 3 - 4 / 2 % 3      -- Int arithmetic (`%` is Euclidean modulo)
let b = "graft" ++ "-" ++ "os"     -- string / list concatenation
let c = a >= 3 && !(b == "x") || false
let d = if a > 3 then "big" else "small"
let e = let x = 10 in x * x        -- local binding
let f = match a {                  -- patterns: literals, `_`, or a name
  0 -> "zero",
  1 -> "one",
  n -> "many: ${toString n}",
}
```

**Calls.** `f(x, y)`, or juxtaposition with a single argument that starts on the same
line: `toString 5`, `upper name`, `shell { ... }`, `compose [ ... ]`, `isolate arch.jq`.

**Pipelines.** `x |> f(a)` is `f(a, x)` and `x |> f` is `f(x)`. They type-check and hash
exactly like the nested call, and suit the data-last builtins:

```ml
let tools = ["jq", "curl", "git", "bat"]
  |> filter(\t -> t != "bat")
  |> map(\t -> upper t)
  |> sort
```

## Records, `self`, `super` and `&`

Records are lazy and open. Inside a record, `self` is the *final* record (after every
override) and `super` is the record being overridden. `a & b` deep-merges `b` over `a`:

```ml
let base = {
  name = "ripgrep",
  version = "14.1.0",
  tag = "${self.name}-${self.version}",
  flags = ["--release"],
}
let next = base & {
  version = "15.0.0",                 -- `tag` becomes "ripgrep-15.0.0"
  flags = super.flags ++ ["--locked"],
}
```

`r.field` reads a field (a typo is a compile error with a suggestion); `r.{ a, b }` is the
list `[r.a, r.b]` — the idiom for `debian.{ bash, coreutils }`. Keys that are not
identifiers are quoted: `{ "/etc/motd" = "hi" }`.

## Builtins

Lists:

| Builtin | Meaning |
| --- | --- |
| `map(f, xs)` | apply `f` to each element |
| `filter(p, xs)` | keep elements where `p` is true |
| `any(p, xs)`, `all(p, xs)` | short-circuiting tests |
| `foldl(f, init, xs)` | `f(f(init, x0), x1)...` |
| `range(a, b)` | `[a, a+1, ..., b-1]` |
| `len(xs)` | length of a list or string |
| `head(xs)`, `tail(xs)` | first element / the rest (empty list is an error for `head`) |
| `sort(xs)`, `reverse(xs)`, `unique(xs)` | `sort` works on `Int` or `String` lists |
| `flatten(xss)` | concatenate a list of lists |
| `contains(xs, x)` | membership (also substring for strings) |
| `optionals(cond, xs)` | `xs` if `cond`, else `[]` |

`hostArch` is the architecture recipes resolve for (`"x86_64"` or `"aarch64"`): the host's, or
the one `graft lock --arch` is locking. Registries without an `arch` use it too, so
`optionals(hostArch == "x86_64", debian.{ qemu-system-x86 })` adds packages on one machine only.

Records:

| Builtin | Meaning |
| --- | --- |
| `keys(r)`, `values(r)` | field names / values, sorted by name |
| `has(r, "f")` | whether a field exists |
| `getOr(r, "f", default)` | field or a default |
| `mapValues(f, r)` | `f(name, value)` for every field, same keys |
| `fromEntries([{ name, value }])` | build a record from data (duplicate names are an error) |

Strings:

| Builtin | Meaning |
| --- | --- |
| `toString(x)` | render any value |
| `split(sep, s)`, `join(sep, xs)` | |
| `replace(from, to, s)`, `trim(s)` | |
| `upper(s)`, `lower(s)` | |
| `startsWith(prefix, s)`, `endsWith(suffix, s)` | |

Other: `assert(cond, "message")` fails evaluation with the message when `cond` is false.

Package-level builtins: `compose`, `isolate`, `sandbox`, `shell`, `build`, `pkgbuild`, `archive`, `github`, `home` (graft) and
`system` (GraftOS). See the [README](../README.md) and the `examples/` directory for their fields.

`shell { env?, tools?, inputs?, vars?, hook?, scripts? }` declares a development shell with
optional build dependencies (`inputs = [my_build]`, mounted read-only at `/inputs/<name>`, exposed
via `$INPUT_<NAME>` and `"${my_build}/..."` interpolation — rewritten to host CAS output paths in
`graft env` and the direct-loader fallback) and built-in project tasks (`scripts`). Each script may
be a string, `cmd "..."`, or a record `{ exec, desc? }`, and becomes an executable on `$PATH` inside
`graft develop`, via `eval "$(graft env)"`, and via `graft task`:

```ml
import debian from registry.debian { release = "trixie", arch = "x86_64" }

let dev = shell {
  env = compose debian.{ bash, coreutils, jq },
  vars = { RUST_BACKTRACE = "1" },
  scripts = {
    check = { exec = "jq --version", desc = "Verify jq is available" },
    hi = "echo hello",
  },
}
```

By default, `graft develop` is loosely isolated so things work out of the box: the composed env
(compilers, interpreters, headers, libraries) runs in the FHS sandbox, while your real `$HOME`
and `$PWD`, host `/etc` identity/DNS files, `SSH_AUTH_SOCK`, your own uid, and the host's
programs stay available. Any command the env does not provide (an editor in the host's
`/usr/bin`, tools in `~/.local/bin`, ...) runs on the host: a directory of wrappers sits last on
`$PATH` (so env commands always win), and each wrapper asks `graft develop`, still running
outside the sandbox, to start the command on the host with the same terminal/pipes, working
directory and process group. This needs no extra privileges. The host root is also mounted at
`/graft-host`. Note that `/tmp` inside the sandbox is private, while host commands see the
host's `/tmp`. Pass `--pure` for strict isolation (`/work`, `HOME=/tmp`, `--clearenv`, no host access).
The banner reports the effective mode:

| backend | default (`develop`) | `--pure` |
|---|---|---|
| `bwrap` | real `$HOME`/`$PWD`, your user, host commands as fallback | `/work`, `HOME=/tmp` |
| `unshare` | real `$HOME`/`$PWD` (when the rootfs has an empty top-level dir for them, e.g. `/home`; otherwise `$PWD` at `/work` and `HOME=/tmp`), your uid (util-linux ≥ 2.38), host commands as fallback | `/work`, `HOME=/tmp`, namespace root |
| `loader` | host process, no sandbox | not enforced |

If host commands are unavailable (unknown host dynamic loader), `$PATH` instead keeps the
directories from your own `$PATH` under `$HOME`/`$PWD`. `graft develop --host` goes the
other way: your own shell and host `$PATH`, with the env's root binaries, `vars`, `hook` and
`scripts` in front, like `eval "$(graft env)"` (not combinable with `--pure`). Debian packages
expect their files under `/usr`, so an env's interpreters (e.g. Ruby's standard library) and
headers are only complete in the sandbox. `graft env` exports zero-patch host shims, `vars`,
`PKG_CONFIG_PATH`, `scripts`, and `hook` directly into your existing shell or `direnv`
(`--direnv`, `--shell bash|zsh|fish|json`). When a file defines both `let default = build { ... }`
and `let dev = shell { ... }`, `graft build`/`install` pick `default` while `graft develop`/
`env`/`task` automatically pick `dev`.

`home { files = { ... } }` maps paths under `$HOME` to their content. A string is written as is;
a path literal is read relative to the `.graft` file when you run `graft home switch`. Each switch
takes a snapshot, so after you edit a source you have to switch again. A directory source is
linked one file at a time, so the target stays a real directory the program can still write to.
A file you name explicitly wins over the same path inside a directory source. If a parent
directory in `$HOME` is a symlink (Home Manager's `xdg.configFile.<dir>.source`), the symlink is
moved to `<name>.graft-backup` and its target is not touched:

```ml
let default = home {
  files = {
    ".config/niri/config.kdl" = ./dotfiles/niri/config.kdl,
    ".config/fcitx5" = ./dotfiles/fcitx5,
    ".gitconfig" = """
      [user]
        name = jihoo
    """,
  },
}
```

`pkgbuild { src = ./pkgbuilds/<name>, registry = arch }` is a `Build` that runs `makepkg` on a
vendored recipe (`graft pkgbuild fetch aur:<name>` / `arch:<name>`). Its toolchain is
`base-devel` plus the `.SRCINFO` `depends`/`makedepends` resolved from `registry` (Arch or
CachyOS). Optional fields: `extra` (more toolchain packages), `exclude` (dependency names to
drop, e.g. AUR-only ones), `check = true` (run `check()` with `checkdepends`), `main`, `vars`.
`$OUT` holds the installed package tree and the built archives under `$OUT/.graft-pkg/`.

### Remote binary archives (`archive` and `github`)

`archive { url, sha256, ... }` and its GitHub Releases shorthand `github { repo, tag, asset, sha256, ... }`
declare prebuilt binary tarballs (`.tar.zst`, `.tar.xz`, `.tar.gz`, `.tgz`, `.tar`) that stream
directly to disk, verify SHA-256 (and optionally an OpenPGP detached `.sig`), unpack into the
kernel-immutable CAS, and lock into `graft.lock` for offline replay:

```ml
import debian from registry.debian { release = "trixie", arch = "x86_64" }

let llvm = github {
  name = "llvm",
  repo = "llvm/llvm-project",
  tag = "llvmorg-23.1.3",
  asset = {
    x86_64 = "LLVM-23.1.3-Linux-X64.tar.zst",
    aarch64 = "LLVM-23.1.3-Linux-ARM64.tar.zst",
  },
  sha256 = {
    x86_64 = "0000000000000000000000000000000000000000000000000000000000000000",
    aarch64 = "0000000000000000000000000000000000000000000000000000000000000000",
  },
  strip = 1,
  domain = debian,
  -- key = ./keys/llvm-release.asc,  -- optional: verify `<url>.sig` (or explicit `sig`) via `gpgv`
}

let dev = shell {
  env = compose (debian.{ bash, coreutils, libc6-dev } ++ [llvm]),
  vars = {
    JIHOO_LLVM = "${llvm}/lib/libLLVM.so.23.1",
  },
}
```

Fields:

- `url` (`archive`) / `repo`, `tag`, `asset`, optional `base_url` (`github`): `url`, `asset`, `sha256`,
  and `sig` each accept either a `String` (with `$arch` expanded to `x86_64` or `aarch64`) or a
  per-arch record `{ x86_64 = "...", aarch64 = "..." }`. `github` expands to
  `<base_url>/<repo>/releases/download/<tag>/<asset>` (`base_url` defaults to `https://github.com`,
  or `GRAFT_GITHUB_BASE_URL`).
- `sha256` (required): 64-character hex SHA-256 of the archive (optional `sha256:` prefix accepted).
  Omitting `sha256` is a compile-time error in `graft check`. Passing `sha256 = ""` (or a stale hash)
  refuses to unpack into the CAS and prints the computed SHA-256 so you can paste it into the recipe.
- `strip` (optional): `Int` (`0..=16`) or `Bool` (`true` = `1`), stripping leading directory
  components from both archive entries and tar hardlink targets.
- `key` / `sig` (optional): `key` is a path to an ASCII-armored (`.asc`) or binary (`.gpg`) OpenPGP
  public key verified with `gpgv` against the detached signature at `sig` (defaults to `<url>.sig`
  when `key` is set; for `github`, a bare filename resolves against the same release). Setting `sig`
  without `key` is a compile-time error.
- `name` / `version` / `arch` (optional): `name` defaults to the repo name (`github`) or archive stem
  (`archive`); `version` defaults to `tag` (`github`) or `"archive"`; `arch` defaults to `domain.arch`
  (when `domain` is given) or the host architecture.
- **ABI domain typing (`domain`):** Prebuilt Linux tarballs do not carry distro dependency metadata,
  and even "generic glibc" binaries depend on a minimum glibc/libstdc++ baseline (e.g. LLVM 23 runs
  on Debian Trixie but not on Alpine musl or older glibc). Accordingly:
  - **Without `domain`**: the archive has type `Pkg<archive:standalone:<arch>>`. It *cannot* join a
    distro `compose` (compile-time ABI domain mismatch), keeping cross-libc mixing impossible by
    default; self-contained or static tools can be wrapped with `isolate(tool)`.
  - **With `domain = debian`** (any `Registry<D>`): the author explicitly asserts ABI compatibility
    with that registry's domain and architecture, giving type `Pkg<D>`. It joins `compose` with
    `debian.*` (and `build.toolchain`), inherits `debian`'s `arch`, and still fails to mix with
    other domains such as `alpine` or `arch`.
- **Rootfs layout & `${pkg}` interpolation:** An archive is mounted intact at `/graft/pkg/<name>-<sha12>`,
  with its `bin/` executables exposed in `/usr/bin` via relative symlinks (preserving `/proc/self/exe`
  and `$ORIGIN/../lib` RPATHs) and its `lib/` added to the sandbox `LD_LIBRARY_PATH` and loader
  library search paths. Interpolating `"${llvm}/lib/libLLVM.so.23.1"` in a `String` or `cmd` expands
  to the archive's mount prefix (`/graft/pkg/<name>-<sha12>/lib/libLLVM.so.23.1` inside sandboxes,
  automatically rewritten to the host CAS rootfs path in `graft env` and the direct-loader fallback).
- **Examples:** [`examples/github_release.graft`](../examples/github_release.graft) composes LLVM
  23.1.3's official GitHub Release tarball with Debian Trixie. That tarball unpacks to about
  12 GB; when a distro packages the version you need (Debian forky's `clang-23`, `lld-23`,
  `libllvm23`), its packages are far smaller and ship `libLLVM.so` ready to load.

## Generating configuration from data

```ml
let gettys = range(1, 4)
  |> map(\n -> {
    name = "getty-tty${toString n}",
    value = { exec = cmd "agetty tty${toString n}", restart = "always" },
  })
  |> fromEntries

let ports = { http = 80, https = 443 }
let labels = ports |> mapValues(\name, port -> "${name}:${toString port}")
```

## Modules

`import common from "./common.graft"` evaluates that file and binds its `let`s as a record
(`common.cflagsFor("release")`). Import cycles are reported as errors.
Registries are imported with `import <alias> from registry.<provider> { release, arch, repos? }`:

| Provider | `release` | Notes |
|---|---|---|
| `debian` | `trixie` (default), `sid`, `trixie@20251101T000000Z` (snapshot pin) | + `-updates`, `-security` |
| `ubuntu` | `noble` (default), ... | main/restricted/universe/multiverse + `-updates`, `-security` |
| `arch` | `latest` (default), `2025-11-01` (Arch Linux Archive pin) | core/extra/multilib |
| `cachyos` | `v3` (default), `v4`, `znver4`, `generic` | CachyOS repos layered over Arch's |
| `alpine` | `3.21` (default), `edge` | |
| `fedora` | `44` (default), any release number (`43`, `45`, ...), `rawhide` | RPM-MD (`Everything` + `updates`); end-of-life releases are fetched from the archive mirror |
| `opensuse` | `tumbleweed` (default), `slowroll`, `15.6`, `16.0` | RPM-MD (`oss` + Leap updates) |
| `void` | `glibc` (default), `musl` | XBPS (`current` + optional `nonfree`) |
| `nix` | `nixos-unstable` (default), `nixos-25.05`, `nixpkgs-unstable`, `<channel>@<release>` | see below |

`repos` adds third-party repositories to an apt, pacman, RPM (`fedora`/`opensuse`), or XBPS (`void`) registry. Their packages share the
base registry's ABI domain, so they `compose` with it and resolve dependencies against it:

```ml
import debian from registry.debian {
  repos = [{ name = "docker", url = "https://download.docker.com/linux/debian",
             suite = "trixie", components = ["stable"], key = ./keys/docker.asc }],
}
import arch from registry.arch {
  repos = [{ name = "chaotic-aur", url = "https://cdn-mirror.chaotic.cx/$repo/$arch" }],
}
```

apt repos take `suite` (a trailing `/` means a flat repository), `components` (default `main`)
and `key`; with a `key`, the repository's signature must verify (`gpgv` required). pacman
`url`s are `pacman.conf` server templates; like pacman, earlier repositories shadow later ones.
RPM repos (`fedora`, `opensuse`) take `url` (with `$releasever` / `$basearch` expanded) and an
optional `key` that must verify `repodata/repomd.xml.asc`; XBPS repos (`void`) take `url`
(with `$arch` / `$xbps_arch`).

`registry.nix` fetches prebuilt store paths from cache.nixos.org without Nix: names are nixpkgs
attributes (`nix.ripgrep`, `nix."python3Packages.requests"`, `nix."jq^man"` for one output),
looked up in the channel's Hydra evaluation; narinfo signatures are checked against
cache.nixos.org's key (`GRAFT_NIX_CACHE` / `GRAFT_NIX_PUBLIC_KEYS` for other caches). Nix
closures only reference `/nix/store`, so they are normally used through `isolate`.

## Tooling

- `graft check [--format human|json|github] files...` — every type error, or every syntax
  error, per file; `github` prints PR annotations.
- `graft fmt [--check | --diff] files...` — comment-preserving formatter that verifies each
  item still parses to the same AST; `graft fmt -` formats stdin.
- `graft eval --hashes` — canonical AST hashes that ignore comments, layout and local
  variable names.
- `graft repl` — `:t expr`, `:env`, `:load file`, `:reset`, `:q`.
- `graft lock [file.graft] [-t target]... [--arch arch]... [-o path] [--check]` — resolve and
  write `graft.lock` in the recipe's directory by default (`-o` overrides); `develop`, `env`,
  `task`, `run`, `build`, `install`, `home switch`, and `audit` all look for `graft.lock` next to
  the recipe. Without `-t` it locks `default` and every `shell`, `build`, `app` and `home`
  binding, so `graft build` and `graft develop` (which prefers `dev`) both replay it; with
  `--arch x86_64 --arch aarch64` it resolves them for each machine (entries for architectures not
  named are kept). Another machine's packages are only recorded, never unpacked: a package whose
  signed index gives its SHA-256 is not even downloaded, and a remote archive is downloaded only
  to check its `sha256`. Such a lockfile records each closure under `targets."<name>@<arch>"`; one
  target on one architecture keeps the plain single-closure format. `--check` verifies every
  recorded architecture, so one CI job can check the other machine's lock.
- `graft gc [--dry-run] [--keep-generations n]` — remove what nothing uses. Besides profile, home
  and GraftOS generations, every project that `develop`, `build`, `task`, `run`, `env` or `lock`
  has worked on is a root (`<store>/gcroots/`) while its recipe exists: gc keeps the packages
  its `graft.lock` pins for this machine and the envs and builds it used under that same
  lockfile. Envs and builds from before the lockfile last changed are collected.
- `graft audit [graft.lock | file.graft | debian#openssl]` — known vulnerabilities of every
  package (Debian/Ubuntu/Alpine via OSV by source package, Arch/CachyOS via the Arch security
  tracker; Nix is reported as not audited). Exits 1 when a *fixable* finding reaches
  `--fail-on` (default `high`; `--strict` counts unfixed ones too); `--min-severity`,
  `--fixable` and `--json` shape the report. `graft-os audit [generation]` audits an OS generation.
- `graft pkgbuild fetch aur:<name> | arch:<name> [--rev <commit>]` — vendor a PKGBUILD into
  `./pkgbuilds/<name>`; `graft pkgbuild list` shows vendored recipes and their dependencies.
