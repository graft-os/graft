# The world record: knowing what you installed

Project environments belong in `graft.graft` devshells. Everything else on a workstation (an
editor's language server, `gh`, rustup, Claude Code, Node.js, a handful of `npm install -g` CLIs)
tends to pile up with no record of what was installed, where, or how to get rid of it.

Nix fixes that by making you declare everything by hand. graft takes the `cargo add` route instead:
install things with ordinary commands, and graft writes down what you asked for in
`~/.config/graft/world.graft`. You never have to write the file, but you can read it, edit it, keep
it in git, and replay it on a new machine.

```text
graft status                 what is tracked, untracked, or missing on this machine
graft adopt --all            record what is already installed (apt, dnf, cargo, known tools)
graft adopt claude           record one tool that is already installed
graft add node@24            install, then record
graft add npm:pnpm           a global npm CLI (or just `npm install -g pnpm`)
graft add apt:htop           sudo apt install htop, then record
graft add dnf:htop           sudo dnf install htop, then record (Fedora)
graft adopt dnf:@kde-desktop-environment   record the dnf group the system is built from
graft add cargo:cargo-nextest
graft remove npm:pnpm        uninstall, then drop from the record
graft remove claude --purge  run its uninstaller or trash what it owns (and, with --purge, its settings)
graft forget apt:htop        drop from the record, leave it installed
graft apply [--dry-run]      install whatever the record has and the machine lacks
graft upgrade apt | dnf      upgrade every system package (`apt:htop` / `dnf:htop` for one)
graft upgrade [node|npm:pnpm] newest Node.js for the recorded spec (node@24 -> 24.x), newer npm tools
```

## `graft yolo`: let graft propose, you answer y/n

```text
$ graft yolo
1. Record what is installed (edits only the world record)
  (1/8) record apt:gh  -- you installed it with apt  [Y/n/a/q]
  ...
2. Tidy up $HOME
  (1/1) move cache ~/.cache/mozilla (549M) to the trash  -- Firefox; regenerated on demand  [y/N/a/q]
3. Name the owners graft cannot tell
  Type who each belongs to (a tool, apt:<package>, or a label such as keep); Enter skips, ? helps.
  (1/2) ~/.gemini (124M)  owner? agy
  (2/2) ~/.freehand (29M)  owner? freehand
4. Install what is missing
5. Maintenance
  (1/2) check for upgrades (graft install packages, Node.js, npm tools)  [y/N/a/q]
  (2/2) garbage-collect graft's store (3 envs, 2 builds, 150 packages unused)  [Y/n/a/q]
```

graft gathers everything `graft status` and `graft home status` would point at, and asks about
each item: Enter takes the capital letter, `a` says yes to the rest of the step, `q` stops.
Recording, caches of 50M or more (in `~/.cache` and inside tools' own directories: cargo's
registry, rustup's downloads, npm's `_cacache`, Go's module cache, Gradle's caches), emptying
month-old trash and `graft gc` default to yes: they only edit the record, move regenerable files
to the trash, or drop what no project uses. Orphans, installing and upgrading default to no.
Each step runs right after its questions, so a tool recorded in step 1 already explains its files
in step 2. For files graft cannot place, step 3 asks you to type the owner (a tool, `apt:<pkg>`, or
a label such as `keep`): Enter skips one, `.` skips the rest, `q` stops. Files only ever move to graft's trash. `--dry-run` lists the proposals; `--yes` accepts
them all. `--json` lists them with a key each, and `--only <key>` (repeatable) accepts just those:
the "정리 제안" tab of `graft ui` shows the proposals as a checklist and applies the ticked ones this way.

## The file

`graft add`, `graft adopt`, `graft remove` and `graft forget` rewrite it, so comments are not kept.
It is ordinary graft: `graft check ~/.config/graft/world.graft` type-checks it.

```ml
let world = {
  node = "24",
  npm = ["pnpm", "typescript@5.7"],
  cargo = ["cargo-nextest"],
  apt = ["curl", "fcitx5", "fcitx5-hangul", "gh"],
  vendor = {
    claude = {
      installer = "curl -fsSL https://claude.ai/install.sh | bash",
      uninstall = "",
      owns = ["~/.local/bin/claude", "~/.local/share/claude"],
      data = ["~/.claude", "~/.claude.json"],
    },
    rustup = {
      installer = "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y",
      uninstall = "rustup self uninstall -y",
      owns = ["~/.rustup", "~/.cargo/bin"],
      data = ["~/.cargo"],
    },
  },
}
```

Set `GRAFT_WORLD` to use another path (for example a dotfiles repository). With `GRAFT_STORE` set
to a separate store and no `GRAFT_WORLD`, the record is `<store>/world.graft`: it belongs to that
store's profile, and a test or sandbox store never touches your own record.

## What each kind of entry means

| Entry | Installed by | graft's role |
| --- | --- | --- |
| `node` | graft | Downloads the official nodejs.org Linux build, checks it against the release's `SHASUMS256.txt`, unpacks it under `~/.graft/world/node/<version>`, and links `node`, `npm`, `npx`, `corepack` into `~/.graft/profile/bin`. `24`, `26`, `24.11.1`, `lts` and `latest` are accepted. |
| `npm` | graft | Each tool gets its own prefix under `~/.graft/world/npm/<name>` and stays pinned to the Node.js release it was installed with, so changing the default Node.js never breaks it. Its executables are linked into the profile. |
| `cargo` | `cargo install` | graft runs `cargo install` / `cargo uninstall` and records the crate. |
| `apt` | apt | graft runs `sudo apt install` / `apt remove` and records the package. |
| `dnf` | dnf | graft runs `sudo dnf install` / `dnf remove` and records the package (Fedora). `@id` entries are comps environments and groups (see below). The field is left out of the file while it is empty. |
| `dnf_removed` | dnf | Packages a recorded group brings in that you removed. `graft apply` installs groups with `--exclude` for them, and removes them where they are installed. |
| `install` | `graft install` | Every `graft install debian#jq` (or `file.graft#target`) records its origin; `graft remove` drops it, and `graft apply` installs what is missing. Origins pointing at a local `.graft` file only replay where that file exists. |
| `vendor` | the tool's own installer | For tools that install and update themselves (rustup, Claude Code, Codex, ...). graft records how to install them and which paths they own, leaves updates to them, and can remove them cleanly. |

### Tools that update themselves

graft does not pin these: fighting a self-updater only breaks it. A vendor entry holds:

- `installer`: shell command `graft apply` runs when the tool is missing.
- `uninstall`: shell command `graft remove` runs; when empty, `graft remove` deletes `owns`.
- `owns`: the program's files. `graft status` uses them to recognise its executables.
- `data`: settings and state, deleted only by `graft remove --purge`.

`graft adopt` fills these in for tools it knows (`rustup`, `claude`, `codex`, `agy`). For any
other executable it records the file and, when the executable is a symlink into a directory under
`$HOME`, that directory. You can override every field:

```bash
graft adopt mytool --installer '<the command you installed it with>'
graft adopt mytool --owns ~/.local/bin/mytool --owns ~/.local/share/mytool
```

`graft remove` shows what it will run and move to graft's trash and asks first (`--yes` skips the
question); `graft home restore` undoes it until `graft home empty-trash`. It refuses paths outside
`$HOME` and shared directories such as `~/.local/bin` or `~/.config`. See
[home-files.md](home-files.md) for the rest of `$HOME`.

### `npm install -g` keeps working

The `npm` graft links into the profile passes `npm install -g <pkg>` to `graft add npm:<pkg>`,
`npm uninstall -g <pkg>` to `graft remove npm:<pkg>`, `npm update -g` to a reinstall, and
`npm ls -g` to the list of graft-managed tools. Everything else goes to npm unchanged. Set
`GRAFT_NPM_PASSTHROUGH=1` to bypass graft.

Global npm installs are for command-line tools. A package without executables is rejected:
make it a project dependency instead.

Switching the default (`graft add node@26`) leaves existing tools on the release they were built
with; `graft status` shows which ones. `graft upgrade` (or `npm update -g`) reinstalls a tool when
it has a newer version or is not on the current default Node.js; `graft upgrade` also moves
`node@24` to the newest 24.x. Releases nothing uses any more are deleted automatically.

### Fedora: the base as groups, then what you changed

A Fedora system is built from comps groups: Fedora KDE is the `kde-desktop-environment`
environment, which pulls in `core`, `kde-desktop`, `kde-apps`, `libreoffice` and more. graft
records that base as groups instead of the two thousand packages it consists of, then what you
added and what you took away:

```ml
let world = {
  dnf = ["@anaconda-tools", "@kde-desktop-environment", "fcitx5", "fcitx5-hangul", "gh"],
  dnf_removed = ["kmahjongg", "kpat"],
  ...
}
```

- `graft status` lists as untracked every installed environment (`@kde-desktop-environment`),
  and every group installed on its own that no environment brings (`@anaconda-tools`). Groups an
  environment brings are not listed separately.
- A package a group brought in that is no longer installed shows up as `-<pkg>`
  (`graft adopt dnf:-kmahjongg`). Packages left out with `--exclude` when the system was built
  are not listed: libdnf5 records only what the group actually installed.
- `graft remove dnf:kmahjongg` on a group member records `dnf:-kmahjongg` by itself.
  `graft add dnf:kmahjongg` (or `graft remove dnf:-kmahjongg`) installs it again and drops the
  removal from the record.
- `graft add dnf:@kde-pim` installs a group; `graft remove dnf:@kde-pim` asks first, then runs
  `dnf remove @kde-pim`.
- `graft apply` installs missing groups with the recorded removals excluded, then removes recorded
  removals that are installed.

graft reads the installed groups from libdnf5's state (`/usr/lib/sysimage/libdnf5/groups.toml`
and `environments.toml`), so this needs dnf5 (Fedora 41 and later).

## How `graft status` finds untracked things

It only reads records that already exist:

- **apt**: `/var/log/apt/history.log*`, keeping packages you asked for (not their automatic
  dependencies, not what the Debian installer set up) that are still installed and still marked
  manual. apt rotates these logs (twelve months by default), so older installs can be missing:
  record them with `graft adopt apt:<pkg>`.
- **dnf**: `dnf history info --json`, keeping packages installed with reason `User` (not their
  dependencies, not group members) that are still installed. Transactions that built the system
  (an image build with `--config`/`--installroot`, kiwi, or the installer) are skipped, so
  the live image's own packages do not show up as yours. Installs made through Discover or GNOME
  Software (PackageKit) are in the same history and count too.
- **cargo**: `~/.cargo/.crates2.json`.
- **npm**: `npm ls -g` of a Node.js that graft does not manage.
- **executables** in `~/.local/bin`, `~/bin`, `~/.cargo/bin`, `~/go/bin` and `/usr/local/bin`,
  matched against vendor entries, known tools, and cargo's records.

Packages installed with `graft install` are listed under `profile`; they are already recorded in
graft's profile generations.

## Where this stops

graft does not intercept `apt install`, `dnf install` or `cargo install`: it reports them as untracked until you
adopt them. Only npm is wrapped, because a graft-managed Node.js would otherwise put global
packages somewhere unrecorded.
