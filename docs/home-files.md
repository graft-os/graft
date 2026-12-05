# Home files: who made everything in `~`

After a while, `~`, `~/.config`, `~/.local/share` and `~/.cache` fill up with entries nobody
remembers creating. `graft home status` lists every dotfile in `~` and every entry of the four XDG
directories, and says who owns each one.

```text
$ graft home status
Home: 121 entries, 18G  (~/.*, ~/.config, ~/.local/share, ~/.local/state, ~/.cache)

Known
  claude (tool)                  6   1.2G  ~/.claude, ~/.claude.json, ~/.local/share/claude, +3 more
  KDE Plasma                    63    39M  ~/.config/KDE, ~/.config/PlasmaDiscoverUpdates, +61 more
  gh (apt)                       1    12K  ~/.config/gh
  ...
Unknown: graft cannot tell who made these  -> graft home claim <path> <owner>
  ~/.gemini      73M  created 2026-12-01

Caches: 958M in 30 entries, regenerated on demand  -> graft home clean --cache
```

`--all` lists every entry, `--json` emits them all, `--no-size` skips measuring disk usage.

## How owners are found

Linux does not record which program created a file, so graft works it out from what it already
knows, most specific first:

1. **Claims** in the world record (`files = { "~/.xinputrc" = "keep" }`, see `graft home claim`).
2. Files written by **`graft home switch`**.
3. **Tools** in the world record and the tools graft knows (`rustup`, `claude`, `codex`, `agy`):
   their `owns` and `data` paths.
4. A built-in **catalog** of desktop environments (KDE Plasma, GNOME, the freedesktop session),
   shells, and common programs, matched by name (`kwinrc`, `.bashrc`, `mesa_shader_cache`).
5. An installed **Debian package or command of the same name** (`~/.config/gh` -> `gh`).

Anything still unknown is yours to name: `graft yolo` asks for each one, and
`graft home claim <path> <owner>` records it. graft does not guess from creation times; an
entry made an hour after an install is as likely a desktop program's as that tool's.

An entry whose owner is no longer installed (a tool whose files are gone, a catalog program none of
whose Debian or Fedora packages is installed, a claim naming an uninstalled tool, `apt:<pkg>` or `dnf:<pkg>`) is an
**orphan**. graft errs on the side of not calling things orphans: an entry is only one when its
owner is known.

Entries under `~/.cache`, and shader caches wherever they are, are **caches**: programs recreate
them on demand.

## Telling graft what it cannot work out

```bash
graft home claim ~/.gemini agy        # a tool: an orphan once agy is gone, and removed by `graft remove agy --purge`
graft home claim ~/.config/foo apt:foo # a Debian package: an orphan once it is uninstalled
graft home claim ~/.config/foo dnf:foo # the same for a Fedora package
graft home claim ~/.xinputrc keep     # any other label: never an orphan
graft home unclaim ~/.xinputrc
```

Claims go into the world record's `files`, next to the rest of what graft knows about the machine:

```ml
let world = {
  ...
  files = {
    "~/.gemini" = "agy",
    "~/.xinputrc" = "keep",
  },
}
```

## Cleaning up, without losing anything

```bash
graft home clean --dry-run     # what would move
graft home clean               # orphans -> trash
graft home clean --cache       # also every cache
graft home clean ~/.foo ~/.config/bar
graft home trash               # what is in the trash, batch by batch
graft home restore             # put the latest batch back (or `graft home restore <id>`)
graft home empty-trash [--older-than 30]
```

Nothing is deleted directly: entries move to `~/.graft/trash/<id>/` until `graft home empty-trash`.
graft refuses to clean anything outside `$HOME`, `$HOME` itself, shared directories (`~/.config`,
`~/.local/bin`, `~/.ssh`, ...) and its own store. An entry whose original path exists again when you
restore stays in the trash instead of overwriting it.

## Removing a program removes its files

`graft remove` uses the same trash:

- `graft remove claude` moves the program (`owns`) to the trash and keeps its settings.
- `graft remove claude --purge` also takes its settings (`data`) and every file claimed for it.
- `graft remove apt:foo --purge` runs `apt purge`, then offers to move the home entries that only
  `foo` explained (`~/.config/foo`, or a catalog group none of whose packages is left).
- `graft remove dnf:foo --purge` runs `dnf remove` (dnf has no purge), then offers the same.

## Keeping the settings you care about

For the few configs worth keeping (an editor, git, a shell prompt), graft keeps a dotfiles
repository next to the world record:

```bash
graft home track ~/.config/nvim ~/.gitconfig   # move into ~/.config/graft/dotfiles/, symlink back
git -C ~/.config/graft init                    # world.graft + dotfiles/: one repository for the machine
graft home sync                                # relink, taking back copies programs rewrote
graft home untrack ~/.config/nvim              # make it a regular directory again
```

```text
~/.config/graft/
├── world.graft                  dotfiles = ["~/.config/nvim", "~/.gitconfig"], ...
└── dotfiles/
    ├── .gitconfig               <- ~/.gitconfig is a symlink to this
    └── .config/nvim/            <- ~/.config/nvim is a symlink to this
```

This is the GNU Stow model, not the `home { files }` one: the files stay writable, programs save
their settings as usual, and every change is already in the repository (`git diff` shows it).
Nothing needs to be re-applied.

- **Drift.** Some programs save by writing a new file and renaming it over the old one, which
  replaces the symlink with a regular file. `graft home status` shows such entries as `drifted`;
  `graft home sync` moves the new content into the repository (the old copy goes to the trash) and
  restores the link.
- **Credentials.** `graft home track` refuses entries that look like they hold credentials (SSH
  and GPG keys, `hosts.yml`, `auth.json`, tokens, `.netrc`, ...), since the repository is meant for
  git. `--allow-secrets` overrides that for a private repository. Large entries get a warning:
  caches and application data do not belong there.
- **A new machine.** Clone the repository to `~/.config/graft` and run `graft apply`: besides
  installing what the record lists, it links every tracked dotfile. A file already in its place
  that is older than the repository copy (a fresh install's default `~/.bashrc`) goes to the trash;
  a newer one is kept and reported, for `graft home sync` to take in.
