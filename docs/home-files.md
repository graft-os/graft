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
  ~/.gemini      73M  created 2026-12-01; maybe agy (tool): created less than a minute after it was installed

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

For anything still unknown, graft compares the entry's creation time with when apt packages and
tools were installed and suggests the install that happened just before (within an hour).

An entry whose owner is no longer installed (a tool whose files are gone, a catalog program none of
whose Debian packages is installed, a claim naming an uninstalled tool or `apt:<pkg>`) is an
**orphan**. graft errs on the side of not calling things orphans: an entry is only one when its
owner is known.

Entries under `~/.cache`, and shader caches wherever they are, are **caches**: programs recreate
them on demand.

## Telling graft what it cannot work out

```bash
graft home claim ~/.gemini agy        # a tool: an orphan once agy is gone, and removed by `graft remove agy --purge`
graft home claim ~/.config/foo apt:foo # a Debian package: an orphan once it is uninstalled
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
