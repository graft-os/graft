//! Built-in knowledge of who creates which dotfiles: desktop environments, shells, and common
//! programs. Matched against an entry's file name (`kwinrc`, `.bashrc`, `mesa_shader_cache`).
//!
//! A group whose `pkgs` list is non-empty belongs to those system packages (Debian or Fedora
//! names): when none of them is installed any more, its files are reported as orphans. An empty list means "part of every
//! desktop session" and is never an orphan.

use super::dotfiles::Kind;

pub struct Group {
    pub label: &'static str,
    pub pkgs: &'static [&'static str],
    /// Overrides the kind derived from the entry's location (e.g. shader caches in `~/.cache`
    /// are caches, but so are the ones some drivers put in `~/.local/share`).
    pub kind: Option<Kind>,
    pub patterns: &'static [&'static str],
}

pub const GROUPS: &[Group] = &[
    Group {
        label: "KDE Plasma",
        pkgs: &["plasma-workspace", "plasma-desktop"],
        kind: None,
        patterns: &[
            "k*rc",
            "k*-statsrc",
            "kde*",
            "KDE",
            "kde.org",
            "plasma*",
            "Plasma*",
            "kwin*",
            "akonadi*",
            "baloo*",
            "kded*",
            "kactivitymanagerd*",
            "konsole*",
            "ksycoca*",
            "ksmserver*",
            "ksplash*",
            "kscreenlocker*",
            "kscreen*",
            "ksvg*",
            "kcrash*",
            "drkonqi",
            "kwallet*",
            "klipper",
            "knewstuff*",
            "kconf_updaterc",
            "powerdevilrc",
            "powermanagementprofilesrc",
            "bluedevil*",
            "discover*",
            "UserFeedback.org.kde.*",
            "plasma-systemmonitor*",
            "systemmonitor*",
            "emaildefaults",
            "emailidentities",
            "specialmailcollectionsrc",
            "local-mail",
            "apps",
            "systemsettings*",
            "libkunitconversion",
            "org.kde.*",
            "polkit-kde-*",
            "xwaylandvideobridge",
            "user-places.xbel*",
            "Trolltech.conf",
            "kio*",
            "dolphin*",
            "spectacle*",
            "okular*",
            "gwenview*",
            "kate*",
            "kwrite*",
            "sddm",
            "kxmlgui5",
            "kcookiejar*",
            "krunner*",
            "kglobalaccel*",
            "kmail*",
            "kcalc*",
            "kfontinst*",
            "kservicemenus",
        ],
    },
    Group {
        label: "GNOME",
        pkgs: &["gnome-shell"],
        kind: None,
        patterns: &[
            "gnome-*",
            "nautilus",
            "evolution",
            "tracker3",
            "gnome",
            "goa-1.0",
        ],
    },
    Group {
        label: "desktop session",
        pkgs: &[],
        kind: None,
        patterns: &[
            "gtk-*",
            "gtkrc*",
            ".gtkrc*",
            "dconf",
            "mimeapps.list",
            "user-dirs.*",
            "recently-used.xbel",
            "applications",
            "keyrings",
            "fontconfig",
            "fonts",
            ".fonts",
            "icons",
            ".icons",
            "Trash",
            "xsettingsd",
            "session",
            "libaccounts-glib",
            ".face",
            ".face.icon",
            ".xinputrc",
            "appstream",
            "event-sound-cache.*",
            ".Xauthority",
            ".xsession-errors*",
            ".ICEauthority",
            "autostart",
            "menus",
            "desktop-directories",
            "thumbnails",
            "mime",
            "systemd",
            "environment.d",
            "xdg-desktop-portal*",
            "ibus-table",
            "xfce4",
            ".dmrc",
            "speech-dispatcher",
        ],
    },
    Group {
        label: "graphics shader caches",
        pkgs: &[],
        kind: Some(Kind::Cache),
        patterns: &[
            "mesa_shader_cache*",
            "radv_builtin_shaders*",
            "qtshadercache-*",
            "nvidia",
            "nv_*",
            "vulkan",
        ],
    },
    Group {
        label: "audio (PipeWire/PulseAudio)",
        pkgs: &["pipewire", "pulseaudio", "wireplumber"],
        kind: None,
        patterns: &["pulse", "wireplumber", "pipewire", ".pulse*", ".esd_auth"],
    },
    Group {
        label: "bash",
        pkgs: &[],
        kind: None,
        patterns: &[
            ".bashrc",
            ".bash_logout",
            ".profile",
            ".bash_profile",
            ".bash_history",
            ".inputrc",
            ".sudo_as_admin_successful",
            ".hushlogin",
            ".selected_editor",
            "bash",
        ],
    },
    Group {
        label: "less",
        pkgs: &["less"],
        kind: Some(Kind::State),
        patterns: &[".lesshst", "lesshst"],
    },
    Group {
        label: "wget",
        pkgs: &["wget"],
        kind: Some(Kind::State),
        patterns: &[".wget-hsts"],
    },
    Group {
        label: "vim",
        pkgs: &[
            "vim",
            "vim-tiny",
            "vim-gtk3",
            "vim-nox",
            "neovim",
            "vim-enhanced",
            "vim-minimal",
        ],
        kind: None,
        patterns: &[".viminfo", ".vimrc", ".vim", "vim", "nvim"],
    },
    Group {
        label: "OpenSSH",
        pkgs: &["openssh-client", "openssh-clients"],
        kind: None,
        patterns: &[".ssh"],
    },
    Group {
        label: "git",
        pkgs: &["git", "git-core"],
        kind: None,
        patterns: &[".gitconfig", ".git-credentials", "git"],
    },
    Group {
        label: "GnuPG",
        pkgs: &["gnupg", "gpg", "gpgv", "gnupg2"],
        kind: None,
        patterns: &[".gnupg"],
    },
    Group {
        label: "NSS certificate store",
        pkgs: &["libnss3", "nss"],
        kind: None,
        patterns: &[".pki", "pki"],
    },
    Group {
        label: "Flatpak",
        // plasma-browser-integration writes native-messaging hosts into `~/.var/app/<browser>`
        // and xdg-desktop-portal keeps its permission store in `~/.local/share/flatpak/db`,
        // both without Flatpak installed.
        pkgs: &[
            "flatpak",
            "plasma-browser-integration",
            "xdg-desktop-portal",
        ],
        kind: None,
        patterns: &[".var", "flatpak"],
    },
    Group {
        label: "Firefox",
        pkgs: &["firefox-esr", "firefox"],
        kind: None,
        patterns: &["mozilla", ".mozilla"],
    },
    Group {
        label: "Brave",
        pkgs: &["brave-browser"],
        kind: None,
        patterns: &["BraveSoftware"],
    },
    Group {
        label: "dnf",
        pkgs: &["dnf5", "dnf"],
        kind: None,
        patterns: &[
            "libdnf5",
            "dnf5.log*",
            "dnf.log*",
            "dnf.librepo.log*",
            "dnf.rpm.log*",
        ],
    },
    Group {
        label: "Podman",
        pkgs: &["podman"],
        kind: None,
        patterns: &["containers"],
    },
    Group {
        label: "Chromium",
        pkgs: &["chromium"],
        kind: None,
        patterns: &["chromium"],
    },
    Group {
        label: "fcitx5",
        pkgs: &["fcitx5"],
        kind: None,
        patterns: &["fcitx5", "fcitx"],
    },
    Group {
        label: "IBus",
        pkgs: &["ibus", "libibus-1.0-5", "ibus-libs"],
        kind: None,
        patterns: &["ibus"],
    },
    Group {
        label: "fwupd",
        pkgs: &["fwupd"],
        kind: None,
        patterns: &["fwupd"],
    },
    Group {
        label: "Bluetooth (BlueZ)",
        pkgs: &["bluez", "bluez-obexd"],
        kind: None,
        patterns: &["obexd"],
    },
    Group {
        label: "npm",
        pkgs: &[],
        kind: None,
        patterns: &[
            ".npm",
            ".npmrc",
            ".node-gyp",
            "node-gyp",
            ".node_repl_history",
            "npm",
        ],
    },
    Group {
        label: "Python",
        pkgs: &["python3"],
        kind: None,
        patterns: &[
            ".python_history",
            "pip",
            ".ipython",
            "pypoetry",
            "uv",
            "jupyter",
        ],
    },
    Group {
        label: "Go",
        pkgs: &["golang-go", "golang"],
        kind: None,
        patterns: &["go-build", "go"],
    },
    Group {
        label: "Docker",
        pkgs: &["docker-ce", "docker-ce-cli", "docker.io", "moby-engine"],
        kind: None,
        patterns: &[".docker"],
    },
    Group {
        label: "VS Code",
        pkgs: &["code"],
        kind: None,
        patterns: &["Code", ".vscode"],
    },
    Group {
        label: "graft",
        pkgs: &[],
        kind: None,
        patterns: &[".graft", "graft"],
    },
];

/// Glob match supporting `*` anywhere.
pub fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn find(name: &str) -> Option<&'static Group> {
    GROUPS
        .iter()
        .find(|g| g.patterns.iter().any(|p| glob(p, name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob("k*rc", "kwinrc"));
        assert!(glob("k*rc", "kxkbrc"));
        assert!(!glob("k*rc", "kwinrc.bak"));
        assert!(glob("mesa_shader_cache*", "mesa_shader_cache_db"));
        assert!(glob(".bashrc", ".bashrc"));
        assert!(!glob(".bashrc", ".bashrc2"));
        assert!(glob("*", ""));
    }

    #[test]
    fn finds_groups_for_real_names() {
        assert_eq!(find("kwinrc").unwrap().label, "KDE Plasma");
        assert_eq!(
            find("plasma-org.kde.plasma.desktop-appletsrc")
                .unwrap()
                .label,
            "KDE Plasma"
        );
        assert_eq!(
            find("mesa_shader_cache_db").unwrap().label,
            "graphics shader caches"
        );
        assert_eq!(find(".bash_history").unwrap().label, "bash");
        assert_eq!(find("mimeapps.list").unwrap().label, "desktop session");
        assert!(find("antigravity").is_none());
    }
}
