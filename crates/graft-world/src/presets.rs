//! Known self-installing tools: how they are installed and which paths they own, so
//! `graft adopt <name>` can fill in a useful vendor entry without the user writing one.

use super::VendorEntry;

pub struct Preset {
    pub name: &'static str,
    /// Paths that show the tool is installed (any one is enough).
    pub detect: &'static [&'static str],
    pub installer: &'static str,
    pub uninstall: &'static str,
    pub owns: &'static [&'static str],
    pub data: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset {
        name: "rustup",
        detect: &["~/.cargo/bin/rustup"],
        installer: "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y",
        uninstall: "rustup self uninstall -y",
        owns: &["~/.rustup", "~/.cargo/bin"],
        data: &["~/.cargo"],
    },
    Preset {
        name: "claude",
        detect: &["~/.local/bin/claude", "~/.local/share/claude"],
        installer: "curl -fsSL https://claude.ai/install.sh | bash",
        uninstall: "",
        owns: &["~/.local/bin/claude", "~/.local/share/claude"],
        data: &[
            "~/.claude",
            "~/.claude.json",
            "~/.cache/claude",
            "~/.cache/claude-cli-nodejs",
            "~/.local/state/claude",
        ],
    },
    Preset {
        name: "codex",
        detect: &["~/.codex/packages"],
        // The standalone installer from the openai/codex README (Quickstart, Mac or Linux).
        installer: "curl -fsSL https://chatgpt.com/codex/install.sh | sh",
        uninstall: "",
        owns: &["~/.local/bin/codex", "~/.codex/packages"],
        data: &["~/.codex"],
    },
    Preset {
        name: "agy",
        detect: &["~/.local/bin/agy"],
        // Antigravity CLI's native installer (antigravity.google/docs/cli/install).
        installer: "curl -fsSL https://antigravity.google/cli/install.sh | bash",
        uninstall: "",
        owns: &["~/.local/bin/agy"],
        data: &[
            "~/.gemini/antigravity-cli",
            "~/.config/antigravity",
            "~/.cache/antigravity",
        ],
    },
];

pub fn find(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

impl Preset {
    pub fn entry(&self) -> VendorEntry {
        VendorEntry {
            installer: self.installer.to_string(),
            uninstall: self.uninstall.to_string(),
            owns: self.owns.iter().map(|s| s.to_string()).collect(),
            data: self.data.iter().map(|s| s.to_string()).collect(),
        }
    }

    pub fn is_installed(&self) -> bool {
        self.detect
            .iter()
            .any(|p| super::expand_home(p).symlink_metadata().is_ok())
    }
}
