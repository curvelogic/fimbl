//! A starter list of paths worth tracking: common places for persistence
//! (login items, shell start-up files, autostart entries) and for
//! credentials. It is a suggestion to review, not a policy.

use std::fs;
use std::path::{Path, PathBuf};

const COMMON: &[&str] = &[
    "~/.profile",
    "~/.bashrc",
    "~/.bash_profile",
    "~/.zshenv",
    "~/.zprofile",
    "~/.zshrc",
    "~/.config/fish/config.fish",
    "~/.ssh/authorized_keys",
    "~/.ssh/config",
    "~/.gitconfig",
    "~/.config/git/config",
    "/etc/hosts",
];

const MACOS: &[&str] = &[
    "~/Library/LaunchAgents",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
];

const LINUX: &[&str] = &[
    "~/.config/autostart",
    "~/.config/systemd/user",
    "~/.config/environment.d",
    "/etc/sudoers.d",
];

/// The suggested paths that exist and can be read, for this OS.
pub fn suggestions(home: &Path) -> Vec<PathBuf> {
    let specific = if cfg!(target_os = "macos") {
        MACOS
    } else {
        LINUX
    };
    COMMON
        .iter()
        .chain(specific)
        .map(|p| match p.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => PathBuf::from(p),
        })
        .filter(|p| readable(p))
        .collect()
}

fn readable(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::read_dir(path).is_ok(),
        Ok(_) => fs::File::open(path).is_ok(),
        Err(_) => false,
    }
}
