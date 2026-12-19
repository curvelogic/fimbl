//! Desktop notifications, using what the OS already provides:
//! `osascript` on macOS and `notify-send` (libnotify) elsewhere.

use crate::report::Finding;
use std::process::{Command, Stdio};

/// Build the one-line message for a set of findings.
pub fn message(findings: &[Finding]) -> String {
    let n = findings.len();
    let first = findings[0].to_string();
    match n {
        1 => first,
        _ => format!("{first} (and {} more)", n - 1),
    }
}

/// Show a notification. Returns an error message if no notifier worked.
pub fn send(title: &str, body: &str) -> Result<(), String> {
    let mut command = if cfg!(target_os = "macos") {
        // The text is passed as an argument, never spliced into the script.
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            title,
            body,
        ]);
        c
    } else {
        let mut c = Command::new("notify-send");
        c.args(["--urgency=critical", "--app-name=fimbl", "--", title, body]);
        c
    };
    let name = command.get_program().to_string_lossy().into_owned();
    match command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{name} failed ({status})")),
        Err(e) => Err(format!("cannot run {name}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn message_summarises() {
        let f = |p: &str| Finding::Missing {
            path: PathBuf::from(p),
        };
        assert_eq!(message(&[f("/a")]), "missing: /a");
        assert_eq!(
            message(&[f("/a"), f("/b"), f("/c")]),
            "missing: /a (and 2 more)"
        );
    }
}
