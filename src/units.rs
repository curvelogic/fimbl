//! Service definitions that run `fimbl verify-all --notify` on a
//! schedule, and when tracked files change. fimbl prints them; the user
//! decides where to install them.

use std::path::{Path, PathBuf};

pub const LAUNCHD_LABEL: &str = "io.github.curvelogic.fimbl";

/// True if `path` can be written into a unit or plist exactly: valid
/// UTF-8 with no control characters. A newline in a file name could
/// otherwise add directives to a systemd unit, and other control
/// characters make a plist invalid.
pub fn unit_safe(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| !s.chars().any(char::is_control))
}

/// Split paths into those that can go into a unit and those that cannot.
pub fn partition(paths: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    paths.into_iter().partition(|p| unit_safe(p))
}

/// The command a scheduled check runs.
fn command(exe: &Path, database: &Path) -> Vec<String> {
    vec![
        exe.to_string_lossy().into_owned(),
        "--database".into(),
        database.to_string_lossy().into_owned(),
        "--notify".into(),
        "verify-all".into(),
    ]
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A launchd user agent: runs at load, every `interval` seconds, and when
/// any tracked path changes.
pub fn launchd(exe: &Path, database: &Path, interval: u64, watch: &[PathBuf]) -> String {
    let args: String = command(exe, database)
        .iter()
        .map(|a| format!("    <string>{}</string>\n", xml(a)))
        .collect();
    let watch: String = watch
        .iter()
        .map(|p| format!("    <string>{}</string>\n", xml(&p.to_string_lossy())))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>StartInterval</key>
  <integer>{interval}</integer>
  <key>WatchPaths</key>
  <array>
{watch}  </array>
</dict>
</plist>
"#
    )
}

/// Quote one argument for a systemd `ExecStart=` line.
fn systemd_quote(arg: &str) -> String {
    let escaped = arg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    format!("\"{escaped}\"")
}

/// A systemd user service that runs one check.
pub fn systemd_service(exe: &Path, database: &Path) -> String {
    let exec: Vec<String> = command(exe, database)
        .iter()
        .map(|a| systemd_quote(a))
        .collect();
    format!(
        "[Unit]\n\
         Description=Check the files tracked by fimbl\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={}\n",
        exec.join(" ")
    )
}

/// A systemd user timer that starts `fimbl.service` every `interval`
/// seconds.
pub fn systemd_timer(interval: u64) -> String {
    format!(
        "[Unit]\n\
         Description=Run fimbl regularly\n\
         \n\
         [Timer]\n\
         OnBootSec=2min\n\
         OnUnitActiveSec={interval}s\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

/// A systemd user path unit that starts `fimbl.service` when a tracked
/// path changes.
pub fn systemd_path(watch: &[PathBuf]) -> String {
    let lines: String = watch
        .iter()
        .map(|p| format!("PathChanged={}\n", p.to_string_lossy().replace('%', "%%")))
        .collect();
    format!(
        "[Unit]\n\
         Description=Run fimbl when a tracked file changes\n\
         \n\
         [Path]\n\
         {lines}\
         Unit=fimbl.service\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_paths_are_detected() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        assert!(unit_safe(Path::new("/home/u/my file")));
        assert!(!unit_safe(Path::new("/a\nUnit=evil.service")));
        assert!(!unit_safe(Path::new("/a\x1b[0m")));
        assert!(!unit_safe(Path::new(OsStr::from_bytes(b"/bad\xff"))));
        let (safe, skipped) = partition(vec![PathBuf::from("/ok"), PathBuf::from("/x\ny")]);
        assert_eq!(safe, [PathBuf::from("/ok")]);
        assert_eq!(skipped, [PathBuf::from("/x\ny")]);
    }

    #[test]
    fn launchd_escapes_xml() {
        let plist = launchd(
            Path::new("/opt/fimbl"),
            Path::new("/u/a&b"),
            60,
            &[PathBuf::from("/u/<x>")],
        );
        assert!(plist.contains("<string>/u/a&amp;b</string>"));
        assert!(plist.contains("<string>/u/&lt;x&gt;</string>"));
        assert!(plist.contains("<integer>60</integer>"));
    }

    #[test]
    fn systemd_quotes_arguments() {
        let unit = systemd_service(Path::new("/bin/fimbl"), Path::new("/u/my db/100%$"));
        assert!(unit.contains(r#""--database" "/u/my db/100%%$$""#));
        assert!(systemd_path(&[PathBuf::from("/a%b")]).contains("PathChanged=/a%%b\n"));
    }
}
