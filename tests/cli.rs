//! End-to-end tests: run the fimbl binary against scratch files.

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "fimbl-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("files")).unwrap();
        Scratch {
            root: fs::canonicalize(root).unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join("files").join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, text).unwrap();
        p
    }

    fn fimbl(&self, args: &[&str]) -> Result {
        let output = Command::new(env!("CARGO_BIN_EXE_fimbl"))
            .arg("--database")
            .arg(self.root.join("db"))
            .args(args)
            .current_dir(self.root.join("files"))
            .env_remove("FIMBL_DB")
            .output()
            .unwrap();
        Result(output)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Result(Output);

impl Result {
    fn code(&self) -> i32 {
        self.0.status.code().expect("fimbl was killed by a signal")
    }
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.0.stdout).into_owned()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.0.stderr).into_owned()
    }
    #[track_caller]
    fn expect(self, code: i32) -> Self {
        assert_eq!(
            self.code(),
            code,
            "stdout:\n{}\nstderr:\n{}",
            self.stdout(),
            self.stderr()
        );
        self
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn unchanged_files_verify_cleanly() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    let b = t.write("b", "two");
    t.fimbl(&["add", s(&a), s(&b)]).expect(0);
    let r = t.fimbl(&["verify", s(&a), s(&b)]).expect(0);
    assert_eq!(r.stdout(), "");
    t.fimbl(&["verify-all"]).expect(0);
}

#[test]
fn content_change_fails_with_status_1() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    t.write("a", "tampered");
    let r = t.fimbl(&["verify", "a"]).expect(1);
    assert_eq!(r.stdout(), format!("changed: {} (content)\n", s(&a)));
    t.fimbl(&["verify-all"]).expect(1);
    t.fimbl(&["accept", "a"]).expect(0);
    t.fimbl(&["verify-all"]).expect(0);
}

#[test]
fn touch_alone_is_not_a_change() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    let f = fs::File::options().write(true).open(&a).unwrap();
    f.set_modified(std::time::SystemTime::UNIX_EPOCH).unwrap();
    t.fimbl(&["verify", "a"]).expect(0);
}

#[test]
fn mode_change_is_reported() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    fs::set_permissions(&a, fs::Permissions::from_mode(0o777)).unwrap();
    let r = t.fimbl(&["verify", "a"]).expect(1);
    assert!(r.stdout().contains("(mode)"), "{}", r.stdout());
}

#[test]
fn missing_file_is_reported_and_others_still_checked() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    let b = t.write("b", "two");
    let c = t.write("c", "three");
    t.fimbl(&["add", "a", "b", "c"]).expect(0);
    fs::remove_file(&a).unwrap();
    t.write("c", "changed");
    let r = t.fimbl(&["verify-all"]).expect(1);
    assert!(r.stdout().contains(&format!("missing: {}", s(&a))));
    assert!(r
        .stdout()
        .contains(&format!("changed: {} (content)", s(&c))));
    assert!(!r.stdout().contains(s(&b)));
    // verifying by name works even when the file is gone
    t.fimbl(&["verify", s(&a)]).expect(1);
    t.fimbl(&["remove", s(&a)]).expect(0);
}

#[test]
fn adding_a_missing_path_is_reported() {
    let t = Scratch::new();
    let r = t.fimbl(&["add", "nope"]).expect(1);
    assert!(r.stdout().starts_with("missing: "));
}

#[test]
fn symlinks_are_tracked_as_links() {
    let t = Scratch::new();
    t.write("target1", "one");
    t.write("target2", "two");
    let link = t.path("link");
    symlink("target1", &link).unwrap();
    t.fimbl(&["add", "link"]).expect(0);
    let r = t.fimbl(&["list"]).expect(0);
    assert_eq!(r.stdout(), format!("{}\n", s(&link)));

    fs::remove_file(&link).unwrap();
    symlink("target2", &link).unwrap();
    let r = t.fimbl(&["verify", "link"]).expect(1);
    assert!(r.stdout().contains("(link target)"), "{}", r.stdout());
}

#[test]
fn follow_symlinks_also_tracks_the_target() {
    let t = Scratch::new();
    let target = t.write("target", "one");
    fs::create_dir(t.path("sub")).unwrap();
    symlink("../target", t.path("sub/rel")).unwrap();
    t.fimbl(&["--follow-symlinks", "add", "sub/rel"]).expect(0);
    let r = t.fimbl(&["list"]).expect(0);
    assert!(r.stdout().contains(s(&target)), "{}", r.stdout());
    assert!(r.stdout().contains(s(&t.path("sub/rel"))));
    t.write("target", "changed");
    t.fimbl(&["verify-all"]).expect(1);
}

#[test]
fn folders_report_new_and_gone_entries() {
    let t = Scratch::new();
    fs::create_dir(t.path("agents")).unwrap();
    let old = t.write("agents/old.plist", "x");
    t.fimbl(&["add", "agents"]).expect(0);
    let r = t.fimbl(&["list"]).expect(0);
    assert!(r.stdout().contains(s(&old)), "children are tracked too");

    let new = t.write("agents/evil.plist", "y");
    fs::remove_file(&old).unwrap();
    let r = t.fimbl(&["verify", "agents"]).expect(1);
    assert_eq!(
        r.stdout(),
        format!(
            "new in folder: {}\ngone from folder: {}\n",
            s(&new),
            s(&old)
        )
    );
    t.fimbl(&["accept", "agents"]).expect(0);
    t.fimbl(&["verify-all"]).expect(0);
    let r = t.fimbl(&["list"]).expect(0);
    assert!(r.stdout().contains(s(&new)) && !r.stdout().contains(s(&old)));

    t.write("agents/evil.plist", "changed");
    let r = t.fimbl(&["verify", "agents"]).expect(1);
    assert!(r.stdout().contains("(content)"));

    t.fimbl(&["remove", "agents"]).expect(0);
    assert_eq!(t.fimbl(&["list"]).expect(0).stdout(), "");
}

#[test]
fn surprises_are_loud_unless_tolerant() {
    let t = Scratch::new();
    t.write("a", "one");
    t.write("b", "two");
    t.fimbl(&["add", "a"]).expect(0);
    t.fimbl(&["add", "a"]).expect(1);
    t.fimbl(&["--tolerant", "add", "a"]).expect(0);
    t.fimbl(&["verify", "b"]).expect(1);
    t.fimbl(&["remove", "b"]).expect(1);
    t.fimbl(&["--tolerant", "remove", "b"]).expect(0);
    t.fimbl(&["accept", "b"]).expect(1);
    t.fimbl(&["accept", "b", "--tolerant"]).expect(0);
    t.fimbl(&["verify", "b"]).expect(0);
}

#[test]
fn quiet_prints_nothing() {
    let t = Scratch::new();
    t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    t.write("a", "two");
    let r = t.fimbl(&["--quiet", "verify-all"]).expect(1);
    assert_eq!(r.stdout(), "");
    assert_eq!(r.stderr(), "");
}

#[test]
fn corrupt_manifest_fails_with_status_2() {
    let t = Scratch::new();
    t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    fs::write(t.root.join("db/manifest"), "garbage\n").unwrap();
    let r = t.fimbl(&["verify-all"]).expect(2);
    assert!(r.stderr().contains("expected header"), "{}", r.stderr());
}

#[test]
fn unreadable_file_fails_with_status_2() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    if fs::metadata(&a).unwrap().uid() == 0 {
        return; // root can read anything
    }
    fs::set_permissions(&a, fs::Permissions::from_mode(0o000)).unwrap();
    let r = t.fimbl(&["verify-all"]).expect(2);
    assert!(r.stdout().contains("error: "));
}

#[test]
fn manifest_and_history_are_plain_text_and_private() {
    let t = Scratch::new();
    t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    t.write("a", "two");
    t.fimbl(&["accept", "a"]).expect(0);
    let manifest = fs::read_to_string(t.root.join("db/manifest")).unwrap();
    assert!(manifest.starts_with("# fimbl manifest 1\n"));
    let history = fs::read_to_string(t.root.join("db/history")).unwrap();
    let actions: Vec<&str> = history
        .lines()
        .map(|l| l.split('\t').nth(1).unwrap())
        .collect();
    assert_eq!(actions, ["add", "accept"]);
    let mode = fs::metadata(t.root.join("db/manifest")).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn hostile_names_are_escaped_in_output() {
    let t = Scratch::new();
    t.write("esc\x1b[31mred", "x");
    t.fimbl(&["add", "esc\x1b[31mred"]).expect(0);
    let r = t.fimbl(&["list"]).expect(0);
    assert!(r.stdout().contains("esc%1B[31mred"), "{}", r.stdout());
    t.fimbl(&["verify-all"]).expect(0);
}

#[test]
fn print_unit_lists_tracked_paths() {
    let t = Scratch::new();
    let a = t.write("a", "one");
    t.fimbl(&["add", "a"]).expect(0);
    let r = t
        .fimbl(&["print-unit", "launchd", "--exe", "/opt/bin/fimbl"])
        .expect(0);
    assert!(r.stdout().contains(&format!("<string>{}</string>", s(&a))));
    assert!(r.stdout().contains("<string>/opt/bin/fimbl</string>"));
    let r = t.fimbl(&["print-unit", "systemd-path"]).expect(0);
    assert!(r.stdout().contains(&format!("PathChanged={}", s(&a))));
    t.fimbl(&["print-unit", "systemd-service"]).expect(0);
    t.fimbl(&["print-unit", "systemd-timer", "--interval", "600"])
        .expect(0);
}

#[test]
fn legacy_database_gets_a_note() {
    let t = Scratch::new();
    fs::create_dir_all(t.root.join("db/db")).unwrap();
    fs::write(t.root.join("db/db/conf"), "").unwrap();
    let r = t.fimbl(&["list"]).expect(0);
    assert!(r.stderr().contains("fimbl 0.1"), "{}", r.stderr());
}

#[test]
fn print_unit_refuses_names_that_could_inject_directives() {
    let t = Scratch::new();
    fs::create_dir(t.path("watched")).unwrap();
    let ok = t.write("watched/ok", "x");
    t.write("watched/a\nUnit=evil.service", "x");
    t.write("watched/b\x1b[0m", "x");
    t.fimbl(&["add", "watched"]).expect(0);
    for kind in [
        "launchd",
        "systemd-path",
        "systemd-service",
        "systemd-timer",
    ] {
        let r = t.fimbl(&["print-unit", kind]).expect(0);
        let out = r.stdout();
        assert!(!out.contains("evil"), "{kind}: {out}");
        assert!(!out.contains('\x1b'), "{kind}: {out}");
        if kind == "launchd" || kind == "systemd-path" {
            assert!(out.contains(s(&ok)), "{kind}: {out}");
            assert_eq!(r.stderr().matches("warning: not watching").count(), 2);
        }
    }
}

#[test]
fn print_unit_refuses_an_unsafe_database_or_exe() {
    let t = Scratch::new();
    let r = t
        .fimbl(&[
            "print-unit",
            "systemd-service",
            "--exe",
            "/bin/x\nExecStartPre=/bin/evil",
        ])
        .expect(2);
    assert!(r.stdout().is_empty());
    assert!(
        r.stderr().contains("cannot go in a unit file"),
        "{}",
        r.stderr()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fimbl"))
        .args(["--database", "/tmp/fimbl\nevil", "print-unit", "launchd"])
        .env_remove("FIMBL_DB")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
