//! fimbl: a very simple file integrity checker.

#[cfg(not(unix))]
compile_error!("fimbl supports Unix-like systems (macOS, Linux, BSD) only");

mod commands;
mod error;
mod escape;
mod fingerprint;
mod manifest;
mod notify;
mod paths;
mod report;
mod suggest;
mod units;

use clap::{Parser, Subcommand, ValueEnum};
use commands::Options;
use error::FimblError;
use manifest::Manifest;
use report::{exit_code, Finding};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// fimbl - check that files have not changed since you last accepted them
///
/// Exit status: 0 when nothing was found, 1 when something changed or was
/// unexpected, 2 when fimbl could not do its job.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Directory holding the manifest [default: $XDG_CONFIG_HOME/fimbl,
    /// or ~/.config/fimbl]
    #[arg(short, long, global = true, value_name = "DIR", env = "FIMBL_DB")]
    database: Option<PathBuf>,

    /// Tolerate already-tracked paths on add (verifying them instead),
    /// and untracked paths on accept (adding them) and remove
    #[arg(short, long, global = true)]
    tolerant: bool,

    /// Given a symlink, also track the file it finally points to
    #[arg(short = 's', long, global = true)]
    follow_symlinks: bool,

    /// Print nothing: report through the exit status alone
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,

    /// Print more detail
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Also show findings as a desktop notification
    #[arg(short, long, global = true)]
    notify: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start tracking files, symlinks and folders
    ///
    /// A folder is tracked by its list of entries, and the files and
    /// symlinks directly in it are tracked too. Subfolders are listed but
    /// not descended into.
    Add {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Stop tracking paths (a folder's entries go with it)
    Remove {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// List the tracked paths
    List,
    /// Check the given paths against their accepted fingerprints
    Verify {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Check every tracked path
    VerifyAll,
    /// Accept the current state of tracked paths after a legitimate change
    ///
    /// For a folder, this accepts its list of entries: new files are
    /// tracked and vanished ones dropped. A changed file inside it must
    /// be accepted by name.
    Accept {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Print paths worth considering on this system, one per line
    ///
    /// Review the list, then pass the ones you want to `fimbl add`.
    Suggest,
    /// Print a service definition that runs `verify-all --notify`
    ///
    /// Nothing is installed: redirect the output to where your system
    /// expects it. The watch lists come from the paths tracked now, so
    /// print the definition again after adding paths.
    PrintUnit {
        #[arg(value_enum)]
        kind: UnitKind,
        /// Seconds between scheduled checks
        #[arg(long, default_value_t = 3600)]
        interval: u64,
        /// Path of the fimbl binary the service should run [default: this one]
        #[arg(long, value_name = "PATH")]
        exe: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum UnitKind {
    /// launchd user agent (macOS): ~/Library/LaunchAgents/io.github.curvelogic.fimbl.plist
    Launchd,
    /// systemd user service: ~/.config/systemd/user/fimbl.service
    SystemdService,
    /// systemd user timer: ~/.config/systemd/user/fimbl.timer
    SystemdTimer,
    /// systemd user path unit: ~/.config/systemd/user/fimbl.path
    SystemdPath,
}

fn home() -> Result<PathBuf, FimblError> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or(FimblError::NoHome)
}

fn database_dir(cli: &Cli) -> Result<PathBuf, FimblError> {
    if let Some(dir) = &cli.database {
        return Ok(paths::absolute(dir)?);
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map_or_else(|| home().map(|h| h.join(".config")), Ok)?;
    Ok(config.join("fimbl"))
}

/// fimbl before 0.2 kept a sled database in `db`; say so once, if that
/// is all there is.
fn legacy_note(dir: &Path) {
    let legacy = dir.join("db");
    if legacy.join("conf").exists() && !dir.join(manifest::MANIFEST_FILE).exists() {
        eprintln!(
            "fimbl: note: {} is a database from fimbl 0.1, which this version does not read.\n\
             fimbl: note: list its files with the old version (fimbl list), then add them again.",
            legacy.display()
        );
    }
}

fn run(cli: &Cli) -> Result<Vec<Finding>, FimblError> {
    let dir = database_dir(cli)?;
    if !cli.quiet {
        legacy_note(&dir);
    }
    let mut manifest = Manifest::load(&dir)?;
    let options = Options {
        tolerant: cli.tolerant,
        follow_symlinks: cli.follow_symlinks,
    };
    let findings = match &cli.command {
        Command::Add { paths } => commands::add(&mut manifest, paths, &options),
        Command::Remove { paths } => commands::remove(&mut manifest, paths, &options),
        Command::Accept { paths } => commands::accept(&mut manifest, paths, &options),
        Command::Verify { paths } => commands::verify(&manifest, paths, &options),
        Command::VerifyAll => commands::verify_all(&manifest),
        Command::List => {
            list(&manifest, cli.verbose);
            vec![]
        }
        Command::Suggest => {
            for path in suggest::suggestions(&home()?) {
                emit(&format!("{}\n", escape::escape(path.as_os_str())));
            }
            vec![]
        }
        Command::PrintUnit {
            kind,
            interval,
            exe,
        } => {
            let exe = match exe {
                Some(exe) => exe.clone(),
                None => std::env::current_exe()?,
            };
            for path in [&exe, &dir] {
                if !units::unit_safe(path) {
                    return Err(FimblError::UnitUnsafe(path.clone()));
                }
            }
            let (watch, skipped) = units::partition(manifest.paths());
            for path in &skipped {
                eprintln!(
                    "fimbl: warning: not watching {}: its name cannot go in a unit file",
                    escape::escape(path.as_os_str())
                );
            }
            let unit = match kind {
                UnitKind::Launchd => units::launchd(&exe, &dir, *interval, &watch),
                UnitKind::SystemdService => units::systemd_service(&exe, &dir),
                UnitKind::SystemdTimer => units::systemd_timer(*interval),
                UnitKind::SystemdPath => units::systemd_path(&watch),
            };
            emit(&unit);
            vec![]
        }
    };
    manifest.save()?;
    Ok(findings)
}

fn list(manifest: &Manifest, verbose: bool) {
    if verbose {
        eprintln!(
            "manifest: {}",
            manifest.dir().join(manifest::MANIFEST_FILE).display()
        );
    }
    for (path, record) in manifest.iter() {
        let path = escape::escape(path.as_os_str());
        if verbose {
            let kind = record.fingerprint.content.kind();
            emit(&format!(
                "{path}\t{kind}\taccepted {}\n",
                utc_date(record.accepted)
            ));
        } else {
            emit(&format!("{path}\n"));
        }
    }
}

/// Format Unix seconds as an ISO 8601 UTC time.
fn utc_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Print to stdout. A closed pipe (`fimbl list | head`) ends output
/// quietly; any other write failure is an error.
fn emit(text: &str) {
    if let Err(e) = io::stdout().lock().write_all(text.as_bytes()) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("fimbl: cannot write output: {e}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match run(&cli) {
        Ok(findings) => {
            if !cli.quiet {
                for finding in &findings {
                    emit(&format!("{finding}\n"));
                }
            }
            if cli.notify && !findings.is_empty() {
                if let Err(e) = notify::send("fimbl", &notify::message(&findings)) {
                    eprintln!("fimbl: notification failed: {e}");
                }
            }
            exit_code(&findings)
        }
        Err(e) => {
            if !cli.quiet {
                eprintln!("fimbl: {e}");
            }
            if cli.notify {
                let _ = notify::send("fimbl", &format!("fimbl could not run: {e}"));
            }
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::utc_date;

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_date(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_date(1_766_102_400), "2025-12-19T00:00:00Z");
    }
}
