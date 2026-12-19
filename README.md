# fimbl

A very simple command-line file integrity checker for the paranoid.
`fimbl` checks that the files you name have not changed since you last
accepted them, and says so loudly when they have.

It runs on macOS and Linux (and other Unix-like systems).

## Installation

On macOS: `brew install curvelogic/tap/fimbl`

On Linux, download a release binary or build from source with
`cargo install --path .`.

## Usage

Add files, symlinks or folders (_manually_):

```shell
fimbl add ~/.zshrc ~/.ssh/authorized_keys ~/Library/LaunchAgents
```

...and check them (somewhere in _automation_):

```shell
fimbl verify-all
```

If something changed legitimately, accept it:

```shell
fimbl accept ~/.zshrc
```

| Command | What it does |
| --- | --- |
| `add PATH...` | Start tracking paths |
| `verify PATH...` | Check the given paths |
| `verify-all` | Check every tracked path |
| `accept PATH...` | Accept the current state after a legitimate change |
| `remove PATH...` | Stop tracking paths |
| `list` | List tracked paths (`--verbose` adds kind and acceptance time) |
| `suggest` | Print paths worth considering on this system |
| `print-unit KIND` | Print a launchd or systemd definition for scheduled checks |

More help: `fimbl --help` or `fimbl <command> --help`.

### What is checked

- **Files:** content (SHA3-256), permission bits and owner. Timestamps
  are ignored, so `touch` is not an alarm.
- **Symlinks:** tracked as links. Repointing a link is a change. Add
  `--follow-symlinks` to track the file it points to as well.
- **Folders:** the list of entries, so a new file in
  `~/Library/LaunchAgents` is reported. The files and symlinks directly
  inside are tracked too. Subfolders are listed but not descended into.
  On macOS, Finder may create a `.DS_Store` file in a folder you browse;
  accept the folder once if it does.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | Nothing found |
| 1 | Something changed or was unexpected (a finding is printed for each) |
| 2 | fimbl could not do its job (an unreadable file, a corrupt manifest) |

Surprises are findings: adding a path that is already tracked, or
removing or accepting one that is not, exits 1 unless you pass
`--tolerant`. `--quiet` prints nothing and reports through the status
alone. `--notify` also shows findings as a desktop notification.

## Scheduled checks

fimbl does not run in the background itself. Let the OS run
`fimbl verify-all --notify` on a schedule and whenever a tracked file
changes. `fimbl print-unit` prints a definition for you to install; the
watch list comes from the paths tracked now, so print it again after
adding paths.

### macOS (launchd)

```shell
fimbl print-unit launchd > ~/Library/LaunchAgents/io.github.curvelogic.fimbl.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.curvelogic.fimbl.plist
```

The agent checks at login, hourly (`--interval` to change), and seconds
after any tracked path changes. Notifications come through `osascript`.
If you installed with Homebrew, pass `--exe "$(brew --prefix)/bin/fimbl"`
so the agent survives upgrades. To reload after printing it again, run
`launchctl bootout gui/$(id -u)/io.github.curvelogic.fimbl` first.

### Linux (systemd user units)

```shell
mkdir -p ~/.config/systemd/user
for kind in service timer path; do
  fimbl print-unit systemd-$kind > ~/.config/systemd/user/fimbl.$kind
done
systemctl --user daemon-reload
systemctl --user enable --now fimbl.timer fimbl.path
```

Notifications use `notify-send` (libnotify). Without systemd, a crontab
line does the scheduling: `0 * * * * fimbl --quiet --notify verify-all`.

## Where the data lives

The manifest is a plain-text file in `$XDG_CONFIG_HOME/fimbl`, or
`~/.config/fimbl` (override with `--database DIR` or `FIMBL_DB`). Each
line is one tracked path with its kind, hash or target, mode, owner and
acceptance time. It is rewritten atomically, readable and diffable. An
append-only `history` file beside it logs every add, accept and remove.

fimbl 0.1 kept a sled database in `~/.config/fimbl/db`, which this
version does not read. List its files with the old version
(`fimbl list`) and add them again.

## Rationale and provisos

This was conceived as an ultra simplistic tool to support periodic
checks that various configuration files were not being tampered with.

There are a zillion ways to do it better:

 - you could use git to manage these files and use git status
 - you might have a proper file integrity solution
 - you might have files under some regime managed by the OS
 - you could stick hashes in a public blockchain notarising them for all
   eternity...

...but whatever else is going on, you can still use `fimbl` to check in
periodically for peace of mind.

Of course, by itself, `fimbl` does not ensure the files are not being
tampered with. Someone with your access can `fimbl accept` the changes
without your knowledge, or edit the manifest. Some cheap ways to make
that harder:

- make the manifest immutable (`chflags uchg` on macOS, `sudo chattr +i`
  on Linux), so a silent edit needs an extra, visible step (lift it
  before `add`, `accept` or `remove`);
- keep a copy of the manifest, or its hash, somewhere else;
- watch the manifest itself from another tool.
