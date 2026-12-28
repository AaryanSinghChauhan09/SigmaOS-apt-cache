//! Integration tests for the `apt-cache` CLI — AAA pattern.
//! Uses a fixture `Packages` index in a temp `--lists` directory.

use std::path::PathBuf;
use std::process::Command;

const PACKAGES: &str = "Package: bash\n\
Version: 5.2.15-1\n\
Architecture: amd64\n\
Description: GNU Bourne Again shell\n\
 GNU shell.\n\
Depends: libc6 (>= 2.38), libtinfo6\n\
Filename: pool/main/b/bash/bash_5.2.15-1_amd64.deb\n\
Size: 123456\n\
SHA256: deadbeef\n\
\n\
Package: vim\n\
Version: 2:9.0-1\n\
Architecture: amd64\n\
Description: Vi IMproved editor\n\
\n\
Package: libtinfo6\n\
Version: 6.4-2\n\
Architecture: amd64\n\
Description: terminal info library\n\
\n";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sigmaos_apt_cache"))
}

fn lists_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aptcache-it-{}-{}", tag, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Packages"), PACKAGES).unwrap();
    dir
}

fn run(args: &[&str]) -> std::process::Output {
    bin().args(args).output().unwrap()
}

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn search_finds_by_name_and_description() {
    // Arrange
    let dir = lists_dir("search");
    let d = dir.to_str().unwrap();

    // Act + Assert
    let out = stdout(&run(&["--lists", d, "search", "shell"]));
    assert!(out.contains("bash - GNU Bourne Again shell"), "{out}");
    let out = stdout(&run(&["--lists", d, "search", "VI improved"]));
    // case-insensitive over name+description
    assert!(out.contains("vim"), "{out}");
}

#[test]
fn show_prints_full_record() {
    // Arrange
    let dir = lists_dir("show");
    let d = dir.to_str().unwrap();

    // Act
    let out = stdout(&run(&["--lists", d, "show", "bash"]));

    // Assert
    assert!(out.contains("Package: bash"), "{out}");
    assert!(out.contains("Version: 5.2.15-1"), "{out}");
    assert!(out.contains("Depends: libc6 (>= 2.38), libtinfo6"), "{out}");
    assert!(
        out.contains("Filename: pool/main/b/bash/bash_5.2.15-1_amd64.deb"),
        "{out}"
    );
    assert!(out.contains("SHA256: deadbeef"), "{out}");
}

#[test]
fn show_unknown_package_fails() {
    // Arrange
    let dir = lists_dir("notfound");
    let d = dir.to_str().unwrap();

    // Act + Assert
    let o = run(&["--lists", d, "show", "nonexistent-pkg"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not found"));
}

#[test]
fn stats_counts_records() {
    // Arrange
    let dir = lists_dir("stats");
    let d = dir.to_str().unwrap();

    // Act + Assert
    let out = stdout(&run(&["--lists", d, "stats"]));
    assert_eq!(out.trim(), "3 package records");
}

#[test]
fn empty_lists_dir_fails() {
    // Arrange: dir exists but has no Packages index
    let dir = std::env::temp_dir().join(format!("aptcache-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();

    // Act + Assert
    let o = run(&["--lists", d, "stats"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no Packages index"));
}

#[test]
fn help_exits_zero_on_stdout() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("Usage: apt-cache"));
    assert!(o.stderr.is_empty());
}

#[test]
fn usage_errors_exit_nonzero() {
    // Upstream ParseCommandLine semantics: no command prints the help
    // text and exits 1; an unknown operation exits 100; `search`
    // without a pattern exits 100.
    let dir = lists_dir("usage");
    let d = dir.to_str().unwrap();
    let o = run(&["--lists", d]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).contains("Usage: apt-cache"));
    assert_eq!(run(&["--lists", d, "bogus"]).status.code(), Some(100));
    // `--lists` mode routes through the SigmaOS lists handlers, which
    // report a missing search pattern via usage (exit 2).
    assert_eq!(run(&["--lists", d, "search"]).status.code(), Some(2));
}
