#![forbid(unsafe_code)]
//! SigmaOS-apt-cache — apt-cache-style package metadata query.
//!
//! Loads `Packages` indexes from the APT lists directory
//! (`/var/lib/apt/lists`, or `--lists DIR` / `$SIGMAOS_APT_LISTS`)
//! and answers `search`, `show`, and `stats` queries.

use std::path::PathBuf;
use std::process::ExitCode;

use sigmaos_apt_cache::{load_dir, PackageCache};

const DEFAULT_LISTS: &str = "/var/lib/apt/lists";

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("apt-cache: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: apt-cache [--lists DIR] <command>\n\
         \n\
         commands:\n\
         \x20 search <query>   substring search over name+description\n\
         \x20 show <package>    show package record(s)\n\
         \x20 stats             cache statistics";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn load_cache(args: &[String]) -> Result<(PackageCache, Vec<String>), ExitCode> {
    let mut lists_dir = std::env::var("SIGMAOS_APT_LISTS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LISTS));
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--lists" {
            match it.next() {
                Some(d) => lists_dir = PathBuf::from(d),
                None => return Err(fail("--lists requires a directory")),
            }
        } else {
            rest.push(a.clone());
        }
    }
    let cache = load_dir(&lists_dir)
        .map_err(|e| fail(format!("cannot load {}: {e}", lists_dir.display())))?;
    Ok((cache, rest))
}

fn print_record(rec: &sigmaos_apt_cache::PackageRecord) {
    println!("Package: {}", rec.name);
    println!("Version: {}", rec.version);
    println!("Description: {}", rec.description);
    if let Some(src) = &rec.source {
        println!("Source: {src}");
    }
    if !rec.depends.is_empty() {
        println!("Depends: {}", rec.depends.join(", "));
    }
    if let Some(f) = &rec.filename {
        println!("Filename: {f}");
    }
    if let Some(s) = rec.size {
        println!("Size: {s}");
    }
    if let Some(s) = &rec.sha256 {
        println!("SHA256: {s}");
    }
    println!();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    let (cache, rest) = match load_cache(&args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let (cmd, rest) = match rest.split_first() {
        Some(v) => v,
        None => usage(),
    };
    match cmd.as_str() {
        "search" => {
            let query = match rest.first() {
                Some(q) if !q.starts_with('-') => q,
                _ => usage(),
            };
            for rec in cache.search(query) {
                println!("{} - {}", rec.name, rec.description);
            }
            ExitCode::SUCCESS
        }
        "show" => {
            let name = match rest.first() {
                Some(n) if !n.starts_with('-') => n,
                _ => usage(),
            };
            let records = cache.records(name);
            if records.is_empty() {
                return fail(format!("package not found: {name}"));
            }
            for rec in records {
                print_record(rec);
            }
            ExitCode::SUCCESS
        }
        "stats" => {
            println!("{} package records", cache.len());
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
