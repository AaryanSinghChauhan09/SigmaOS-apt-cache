# SigmaOS-apt-cache Component Wiki

apt-cache package index: PackageRecord store with search/show queries plus pkgcache.bin decoder, apt Configuration parser, and all 17 upstream subcommands.

## Overview

`SigmaOS-apt-cache` is a faithful Rust port of the package-query tool:

- **Cache decode** — `src/cache.rs` reads `pkgcache.bin` (the binary
  package cache) directly; `src/gen*.rs` + `src/mmap.rs` implement the
  `gencaches` cache-generation pipeline producing byte-identical
  `pkgcache.bin`/`srcpkgcache.bin`.
- **Parsers** — `src/tagfile.rs` (deb822/tagfile field folding),
  `src/config.rs` (apt `Configuration` tree + `-o`/`--option`
  overrides), `src/ere.rs` (glibc-faithful POSIX ERE incl. bracket
  collation semantics), `src/changes.rs` (`.changes` `Files:` stanza
  verification and volatile expansion).
- **Resolution** — `src/patterns.rs` ports the full `?`/`~` pattern DSL
  and `src/depcache.rs` the dependency-state engine behind
  `?installed`/`?broken`/`~` short forms.
- **Commands** — `depends`, `rdepends`, `madison`, `policy`, `showsrc`,
  `showpkg`, `unmet`, `pkgnames`, `stats`, `dump`, `dumpavail`,
  `dotty`, `xvcg`, `showauto`, `search`, `show`, `gencaches`.

## Component contract

- **Provides:** `sigmaos-apt-cache`
- **Maturity:** Implemented
- **Language:** rust

## Verification

99 cargo tests; every subcommand verified byte-identical to the
reference implementation on a fresh `pkgcache.bin` — including
340k-line `depends lib.*`, 1.65M-line `dump`, 619k-line `dotty`/`xvcg`
graphs, 82.5k-line `search` dumps, volatile `.deb`/`.changes` records,
and the full `?`/`~` pattern battery. Gates: `cargo fmt --check`,
`cargo clippy -- -D warnings`, `cargo build`, `cargo test`.

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

- Run the build/test/lint gates documented in `AGENTS.md` and `README.md`
  before committing (e.g. `cargo build`, `cargo test`,
  `cargo clippy -- -D warnings`, `cargo fmt --check` for Rust crates).
- Agents must read `.agents/skills/sigmaos-apt-cache-maintenance/SKILL.md` before changing code, tests, manifests, or docs.
- Differential-test against a fresh cache (`apt-get -o Dir::Cache=... update`)
  and pass `--pkgcache` to both tools — a stale `pkgcache.bin` produces
  false diffs.

## See Also

- [Home](Home.md)
- [Regression matrix](Regression-matrix.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---
