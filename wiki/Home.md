# SigmaOS-apt-cache

apt-cache package index: pkgcache.bin decoder, apt Configuration parser,
PackageRecord store with search/show queries, and all 17 upstream
apt-cache subcommands.

## Overview

`SigmaOS-apt-cache` — a faithful Rust port of the package-query surface:
pkgcache binary decode (`src/cache.rs`), apt `deb822`/`tagfile` parsing
(`src/tagfile.rs`), the apt `Configuration` parser (`src/config.rs`),
`apt_preferences` pin evaluation (`src/preferences.rs`), the full
`?`/`~` pattern DSL with depcache matchers (`src/patterns.rs`,
`src/depcache.rs`), glibc-faithful ERE matching (`src/ere.rs`), source
records (`src/srcrecords.rs`), `.changes` volatile-file expansion
(`src/changes.rs`), and the `gencaches` cache-generation pipeline.

Verified with `cargo fmt --check`, `cargo clippy -- -D warnings`, and
`99/99` passing tests (`76` lib + `16` bin + `7` integration). Every
subcommand — `depends`, `rdepends`, `madison`, `policy`, `showsrc`,
`showpkg`, `unmet`, `pkgnames`, `stats`, `dump`, `dumpavail`, `dotty`,
`xvcg`, `showauto`, `search`, `show`, `gencaches` — is verified
**byte-identical** to the reference implementation on a fresh
`pkgcache.bin`, including multi-megabyte outputs, error/notice paths,
volatile `.deb`/`.changes` records, and selector edge cases.

It follows the fleet-wide engineering principles: single responsibility,
fail-fast errors, secure defaults, AAA-tested code, and SigmaOS identity
only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
- [Regression matrix](Regression-matrix.md) — Debian point-release parity watch

## Debian-track readiness

Ships as a `sigmaos-*` `.deb` in the `trixie-sigmaos` apt overlay
(`scripts/build-deb.sh`, `deb-lintian` CI gate). Open release gates —
signed publish via `SigmaOS-pkgs-deb`, HTTPS hosting via
`SIGMAOS_DEB_REPO_URL`, installed-system `apt install` +
piuparts/autopkgtest verification — are tracked in `STATUS.md`
"Debian-track readiness". Fleet release checklist: SigmaOS-meta
`STATUS.md` "Debian-edition readiness".
