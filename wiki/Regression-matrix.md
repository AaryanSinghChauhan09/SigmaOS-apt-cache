# SigmaOS-apt-cache — Regression Matrix

Regression watch results for Debian point-release compatibility testing.

## Purpose

Track `sigmaos_apt_cache` output compatibility with the Debian reference
`apt-cache` implementation across Debian point releases. Results are
recorded here after each differential verification run.

## Test Matrix

| Reference | Version | Scope | Byte-Identical | Status | Date |
|---|---|---|---|---|---|
| apt (trixie-based userland) | 3.2.2ubuntu0.1 | all 17 subcommands, fresh `pkgcache.bin` | yes — zero diff incl. 481,929-line `policy lib.*`, 1.65M-line `dump`, 619k-line `dotty`/`xvcg`, 82.5k-line `search`, volatile `.deb`/`.changes`, `?`/`~` pattern battery, selector/regex/config edge cases | verified | 2026-12-28 |

## Validation Categories

| Category | Description | Coverage |
|---|---|---|
| basic | All subcommands, plain package args | depends/rdepends/madison/policy/showsrc/showpkg/unmet/pkgnames/stats/dump/dumpavail/dotty/xvcg/showauto/search/show/gencaches |
| selectors | `name`, `name:arch`, `name=ver`, `name/ver`, `name/` (empty release), globs, `/re/` version+release regexes, `?`/`~` patterns, `task^`, multi-arg, virtual packages | 300+ differential cases, zero diff |
| volatile | `.deb` args, `.changes` expansion (Files:/Checksums-*, hash verify, dedup, nested), `file/release` suffix | fixture-verified, zero diff |
| config | `-o` overrides: `AllVersions`, `Show::Version` 0–3, `ShowVirtuals`, `NamesOnly`, `ShowFull`, `GivenOnly`, `APT::Architecture`, pin files | zero diff |
| errors | unresolvable args, bad regexes, corrupt debs, missing files, SIGPIPE (rc=141) | zero diff incl. exit codes |

## Known Divergence

Bracket-class collation inside ERE `[...]` under non-C UTF-8 locales
(ISO-14651 collseq ordering) — `src/ere.rs` implements the verified
C/POSIX model; the reference implementation itself produces different
results across locales. Exact under `LC_ALL=C`/`C.UTF-8`.

## How to Record Results

1. Build a fresh cache: `apt-get -o Dir::Cache=/tmp/aptcache update`
2. Run both tools (`apt-cache -o Dir::Cache=/tmp/aptcache` and
   `sigmaos_apt_cache --pkgcache /tmp/aptcache/pkgcache.bin`) over the
   command/selector matrix; compare stdout+stderr+exit code byte-for-byte
3. Add a row to the Test Matrix above
4. Commit and push to main

## See Also

- [Home](Home.md) — component overview
- [AGENTS.md](../AGENTS.md) — engineering rules
- [STATUS.md](../STATUS.md) — current state dashboard
