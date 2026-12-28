# SigmaOS-apt-cache — Status, Connections & AI Agent Development Rules

> **Last Inspected:** 2026-12-08 | **Component ID:** `sigmaos-apt-cache` | **License:** `GPL-3.0-or-later`

## 1. Current Working Status

- **Description:** apt-cache package index: PackageRecord store with search/show queries, pkgcache.bin decoder, and apt Configuration parser ports.
- **Working State:** **Implemented & Tested**
- **Component Metadata:** Name `SigmaOS-apt-cache` · Version `0.1.0` · Kind `package_manager` · Category `Package Management`
- **Declared Maturity:** `Implemented` | **Active Registry (`COMPONENTS-ACTIVE.toml`):** No
- **Test Evidence:** 99 tests; pkgcache-native commands verified byte-identical to apt-cache 3.2.2 on a fresh pkgcache: depends/rdepends (full ShowDepends port: VersionList FIFO ordering, CacheSetHelperVirtuals selectors, /re/ ERE pins, pkgPrioSortList via libstdc++ std::sort port — incl. lib.* 340k-line and python3.* outputs, zero diff), madison, policy (with apt_preferences pins + sources.list origins), showsrc, showpkg, unmet (full 13167-line scan + named queries), pkgnames, stats (full inventory + hash tables), dump (full 1.65M-line dump, zero diff), dumpavail (2M-line output, zero diff on fresh cache), dotty (619k-line full graph + arg/modifier variants, zero diff), xvcg (619k-line graph + arg/modifier variants, zero diff), showauto (854-line extended_states Auto-flag list, zero diff), search (full Search port: ERE patterns, PatternMatch bitmap, TranslatedDescriptionsList, provider inheritance, LocalitySort — zero diff incl. 82.5k-line full dump, multi-pattern, regex, UTF-8), show (ShowPackage + DisplayRecordV1/V2 ports + volatile .deb records: ar/tar control extraction, Filename/Size stanza synthesis, merged version lists, SetCandidateVersion overrides, pending-error depcache bail, name/release syntax, corrupt-deb error cascade — zero diff on all fixtures; translated Description-en surgery, Description-md5 injection, volatile .deb arg handling, AllVersions/CANDIDATE + ShowVirtuals config — zero diff incl. version selectors, globs, tasks, arch qualifiers, DisplayRecordV2: full pkgTagSection Write port — TFRewritePackageOrder 3-pass rewrite, hash/filename/conffiles stripping, APT-Manual-Installed via extended_states, APT-Sources Describe + dpkg-status fallback, APT-Pin/APT-Candidate/APT-Release under ShowFull, tty color support — zero diff incl. status-sourced versions, ShowFull, AllVersions, Version=3)
- **Next Milestone:** dep-graph traversal commands (apt-get-style install simulation); all apt-cache 3.2.2 subcommands now ported incl. `gencaches` (byte-identical caches) and `.changes` volatile expansion for `show`
- **Known Limitation:** `src/ere.rs` bracket expressions use the glibc C/POSIX collseq model (exact under `C`/`C.UTF-8`); UTF-8 locales with ISO-14651 collation (en_US/en_IN) reorder punctuation vs letters, so exotic ranges like `[a\-z]`/`[]-a]` may differ — real apt itself diverges across locales. See skill "Differential-parity traps".
- **Primary Language & Build:** `Rust` (`Cargo.toml`)
- **Codebase Footprint:** 8 source file(s), 1 dedicated test file(s), Unit/Inline Tests: Yes
- **Rust Safety Guard:** Yes (`#![forbid(unsafe_code)]` present)
- **Cargo Crates:** `flate2`, `twox-hash`, `xz2`, `zstd`
- **CI Workflows:** `ci.yml`, `component-ci.yml`
- **Git State:** Branch `main` · Remote `https://github.com/AaryanSinghChauhan09/SigmaOS-apt-cache.git` · Last Commit: `cd9ed85 (2026-12-08) chore: forbid unsafe_code at crate roots` · Dirty Paths: 2

## 2. Connection Status (SigmaOS Fleet Interconnectivity)

- **Provides:** sigmaos-apt-cache
- **Consolidation / Suite Status:** Consolidated into suite `apt` (`SigmaOS-daemon-apt`)
- **Fleet Control Plane (`SigmaOS`):** `tools-sigmaos.sh` Present · `AGENTS.md` Present · `COMPONENTS.toml` Registered
- **GitHub Wiki Staging (`wiki/`):** Present & Clean
- **Reverse Dependents (0):** None
- **Declared Dependencies (0, 0 unresolved):**
- None declared (`depends_on = []`).

## 3. AI Agent Rules for Future Development

### 3.1 Core SigmaOS Engineering Rules (Mandatory)

- **No Demo & No Stub:** Every scaffold or placeholder must be upgraded to real, tested, production-ready code. Never leave `todo!()`, `unimplemented!()`, or dummy outputs.
- **SigmaOS Identity Only:** Shipped code, comments, UI strings, and docs must carry SigmaOS identity only — never reference upstream/external project names in shipped code or UI.
- **Verification Gate:** Before marking any change done:
  - Enforce `#![forbid(unsafe_code)]` in crate root (`src/lib.rs` / `src/main.rs`).
  - Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build`, and `cargo test`.
- **Testing Standard (AAA + FIRST):** Write Fast, Isolated, Repeatable, Self-Validating, Timely tests using Arrange-Act-Assert, including deterministic failure-path tests.
- **Security & Git Hygiene:** Single `main` branch (feature branches only for tested work, merged after tests pass). Never commit secrets/keys/tokens; use env vars or SigmaOS secret manager. Maintain `GPL-3.0-or-later` licensing and SOLID/DRY/KISS/YAGNI principles.
- **Registry Sync:** Keep `COMPONENT.toml` truthful and run `make verify` in `SigmaOS` when changing `[contract]` `provides` or `depends_on`.

### 3.2 Domain-Specific Rules (Package Management, Build Systems & ISO/Installer)

Architectural and reliability patterns inspired by mature open-source components in this domain:

- **Comparable Open-Source Inspirations:** pacman & libalpm (atomic package transactions & lockfiles); Nix & Cargo (reproducible, content-addressed build graphs); archiso & Calamares (live-ISO pipelines & defensive installers).

- Guard all destructive disk/package operations behind explicit `--dry-run` / confirmation checks and transaction lockfiles.
- Verify cryptographic signatures/checksums before extracting or installing artifacts; fail closed on mismatch.
- Keep builds reproducible and chroot-clean without relying on host-mutable global state.
- Validate shell pipelines with `bash -n`, `set -euo pipefail`, and QEMU/container smoke tests where applicable.

## 4. Future Development Plan (Open-Source Inspired Roadmap)

### 4.1 Immediate Actions (Stabilize & Verify)

- [ ] Deliver declared next milestone: Hardware and runtime integration.

### 4.2 Architecture & Feature Roadmap (Package Management, Build Systems & ISO/Installer)

1. Implement atomic, lockfile-guarded transactions with pre/post-transaction hooks and rollback snapshots (pacman/Nix pattern).
2. Enforce cryptographic signature + SHA-256/BLAKE3 manifest verification across all build and install pipelines.
3. Wire reproducible chroot/container builds and QEMU boot/install smoke tests into CI.

## Debian-track readiness (agent guide)

This component ships as a `sigmaos-*` `.deb` in the `trixie-sigmaos` apt
overlay: `scripts/build-deb.sh` builds it, `tests/build-deb.sh` verifies
control fields/payload, and the `deb-lintian` CI job gates on lintian
errors. Open release gates before it is "ready to use" on installed
systems:

1. **Signed publish** — the `.deb` must be ingested into the
   `trixie-sigmaos` reprepro suite by `SigmaOS-pkgs-deb`
   (`publish-deb.sh`) with a maintainer-held GPG signing key
   (`SIGMAOS_DEB_SIGN_KEY` from CI secrets, never committed).
2. **Repo hosting** — the suite must be served over HTTPS and referenced
   via `SIGMAOS_DEB_REPO_URL` when building the Debian live image.
3. **Installed-system verification** — `apt install sigmaos-*` on a
   clean trixie system; `piuparts` install/upgrade and `autopkgtest`
   smoke (`--help`, exit codes) are still TODO in CI.
4. **Parity upkeep** — keep differential tests vs the reference tool
   current as Debian point releases land; bump `COMPONENT.toml`
   `next_milestone` when a gate flips.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Next milestone:** dep-graph traversal (apt-get-style install simulation)
- **Test evidence:** cargo test (99 tests incl. pkgcache decode failure paths + XXH3 hash round-trip, stanza_at offsets, config parser, stanza_field tagfile-folding ports); verified live byte-identical to apt-cache 3.2.2 on a fresh pkgcache: depends/rdepends, madison, policy, showsrc, showpkg, unmet, pkgnames, stats, dump, dumpavail, dotty, xvcg, showauto, search, show (incl. `?`/`~` pattern DSL + depcache matchers, volatile `.deb`/`.changes` records, lazy policy/pin-file semantics), gencaches (byte-identical pkgcache.bin/srcpkgcache.bin)
- Declared next milestone: dep-graph traversal (apt-get-style install simulation)
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
