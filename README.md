# SigmaOS-apt-cache

`apt-cache`-compatible package cache query tool for SigmaOS — substring search, record display, and cache statistics over the local apt package lists.

- **Category:** Package Management
- **Engine:** package_manager
- **Language:** Rust

## Usage

```sh
apt-cache [--lists DIR] search <query>   # substring search over name+description
apt-cache [--lists DIR] show <package>    # show package record(s)
apt-cache -o APT::Cache::AllVersions=0 show <pkg>  # -o/--option config overrides
apt-cache [--lists DIR] stats             # cache statistics
apt-cache --pkgcache FILE stats           # full pkgCache stats (real apt behavior)
apt-cache --lists DIR stats               # record count from lists indexes
apt-cache pkgcache [FILE]                 # decode pkgcache.bin header + XXH3 integrity
    options: --arch ARCH, --apt-version VER
apt-cache --pkgcache FILE search <query>  # query the binary cache instead of lists
apt-cache --pkgcache FILE show <package>
sigmaos-apt-cache depends <pkg>            # dep clauses over pkgcache.bin (all types)
sigmaos-apt-cache rdepends <pkg>           # reverse dependencies over pkgcache.bin
sigmaos-apt-cache madison <pkg>            # version table with index origins
sigmaos-apt-cache policy <pkg>             # installed/candidate + version table
sigmaos-apt-cache showpkg <pkg> [<pkg>...] # DumpPackage port: versions, desc langs,
                                           # reverse deps, deps, provides
sigmaos-apt-cache showsrc <pkg>            # source records from Sources indexes
sigmaos-apt-cache unmet [pkg...]           # unmet dependency report (all versions,
                                           # or candidate versions of named pkgs)
sigmaos-apt-cache pkgnames [prefix]        # package names in pkgCache order
sigmaos-apt-cache dump                     # raw pkgCache dump (versions, deps,
                                           # descs, package files, release files)
sigmaos-apt-cache dotty [pkg...]           # GraphViz digraph of the dep graph
                                           # (`,`/`^` arg suffixes like apt)
sigmaos-apt-cache xvcg [pkg...]            # xvcg graph format of the dep graph
sigmaos-apt-cache showauto                 # auto-installed package names
                                           # (extended_states, sorted)
sigmaos-apt-cache search <ere> [...]       # regex search over names + long
                                           # descriptions (apt Search port:
                                           # translated descs, provider
                                           # inheritance, DescFile ordering;
                                           # -f/--full prints full records)
sigmaos-apt-cache dumpavail                # dump available package records
sigmaos-apt-cache show <pkg.deb|pkg.changes>  # volatile .deb/.changes records
                                           # merged into show output
sigmaos-apt-cache gencaches                # regenerate pkgcache.bin/
                                           # srcpkgcache.bin from indexes
# policy honors apt_preferences pins (/etc/apt/preferences*);
# override with --preferences FILE or disable with --no-preferences
# origins resolve via sources.list parsing; --sources DIR overrides /etc/apt
```

`--lists DIR` points at an alternate package-lists directory (default: the system apt lists). `pkgcache` reads the binary package cache directly (default `/var/cache/apt/pkgcache.bin`) and verifies its integrity hash when `--apt-version` is given. `--pkgcache FILE` answers `search`/`show`/`stats` from the decoded binary cache, hydrating each version's record from the index stanza it was parsed from — the same merged view apt-cache uses, deduplicated across index files. Output follows the reference tool's record format.

The crate also exposes library ports of apt internals: `cache` (pkgcache.bin
decoder), `config` (apt Configuration tree + `ReadConfigFile` parser),
`defaults` (builtin init/binary/system option tables), and `util`
(fnmatch, architecture specs, language/variant helpers).

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Tests follow AAA pattern; where the component mirrors a standard Debian
tool, output is verified byte-identical against the reference
implementation.

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-apt-cache_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian
overlay (`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-apt-cache` — deliberately **not** the
upstream archive name — so it cannot collide with the corresponding
Debian package. `tests/build-deb.sh` verifies the package. Flags:
`--debug`, `--output=DIR`, `--version=VER` (default `0.1.0-1` from
`Cargo.toml`).

## Debian-track readiness

Ships as `sigmaos-apt-cache` in the `trixie-sigmaos` apt overlay — open
release gates (signed publish, HTTPS hosting, installed-system
verification) are tracked in `STATUS.md` "Debian-track readiness".

## What's next

- Declared next milestone: dep-graph traversal (apt-get-style install simulation); Debian-track release gates (signed .deb publish, installed-system verification)
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-pkgs-deb](https://github.com/AaryanSinghChauhan09/SigmaOS-pkgs-deb) — overlay publish pipeline
- [SigmaOS-apt](https://github.com/AaryanSinghChauhan09/SigmaOS-apt) — apt front-end
- [SigmaOS-dpkg](https://github.com/AaryanSinghChauhan09/SigmaOS-dpkg) — dpkg core
