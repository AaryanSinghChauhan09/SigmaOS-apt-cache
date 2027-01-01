# SigmaOS-apt-cache

Faithful port of all 17 apt-cache subcommands: pkgcache.bin decoder, apt Configuration/tagfile/preferences parsers, ?/~ pattern DSL with depcache matchers, glibc-faithful ERE, volatile .deb/.changes records, and byte-identical gencaches output.

**Status:** Implemented · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `sigmaos-apt-cache`
- **Depends on:** none declared
- **Test evidence:** `cargo test (99 tests incl. pkgcache decode failure paths + XXH3 hash round-trip, stanza_at offsets, config parser, stanza_field tagfile-folding ports); verified live byte-identical to apt-cache 3.2.2 on a fresh pkgcache: all 17 subcommands (depends/rdepends, madison, policy, showsrc, showpkg, unmet, pkgnames, stats, dump, dumpavail, dotty, xvcg, showauto, search, show, gencaches) incl. ?/~ pattern DSL + depcache matchers, volatile .deb/.changes records, full selector/regex/config edge-case batteries`
- **Next milestone:** dep-graph traversal (apt-get-style install simulation); Debian-track release gates (signed .deb publish, installed-system verification)

## Modules

- `cache`
- `changes`
- `config`
- `deb`
- `defaults`
- `depcache`
- `ere`
- `err`
- `gen`
- `gencache`
- `gendep`
- `genfile`
- `gensrc`
- `genutil`
- `lists`
- `mmap`
- `patterns`
- `preferences`
- `progress`
- `sources`
- `srcrecords`
- `tagfile`
- `util`

## Overview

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

*See `../README.md` for full documentation.*

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-apt-cache)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
