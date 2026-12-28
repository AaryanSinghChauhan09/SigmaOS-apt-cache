# Changelog

## Unreleased

### Added

- ship changelog.Debian.gz in .deb payload (2026-12-20, `428bbb6`)
- dpkg-deb packaging for the SigmaOS Debian overlay (2026-12-19, `a7e4d86`)
- real apt-cache CLI over /var/lib/apt/lists Packages indexes (2026-12-03, `aa5e39e`)
- full subcommand surface: depends/rdepends, madison, policy, showsrc,
  showpkg, unmet, pkgnames, stats, dump, dumpavail, dotty, xvcg,
  showauto, search, show — all verified byte-identical to the reference
  implementation on a fresh pkgcache (2026-12-28)
- `gencaches` cache-generation pipeline producing byte-identical
  pkgcache.bin/srcpkgcache.bin (2026-12-28, `e3befff`)
- faithful CLI parsing with `-o`/`--option` overrides, showsrc,
  policy, and apt_preferences pin-file semantics (2026-12-28, `ef4e770`)
- lazy policy construction, full package/version selector chain
  (`name`, `name:arch`, `name=ver`, `name/release`, globs, `/re/`
  regexes, `task^`) (2026-12-28, `12726c6`)
- `?`/`~` pattern DSL with depcache matchers (?installed, ?broken,
  ~n/^rb/ shorts) and upstream error-stack/notice parity
  (2026-12-28, `1af8543`)
- `.changes` volatile-file expansion for `show` (Files:/Checksums-*
  stanzas, hash verification, dedup, nested changes) (2026-12-28,
  `ff85cbb`)
- `search -f` full-record output and faithful madison port
  (multi-arg selectors, SrcList/pkgSrcRecords pass) (2026-12-28,
  `dce2aae`)
- glibc-faithful ERE bracket expressions under REG_ICASE
  (toupper-space range validity, literal backslash in classes)
  (2026-12-28, `dce2aae`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `886ff82`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `c2107a8`)
- --help prints usage to stdout and exits 0 (2026-12-14, `6c47d8b`)
- show pattern results now sort into PackageSet index order like
  upstream std::set<PkgIterator> (2026-12-28, `537497c`)
- empty `/release` selectors (`show bash/`) match only versions
  reachable via files without a ReleaseFile (dpkg status, volatile
  debs), matching upstream pkgVersionMatch/FileMatch semantics
  (2026-12-28, `4065902`)
- depcache provider-owner resolution: virtual provides now mark the
  providing package (not the provided-name package) for ?broken/depstate
  (2026-12-28, `1af8543`)

### Changed

- apt-cache: add depends/rdepends/dep_closure + Debian version ordering (2026-12-09, `0a687df`)
- apt-cache: harden Packages stanza parsing (2026-12-09, `689ce76`)
- Remove wiki staging files (docs live in GitHub Wiki) (2026-11-21, `4353555`)
