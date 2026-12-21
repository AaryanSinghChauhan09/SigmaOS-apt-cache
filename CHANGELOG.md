# Changelog

## Unreleased

### Added

- ship changelog.Debian.gz in .deb payload (2026-12-20, `428bbb6`)
- dpkg-deb packaging for the SigmaOS Debian overlay (2026-12-19, `a7e4d86`)
- real apt-cache CLI over /var/lib/apt/lists Packages indexes (2026-12-03, `aa5e39e`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `886ff82`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `c2107a8`)
- --help prints usage to stdout and exits 0 (2026-12-14, `6c47d8b`)

### Changed

- apt-cache: add depends/rdepends/dep_closure + Debian version ordering (2026-12-09, `0a687df`)
- apt-cache: harden Packages stanza parsing (2026-12-09, `689ce76`)
- Remove wiki staging files (docs live in GitHub Wiki) (2026-11-21, `4353555`)
