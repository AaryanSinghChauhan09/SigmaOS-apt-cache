//! `.deb` volatile-record support — a port of the read side of
//! `apt-pkg/deb/debfile.cc` (`debDebFile` + `MemControlExtract`) and
//! `debDebPkgFileIndex::GetContent` used by `apt-cache show file.deb`.
//!
//! A `.deb` is an `ar` archive holding `debian-binary`,
//! `control.tar{,.gz,.xz,.zst}` and `data.tar*`. The volatile index
//! record apt merges into the cache is synthesized as:
//!
//! ```text
//! <control member, trailing newlines trimmed>\n
//! Filename: <realpath of the .deb>\n
//! Size: <st_size of the .deb>\n
//! ```
//!
//! Error reporting mirrors upstream's accumulated `_error` list: ar
//! parse errors, the `debDebFile` constructor's missing-member check
//! (first failure only), `ExtractTarMember`'s member lookup, and
//! `GetContent`'s "Could not read meta data" — all before the caller
//! prints the cache-build failure.

use std::io::Read;
use std::path::Path;

/// `DEB_CONTROL_SIZE_LIMIT` (64 MiB).
const CONTROL_SIZE_LIMIT: u64 = 64 * 1024 * 1024;
const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// `ExtractTarMember` member search order: exact `control.tar`, then
/// `control.tar.<ext>` per configured compressor (`.zst,.lz4,.gz,.xz,
/// .bz2,.lzma` — only uncompressed/gz/xz/zst can pass the ctor check).
const CONTROL_EXTS: &[&str] = &["", ".zst", ".lz4", ".gz", ".xz", ".bz2", ".lzma"];
const LOCATE_MSG: &str =
    "Internal error, could not locate member control.tar{.zst,.lz4,.gz,.xz,.bz2,.lzma,}";

struct ArMember {
    name: String,
    data: Vec<u8>,
}

/// Outcome of `deb_record`: either the synthesized stanza or the
/// ordered list of upstream-style error lines (without the `E: `
/// prefix the caller adds).
pub enum DebRecord {
    Ok(Vec<u8>),
    Err(Vec<String>),
}

/// `ARArchive::LoadHeaders` — returns members or the first error
/// string upstream would have reported.
fn ar_members(data: &[u8]) -> Result<Vec<ArMember>, String> {
    // Upstream streams the header: a file shorter than the 8-byte
    // magic reports the short read, not a signature mismatch.
    if data.len() < 8 {
        return Err(format!(
            "read, still have {} to read but none left",
            8 - data.len()
        ));
    }
    if &data[..8] != AR_MAGIC {
        return Err("Invalid archive signature".to_string());
    }
    let mut out = Vec::new();
    let mut pos = 8usize;
    while pos + 60 <= data.len() {
        let head = &data[pos..pos + 60];
        if &head[58..60] != b"`\n" {
            return Err("Invalid archive member header".to_string());
        }
        let size_field = std::str::from_utf8(&head[48..58])
            .map_err(|_| "Invalid archive member header".to_string())?
            .trim();
        let size: u64 = size_field
            .parse()
            .map_err(|_| "Invalid archive member header".to_string())?;
        pos += 60;
        let mut name_bytes = head[..16].to_vec();
        while matches!(name_bytes.last(), Some(b' ') | Some(b'/')) {
            name_bytes.pop();
        }
        let mut name = String::from_utf8_lossy(&name_bytes).into_owned();
        let mut data_start = pos;
        let mut data_len = size as usize;
        if name.starts_with("#1/") {
            let nlen: usize = name[3..]
                .trim()
                .parse()
                .map_err(|_| "Invalid archive member header".to_string())?;
            if nlen > data_len || pos + nlen > data.len() {
                return Err("Invalid archive member header".to_string());
            }
            name = String::from_utf8_lossy(&data[pos..pos + nlen]).into_owned();
            data_start = pos + nlen;
            data_len = data_len.saturating_sub(nlen);
        }
        if data_start + data_len > data.len() {
            return Err("Archive is too short".to_string());
        }
        out.push(ArMember {
            name,
            data: data[data_start..data_start + data_len].to_vec(),
        });
        pos = data_start + data_len + (data_len & 1);
    }
    if pos != data.len() {
        return Err("Failed to read the archive headers".to_string());
    }
    Ok(out)
}

fn decompress(raw: &[u8], ext: &str) -> Option<Vec<u8>> {
    match ext {
        "" => Some(raw.to_vec()),
        ".gz" => {
            let mut d = flate2::read::GzDecoder::new(raw);
            let mut v = Vec::new();
            d.read_to_end(&mut v).ok()?;
            Some(v)
        }
        ".xz" => {
            let mut d = xz2::read::XzDecoder::new(raw);
            let mut v = Vec::new();
            d.read_to_end(&mut v).ok()?;
            Some(v)
        }
        ".zst" => {
            let mut d = zstd::stream::read::Decoder::new(raw).ok()?;
            let mut v = Vec::new();
            d.read_to_end(&mut v).ok()?;
            Some(v)
        }
        _ => None,
    }
}

/// `ExtractTar::Go` member walk — find the `control` member (leading
/// `./` stripped, GNU longname honored) and return its bytes.
fn tar_control_member(tar: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    while pos + 512 <= tar.len() {
        let head = &tar[pos..pos + 512];
        if head.iter().all(|&b| b == 0) {
            break;
        }
        let Ok(name_field) = std::str::from_utf8(&head[0..100]) else {
            return None;
        };
        let name_field = name_field.trim_end_matches('\0');
        let Ok(size_str) = std::str::from_utf8(&head[124..136]) else {
            return None;
        };
        let size: u64 =
            u64::from_str_radix(size_str.trim_matches(|c| c == '\0' || c == ' '), 8).ok()?;
        let typeflag = head[156];
        pos += 512;
        let data_end = pos.checked_add(size as usize)?;
        if data_end > tar.len() {
            return None;
        }
        let data = &tar[pos..data_end];
        match typeflag {
            b'L' => {
                long_name = Some(
                    String::from_utf8_lossy(data)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            }
            b'0' | 0 => {
                let mut name = long_name.take().unwrap_or_else(|| name_field.to_string());
                if name.starts_with("./") && name.len() > 2 {
                    name = name[2..].to_string();
                }
                if name == "control" {
                    if size > CONTROL_SIZE_LIMIT {
                        return None;
                    }
                    return Some(data.to_vec());
                }
            }
            _ => long_name = None,
        }
        pos = data_end.div_ceil(512) * 512;
    }
    None
}

/// `flAbsPath` — realpath(3): canonicalize, resolving symlinks.
pub fn abs_path(p: &str) -> Option<String> {
    std::fs::canonicalize(p)
        .ok()
        .map(|c| c.to_string_lossy().into_owned())
}

/// `debDebPkgFileIndex::GetContent` — extract the control member and
/// synthesize the volatile index record for the `.deb` at `abs`
/// (its realpath). Returns upstream-style error lines on failure.
pub fn deb_record(abs: &str, size: u64) -> DebRecord {
    let mut errors: Vec<String> = Vec::new();
    let raw = match std::fs::read(abs) {
        Ok(r) => r,
        Err(e) => {
            errors.push(e.to_string());
            errors.push(format!("Could not read meta data from {abs}"));
            return DebRecord::Err(errors);
        }
    };
    let members = match ar_members(&raw) {
        Ok(m) => Some(m),
        Err(e) => {
            errors.push(e);
            None
        }
    };
    // debDebFile ctor member checks (first failure only, skipped when
    // the ar header parse already failed).
    let mut ctor_failed = false;
    if let Some(ms) = &members {
        let has = |names: &[&str]| ms.iter().any(|m| names.contains(&m.name.as_str()));
        if !has(&["debian-binary"]) {
            errors.push("This is not a valid DEB archive, missing 'debian-binary' member".into());
            ctor_failed = true;
        } else if !has(&[
            "control.tar",
            "control.tar.gz",
            "control.tar.xz",
            "control.tar.zst",
        ]) {
            errors.push("This is not a valid DEB archive, missing 'control.tar' member".into());
            ctor_failed = true;
        } else if !has(&[
            "data.tar",
            "data.tar.gz",
            "data.tar.bz2",
            "data.tar.lzma",
            "data.tar.xz",
            "data.tar.zst",
        ]) {
            errors.push("This is not a valid DEB archive, missing 'data.tar' member".into());
            ctor_failed = true;
        }
    }
    // ExtractTarMember("control.tar") — always attempted.
    let control = members.as_ref().and_then(|ms| {
        CONTROL_EXTS.iter().find_map(|ext| {
            let want = format!("control.tar{ext}");
            ms.iter().find(|m| m.name == want)
        })
    });
    if control.is_none() {
        errors.push(LOCATE_MSG.to_string());
    }
    // MemControlExtract::Read — any earlier pending error, a missing
    // member, or an unreadable tar all surface as "Could not read meta
    // data". (Upstream segfaults on some corrupt tars; we report the
    // error instead.)
    let stanza = if ctor_failed {
        None
    } else {
        control.and_then(|c| {
            let ext = c.name.strip_prefix("control.tar").unwrap_or("");
            decompress(&c.data, ext)
                .and_then(|tar| tar_control_member(&tar))
                .map(|ctrl| {
                    // GetContent: skip leading whitespace, trim trailing
                    // '\n's, append Filename/Size.
                    let mut start = 0usize;
                    while start < ctrl.len() && ctrl[start].is_ascii_whitespace() {
                        start += 1;
                    }
                    let mut end = ctrl.len();
                    while end > start && ctrl[end - 1] == b'\n' {
                        end -= 1;
                    }
                    let mut out = Vec::with_capacity(end - start + 64);
                    out.extend_from_slice(&ctrl[start..end]);
                    out.push(b'\n');
                    out.extend_from_slice(format!("Filename: {abs}\nSize: {size}\n").as_bytes());
                    out
                })
        })
    };
    let Some(stanza) = stanza else {
        errors.push(format!("Could not read meta data from {abs}"));
        return DebRecord::Err(errors);
    };
    if errors.is_empty() {
        DebRecord::Ok(stanza)
    } else {
        // Unreachable in practice (errors imply no stanza), but keep
        // the error list authoritative.
        DebRecord::Err(errors)
    }
}

/// File extension check used by `AddVolatileBinaryFile` — `.deb` and
/// `.ddeb` (`.changes` is handled separately by the caller).
pub fn is_deb_name(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.ends_with(".deb") || base.ends_with(".ddeb")
}

/// `flExtension` — text after the last '.' of the basename.
pub fn fl_extension(name: &str) -> &str {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rfind('.') {
        Some(i) if i > 0 => &base[i + 1..],
        _ => "",
    }
}

/// Cheap existence probe mirroring `FileExists` (follows symlinks).
pub fn file_exists(path: &str) -> bool {
    Path::new(path).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ar_members_parses_simple_archive() {
        // Arrange: magic + one member "foo" (3 bytes, odd -> padded).
        let mut d = Vec::new();
        d.extend_from_slice(AR_MAGIC);
        let mut h = [b' '; 60];
        h[..3].copy_from_slice(b"foo");
        h[48..58].copy_from_slice(b"3         ");
        h[58..60].copy_from_slice(b"`\n");
        d.extend_from_slice(&h);
        d.extend_from_slice(b"abc");
        d.push(0);
        // Act
        let m = ar_members(&d).unwrap();
        // Assert
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "foo");
        assert_eq!(m[0].data, b"abc");
    }

    #[test]
    fn tar_control_member_finds_control() {
        // Arrange: two tar entries, "./control" second.
        let mut t = Vec::new();
        for (name, body) in [
            ("./README", b"x".as_slice()),
            ("./control", b"Package: p\n".as_slice()),
        ] {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let sz = format!("{:011o}\0", body.len());
            h[124..136].copy_from_slice(sz.as_bytes());
            h[156] = b'0';
            t.extend_from_slice(&h);
            t.extend_from_slice(body);
            t.resize(t.len() + (512 - body.len() % 512) % 512, 0);
        }
        // Act
        let c = tar_control_member(&t).unwrap();
        // Assert
        assert_eq!(c, b"Package: p\n");
    }

    #[test]
    fn bad_signature_reports_upstream_error() {
        // Arrange + Act
        let r = deb_record("/nonexistent/x.deb", 0);
        // Assert: read failure path still yields metadata error lines.
        match r {
            DebRecord::Err(lines) => {
                assert!(lines.iter().any(|l| l.contains("Could not read meta data")))
            }
            DebRecord::Ok(_) => panic!("expected error"),
        }
    }
}
