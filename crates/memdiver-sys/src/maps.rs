//! Pure parsing of `/proc/<pid>/maps` lines.
//!
//! The format is Linux's, but the parsing is portable byte handling: the
//! Wine/Proton discovery helpers in `memdiver-core` run it on every platform
//! to classify maps text read from Linux hosts.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::{Protection, RawRegion, RegionKind};

/// Splits a procfs maps snapshot on LF without decoding or trimming path bytes.
/// Keep empty lines for diagnostics and include a final unterminated line.
pub fn maps_lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    memchr::memchr_iter(b'\n', data)
        .chain(std::iter::once(data.len()))
        .scan(0, move |start, end| {
            let line = &data[*start..end];
            *start = end + 1;
            Some(line)
        })
}

/// The parsed fields of one `/proc/<pid>/maps` line.
#[derive(Debug)]
pub struct MapsFields<'a> {
    /// The region the line describes, including the mapping path when
    /// `include_paths` was set.
    pub region: RawRegion,
    /// The device column, for callers that need the file identity.
    pub device: &'a [u8],
    /// The inode column, for callers that need the file identity.
    pub inode: &'a [u8],
}

/// Parses one `/proc/<pid>/maps` line, preserving path bytes as-is.
#[must_use]
pub fn parse_maps_region(line: &[u8]) -> Option<RawRegion> {
    parse_maps_fields(line, true)
        .ok()
        .map(|fields| fields.region)
}

/// Parses one `/proc/<pid>/maps` line into its region and file-identity
/// columns. Path bytes are preserved as-is: they can be non-UTF-8.
pub fn parse_maps_fields(line: &[u8], include_paths: bool) -> Result<MapsFields<'_>, String> {
    let mut position = 0;
    let range = next_field(line, &mut position).ok_or("missing address range")?;
    let permissions = next_field(line, &mut position).ok_or("missing permissions")?;
    let _offset = next_field(line, &mut position).ok_or("missing file offset")?;
    let device = next_field(line, &mut position).ok_or("missing device")?;
    let inode = next_field(line, &mut position).ok_or("missing inode")?;

    let (base, end) = parse_range(range)?;
    let protection = parse_permissions(permissions)?;

    let path_bytes = {
        // The kernel pads the pathname column with spaces after the inode.
        // Skip the whole padding run; real paths are absolute and start with
        // '/', and special mappings start with '['.
        while position < line.len() && line[position].is_ascii_whitespace() {
            position += 1;
        }
        let bytes = line.get(position..).unwrap_or_default();
        // The kernel appends this marker for deleted mappings. A real file name
        // ending in the same text is indistinguishable; accept the ambiguity.
        bytes.strip_suffix(b" (deleted)").unwrap_or(bytes)
    };
    let has_path = !path_bytes.is_empty() && path_bytes.first() != Some(&b'[');
    let path = if include_paths && has_path {
        Some(PathBuf::from(os_string_from_bytes(path_bytes.to_vec())))
    } else {
        None
    };
    let kind = if has_path {
        RegionKind::Mapped
    } else {
        RegionKind::Private
    };

    Ok(MapsFields {
        region: RawRegion {
            base,
            size: end - base,
            protection,
            kind,
            path,
        },
        device,
        inode,
    })
}

/// Builds an [`OsString`] from raw path bytes. On unix the bytes are kept
/// exactly; elsewhere they are decoded lossily.
fn os_string_from_bytes(bytes: Vec<u8>) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(bytes)
    }
    #[cfg(not(unix))]
    {
        // Windows has no `/proc`; the parser runs there only to classify
        // maps text read from Linux hosts. Bytes that are not valid WTF-8
        // are replaced lossily: byte-exactness is a unix guarantee only.
        OsString::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn next_field<'a>(line: &'a [u8], position: &mut usize) -> Option<&'a [u8]> {
    while *position < line.len() && line[*position] == b' ' {
        *position += 1;
    }
    if *position >= line.len() {
        return None;
    }
    let start = *position;
    while *position < line.len() && line[*position] != b' ' {
        *position += 1;
    }
    Some(&line[start..*position])
}

fn parse_range(token: &[u8]) -> Result<(u64, u64), String> {
    let dash = token
        .iter()
        .position(|byte| *byte == b'-')
        .ok_or("address range lacks '-'")?;
    let (start, rest) = token.split_at(dash);
    let end = rest.get(1..).ok_or("address range lacks end")?;
    let start = parse_hex(start)?;
    let end = parse_hex(end)?;
    if end <= start {
        return Err("address range end is not greater than its start".to_owned());
    }
    Ok((start, end))
}

fn parse_hex(bytes: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "address is not ASCII")?;
    u64::from_str_radix(text, 16).map_err(|_| format!("invalid hexadecimal number {text:?}"))
}

fn parse_permissions(permissions: &[u8]) -> Result<Protection, String> {
    if permissions.len() != 4 {
        return Err("permissions must contain four characters".to_owned());
    }
    if !matches!(permissions[3], b'p' | b's') {
        return Err("mapping must be private or shared".to_owned());
    }
    Ok(permission(permissions[0], b'r', Protection::READ)?
        | permission(permissions[1], b'w', Protection::WRITE)?
        | permission(permissions[2], b'x', Protection::EXECUTE)?)
}

fn permission(actual: u8, expected: u8, flag: Protection) -> Result<Protection, String> {
    match actual {
        byte if byte == expected => Ok(flag),
        b'-' => Ok(Protection::empty()),
        other => Err(format!("invalid permission byte {:?}", char::from(other))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_lines_matches_raw_byte_split() {
        let data = b"\nabc\xff\r\n\n/with spaces\nlast";
        for end in 0..=data.len() {
            let prefix = &data[..end];
            assert!(maps_lines(prefix).eq(prefix.split(|&byte| byte == b'\n')));
        }
    }
}
