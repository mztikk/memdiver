//! Bounded string reads.

use memchr::memchr;
use memdiver_sys::ErrorKind as OsErrorKind;
use wide::u16x16;

use crate::profile::profile_scope;
use crate::{Address, Error, Process, Result, SIMD_ENABLED};

const STRING_CHUNK_BYTES: usize = 4096;

impl Process {
    /// Reads a NUL-terminated byte string.
    ///
    /// At most `max_bytes` bytes are read. The returned bytes exclude the NUL
    /// terminator. If no NUL is found within the limit, the limit-sized prefix
    /// is returned; callers that need to distinguish truncation can compare the
    /// returned length with `max_bytes`.
    ///
    /// If a later chunk cannot be read because the mapping ended, the bytes read
    /// so far are returned (with or without a partial-transfer count). A read
    /// failure on the first chunk is an error, as are address-space
    /// replacement, process exit, range overflow and allocation failure.
    ///
    /// # Errors
    ///
    /// Returns read errors for an inaccessible first chunk,
    /// [`Error::AddressSpaceReplaced`] or a process exit anywhere in the string,
    /// [`Error::AddressRange`] when the range wraps, or [`Error::Allocation`]
    /// when the result cannot be grown.
    pub fn read_c_string(&self, address: Address, max_bytes: usize) -> Result<Vec<u8>> {
        read_c_string_with(self.pid, address, max_bytes, |address, buffer| {
            self.read(address, buffer)
        })
    }

    /// Reads a NUL-terminated byte string and decodes it as UTF-8 lossily.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Process::read_c_string`].
    pub fn read_c_string_lossy(&self, address: Address, max_bytes: usize) -> Result<String> {
        let bytes = self.read_c_string(address, max_bytes)?;
        match String::from_utf8(bytes) {
            Ok(text) => Ok(text),
            // Only allocate a replacement buffer when the bytes are not UTF-8.
            Err(error) => Ok(String::from_utf8_lossy(error.as_bytes()).into_owned()),
        }
    }

    /// Reads a NUL-terminated UTF-16LE string.
    ///
    /// At most `max_units` UTF-16 code units are read. The returned string
    /// excludes the terminator and is decoded lossily, replacing unpaired
    /// surrogates. If no terminator is found within the limit, the prefix is
    /// decoded and returned. If a later chunk cannot be read because the
    /// mapping ended, the units read so far are returned; a read failure on the
    /// first chunk is an error.
    ///
    /// # Errors
    ///
    /// Returns read errors for an inaccessible first chunk,
    /// [`Error::AddressSpaceReplaced`] or a process exit anywhere in the string,
    /// [`Error::AddressRange`] when the range wraps, or [`Error::Allocation`]
    /// when the result cannot be grown.
    pub fn read_utf16_string(&self, address: Address, max_units: usize) -> Result<String> {
        read_utf16_string_with(self.pid, address, max_units, |address, buffer| {
            self.read(address, buffer)
        })
    }
}

pub(crate) fn read_c_string_with<F>(
    pid: u32,
    address: Address,
    max_bytes: usize,
    mut read: F,
) -> Result<Vec<u8>>
where
    F: FnMut(Address, &mut [u8]) -> Result<()>,
{
    profile_scope!("read_c_string");
    let mut result = Vec::new();
    let mut offset = 0usize;
    let mut buffer = [0u8; STRING_CHUNK_BYTES];

    while offset < max_bytes {
        let chunk_len = STRING_CHUNK_BYTES.min(max_bytes - offset);
        let current = address
            .checked_add(offset as u64)
            .ok_or(Error::AddressRange {
                pid,
                address,
                len: max_bytes,
            })?;
        let filled = match read(current, &mut buffer[..chunk_len]) {
            Ok(()) => chunk_len,
            // A partial transfer means the mapping ended inside this chunk.
            // Keep the readable prefix; the terminator may be in it.
            Err(Error::PartialRead { transferred, .. })
                if transferred > 0 && transferred <= chunk_len =>
            {
                transferred
            }
            Err(error) => {
                // A later chunk that cannot be read means the readable run
                // ended; return what was read so far. A fatal error (process
                // exit, replaced address space, overflow or allocation) is
                // always propagated.
                if offset > 0 && !string_read_aborts(&error) {
                    return Ok(result);
                }
                return Err(error);
            }
        };
        let chunk = &buffer[..filled];
        if let Some(position) = memchr(0, chunk) {
            result
                .try_reserve(position)
                .map_err(|source| Error::Allocation {
                    len: position,
                    source,
                })?;
            result.extend_from_slice(&chunk[..position]);
            return Ok(result);
        }
        result
            .try_reserve(filled)
            .map_err(|source| Error::Allocation {
                len: filled,
                source,
            })?;
        result.extend_from_slice(chunk);
        if filled < chunk_len {
            // The rest of the chunk is inaccessible and no terminator was in
            // the readable part; return the truncated prefix.
            return Ok(result);
        }
        offset += chunk_len;
    }
    Ok(result)
}

pub(crate) fn read_utf16_string_with<F>(
    pid: u32,
    address: Address,
    max_units: usize,
    mut read: F,
) -> Result<String>
where
    F: FnMut(Address, &mut [u8]) -> Result<()>,
{
    profile_scope!("read_utf16_string");
    let mut units = Vec::new();
    let mut offset_units = 0usize;
    let mut buffer = [0u8; STRING_CHUNK_BYTES];

    while offset_units < max_units {
        let remaining_units = max_units - offset_units;
        let chunk_units = (STRING_CHUNK_BYTES / 2).min(remaining_units);
        let byte_offset = offset_units
            .checked_mul(2)
            .and_then(|offset| u64::try_from(offset).ok())
            .ok_or(Error::AddressRange {
                pid,
                address,
                len: max_units,
            })?;
        let current = address
            .checked_add(byte_offset)
            .ok_or(Error::AddressRange {
                pid,
                address,
                len: max_units,
            })?;
        let byte_len = chunk_units.checked_mul(2).ok_or(Error::AddressRange {
            pid,
            address,
            len: max_units,
        })?;
        let filled = match read(current, &mut buffer[..byte_len]) {
            Ok(()) => byte_len,
            Err(Error::PartialRead { transferred, .. })
                if transferred > 0 && transferred <= byte_len =>
            {
                transferred
            }
            Err(error) => {
                if offset_units > 0 && !string_read_aborts(&error) {
                    return Ok(String::from_utf16_lossy(&units));
                }
                return Err(error);
            }
        };

        // A partial transfer can end on an odd byte; only whole UTF-16 units
        // are meaningful.
        let (pairs, _) = buffer[..filled].as_chunks::<2>();
        units
            .try_reserve(pairs.len())
            .map_err(|source| Error::Allocation {
                len: pairs.len() * 2,
                source,
            })?;
        if append_utf16(&mut units, pairs) || filled < byte_len {
            return Ok(String::from_utf16_lossy(&units));
        }
        offset_units += chunk_units;
    }
    Ok(String::from_utf16_lossy(&units))
}

/// Appends complete little-endian units up to the first NUL. Returns true if
/// found. Decode only after joining chunks so surrogate pairs can span them.
fn append_utf16(units: &mut Vec<u16>, mut pairs: &[[u8; 2]]) -> bool {
    if SIMD_ENABLED {
        let (blocks, tail) = pairs.as_chunks::<16>();
        for block in blocks {
            let values = block.map(u16::from_le_bytes);
            let zeros = u16x16::from_array(values).simd_eq(u16x16::splat(0));
            if zeros.any() {
                let end = zeros.to_bitmask().trailing_zeros() as usize;
                units.extend_from_slice(&values[..end]);
                return true;
            }
            units.extend_from_slice(&values);
        }
        pairs = tail;
    }
    for &pair in pairs {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            return true;
        }
        units.push(unit);
    }
    false
}

/// Returns `true` when a failed string chunk must abort the whole read rather
/// than being treated as the end of the readable mapping.
fn string_read_aborts(error: &Error) -> bool {
    match error {
        Error::AddressSpaceReplaced { .. } => true,
        Error::Read { source, .. } => matches!(source.kind(), OsErrorKind::ProcessExited),
        Error::AddressRange { .. } | Error::Allocation { .. } => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x2000;

    /// Copies the readable prefix and reports a short transfer at `limit`.
    fn bounded_read(data: &[u8], limit: usize) -> impl FnMut(Address, &mut [u8]) -> Result<()> {
        move |address, buffer| {
            let offset = usize::try_from(address.get() - BASE).expect("offset");
            let available = data
                .len()
                .saturating_sub(offset)
                .min(limit)
                .min(buffer.len());
            buffer[..available].copy_from_slice(&data[offset..offset + available]);
            if available < buffer.len() {
                Err(Error::PartialRead {
                    pid: 1,
                    address,
                    requested: buffer.len(),
                    transferred: available,
                })
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn c_string_at_mapping_end_keeps_the_terminator() {
        // The chunk is 256 bytes but only 8 are mapped; the NUL is at byte 3.
        let mut read = bounded_read(b"abc\0xxxx", 8);
        let value = read_c_string_with(1, Address::new(BASE), 64, &mut read).expect("string");
        assert_eq!(value, b"abc");
    }

    #[test]
    fn c_string_without_terminator_returns_the_readable_prefix() {
        let mut read = bounded_read(b"abcdefgh", 8);
        let value = read_c_string_with(1, Address::new(BASE), 64, &mut read).expect("prefix");
        assert_eq!(value, b"abcdefgh");
    }

    #[test]
    fn c_string_later_chunk_failure_returns_the_readable_prefix() {
        let mut read = |address: Address, buffer: &mut [u8]| {
            if address.get() == BASE {
                buffer.fill(b'x');
                Ok(())
            } else {
                Err(Error::PartialRead {
                    pid: 1,
                    address,
                    requested: buffer.len(),
                    transferred: 0,
                })
            }
        };
        let value = read_c_string_with(1, Address::new(BASE), STRING_CHUNK_BYTES * 2, &mut read)
            .expect("later inaccessible chunk returns the prefix");
        assert_eq!(value, vec![b'x'; STRING_CHUNK_BYTES]);
    }

    #[test]
    fn c_string_later_chunk_fatal_error_is_propagated() {
        let mut read = |address: Address, buffer: &mut [u8]| {
            if address.get() == BASE {
                buffer.fill(b'x');
                Ok(())
            } else {
                // AddressRange is fatal for a string read; use it here because
                // core tests cannot construct an OsError for
                // AddressSpaceReplaced. The exec integration test covers the
                // address-space-replacement path.
                Err(Error::AddressRange {
                    pid: 1,
                    address,
                    len: buffer.len(),
                })
            }
        };
        let error = read_c_string_with(1, Address::new(BASE), STRING_CHUNK_BYTES * 2, &mut read)
            .expect_err("a fatal later-chunk error must abort");
        assert!(matches!(error, Error::AddressRange { .. }));
    }

    #[test]
    fn utf16_string_later_chunk_failure_returns_complete_units() {
        let mut read = |address: Address, buffer: &mut [u8]| {
            if address.get() == BASE {
                for unit in buffer.as_chunks_mut::<2>().0 {
                    unit.copy_from_slice(&u16::from(b'a').to_le_bytes());
                }
                Ok(())
            } else {
                Err(Error::PartialRead {
                    pid: 1,
                    address,
                    requested: buffer.len(),
                    transferred: 0,
                })
            }
        };
        let units = (STRING_CHUNK_BYTES / 2) * 2;
        let value = read_utf16_string_with(1, Address::new(BASE), units, &mut read)
            .expect("later inaccessible chunk returns the units");
        assert_eq!(value, "a".repeat(STRING_CHUNK_BYTES / 2));
    }

    #[test]
    fn c_string_with_zero_first_transfer_is_an_error() {
        let mut read = bounded_read(b"", 0);
        let error = read_c_string_with(1, Address::new(BASE), 64, &mut read)
            .expect_err("an inaccessible first chunk must fail");
        assert!(matches!(error, Error::PartialRead { .. }));
    }

    #[test]
    fn utf16_stops_at_first_zero_unit_in_every_lane_and_tail() {
        // Adjacent zero bytes in different units are not a terminator.
        let original = [0x0041u16, 0x0100, 0xd800, 0x42].repeat(10);
        for end in 0..=original.len() {
            let mut pairs: Vec<_> = original.iter().copied().map(u16::to_le_bytes).collect();
            pairs[end..].fill([0, 0]);
            let mut units = vec![0x43];
            assert_eq!(append_utf16(&mut units, &pairs), end < original.len());
            assert_eq!(units[0], 0x43);
            assert_eq!(&units[1..], &original[..end]);
        }
    }

    #[test]
    fn utf16_surrogate_pair_survives_chunk_boundary_and_odd_partial_read() {
        let prefix = "a".repeat(STRING_CHUNK_BYTES / 2 - 1);
        let text = format!("{prefix}🦀{}", "b".repeat(16));
        let mut bytes: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.push(0x41);
        let read = bounded_read(&bytes, bytes.len());
        let actual = read_utf16_string_with(1, Address::new(BASE), bytes.len(), read).unwrap();
        assert_eq!(actual, text);
    }

    #[test]
    fn utf16_string_at_mapping_end_keeps_the_terminator() {
        // "ab\0" in UTF-16LE plus the start of the next unit, but only 6 bytes
        // are readable (three complete units).
        let data: &'static [u8] = &[b'a', 0, b'b', 0, 0, 0, b'x', 0];
        let mut read = bounded_read(data, 6);
        let value = read_utf16_string_with(1, Address::new(BASE), 8, &mut read).expect("string");
        assert_eq!(value, "ab");
    }

    #[test]
    fn utf16_string_without_terminator_returns_complete_units() {
        let data: &'static [u8] = &[b'a', 0, b'b', 0, b'c', 0];
        let mut read = bounded_read(data, 5); // partial final unit
        let value = read_utf16_string_with(1, Address::new(BASE), 8, &mut read).expect("prefix");
        assert_eq!(value, "ab");
    }
}
