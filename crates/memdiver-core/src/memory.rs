//! Generic in-process and external-process memory access.
//!
//! [`Memory`] is the object-safe boundary used by generic consumers:
//! `&dyn Memory` can be passed through tables and test doubles while concrete
//! generic callers monomorphize without dynamic dispatch. [`MemoryExt`] adds
//! typed `Pod`, pointer and string helpers whose `read_into` paths fill
//! caller-owned buffers without allocating per read. (The one exception is the
//! optional `profile-with-puffin` feature while puffin is recording: its
//! scopes on the transfer paths allocate in puffin's buffers.)

use bytemuck::Pod;
use memdiver_sys::PointerWidth;

use crate::pointer::checked_pointer_add;
use crate::strings::{read_c_string_with, read_utf16_string_with};
use crate::{Address, Error, Process, Region, Result};

/// Read, write and region-query access to one memory.
///
/// Implementations must fill the complete requested buffer or return an
/// error; silent short transfers are not allowed. Errors should retain the
/// backend's raw platform error where one exists.
pub trait Memory: Send + Sync {
    /// Returns the associated process id, or `0` for a synthetic memory.
    fn pid(&self) -> u32 {
        0
    }

    /// Copies `buffer.len()` bytes at `address` into `buffer`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the complete range is not readable.
    fn read(&self, address: Address, buffer: &mut [u8]) -> Result<()>;

    /// Fills a caller-owned buffer without allocating a per-read vector.
    ///
    /// The default is a direct [`Memory::read`] call. Backends with a
    /// lower-cost caller-buffer path should override it.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Memory::read`].
    fn read_into(&self, address: Address, buffer: &mut [u8]) -> Result<()> {
        self.read(address, buffer)
    }

    /// Copies `bytes` at `address`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the complete range is not writable.
    fn write(&self, address: Address, bytes: &[u8]) -> Result<()>;

    /// Writes instruction bytes at `address`.
    ///
    /// The default is an ordinary [`Memory::write`]. Backends whose platform
    /// protects code pages should override it with a scoped code write.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the complete range cannot be written.
    fn write_code(&self, address: Address, bytes: &[u8]) -> Result<()> {
        self.write(address, bytes)
    }

    /// Returns the region containing `address`, if any.
    ///
    /// `Process` currently re-enumerates its region snapshot on each call;
    /// callers needing repeated lookups should use [`Process::regions`] once.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the backend cannot query regions.
    fn query(&self, address: Address) -> Result<Option<Region>>;

    /// Returns every mapped region as a sorted snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the backend cannot enumerate regions.
    fn regions(&self) -> Result<Vec<Region>>;

    /// Returns `true` when every byte in the range is readable.
    ///
    /// The default returns `true` for an empty range, then checks
    /// [`Memory::query`] for every covering region and returns `false` for an
    /// overflowing, unmapped or non-readable range. Backends with a faster
    /// predicate should override it.
    fn is_readable(&self, address: Address, length: usize) -> bool {
        if length == 0 {
            return true;
        }
        let last = match length
            .checked_sub(1)
            .and_then(|offset| address.checked_add(offset as u64))
        {
            Some(last) => last,
            None => return false,
        };
        let mut cursor = address;
        while cursor <= last {
            let Ok(Some(region)) = self.query(cursor) else {
                return false;
            };
            if !region.is_readable() {
                return false;
            }
            let region_end = region.end();
            if region_end <= cursor {
                return false;
            }
            if region_end > last {
                return true;
            }
            cursor = region_end;
        }
        true
    }
}

/// Typed and allocating convenience helpers for every [`Memory`].
///
/// Every typed read writes into local stack storage and then copies from a
/// caller-owned buffer; no reference is created into foreign memory and no
/// target alignment is required.
pub trait MemoryExt: Memory {
    /// Allocates and reads exactly `len` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Allocation`] or the same errors as [`Memory::read`].
    fn read_bytes(&self, address: Address, len: usize) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|source| Error::Allocation { len, source })?;
        bytes.resize(len, 0);
        self.read_into(address, &mut bytes)?;
        Ok(bytes)
    }

    /// Reads one plain-old-data value without requiring target alignment.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Memory::read`]. A zero-sized value returns
    /// without accessing the memory.
    fn read_value<T: Pod>(&self, address: Address) -> Result<T> {
        if size_of::<T>() == 0 {
            return Ok(T::zeroed());
        }
        let mut value = T::zeroed();
        self.read_into(address, bytemuck::bytes_of_mut(&mut value))?;
        Ok(value)
    }

    /// Writes one plain-old-data value without requiring target alignment.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Memory::write`]. A zero-sized value is a
    /// no-op.
    fn write_value<T: Pod>(&self, address: Address, value: T) -> Result<()> {
        if size_of::<T>() == 0 {
            return Ok(());
        }
        self.write(address, bytemuck::bytes_of(&value))
    }

    /// Reads a fixed-size byte array through [`Memory::read_into`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Memory::read`].
    fn read_array<const N: usize>(&self, address: Address) -> Result<[u8; N]> {
        let mut bytes = [0_u8; N];
        self.read_into(address, &mut bytes)?;
        Ok(bytes)
    }

    /// Reads one byte.
    fn read_u8(&self, address: Address) -> Result<u8> {
        Ok(self.read_array::<1>(address)?[0])
    }

    /// Reads a little-endian `u16`.
    fn read_u16(&self, address: Address) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array(address)?))
    }

    /// Reads a little-endian `u32`.
    fn read_u32(&self, address: Address) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array(address)?))
    }

    /// Reads a little-endian `i32`.
    fn read_i32(&self, address: Address) -> Result<i32> {
        Ok(self.read_u32(address)? as i32)
    }

    /// Reads a little-endian `u64`.
    fn read_u64(&self, address: Address) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array(address)?))
    }

    /// Reads the bits of a little-endian `f32`.
    fn read_f32(&self, address: Address) -> Result<f32> {
        Ok(f32::from_bits(self.read_u32(address)?))
    }

    /// Writes one byte.
    fn write_u8(&self, address: Address, value: u8) -> Result<()> {
        self.write(address, &[value])
    }

    /// Writes a little-endian `u16`.
    fn write_u16(&self, address: Address, value: u16) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes a little-endian `u32`.
    fn write_u32(&self, address: Address, value: u32) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes a little-endian `i32`.
    fn write_i32(&self, address: Address, value: i32) -> Result<()> {
        self.write_u32(address, value as u32)
    }

    /// Writes a little-endian `u64`.
    fn write_u64(&self, address: Address, value: u64) -> Result<()> {
        self.write(address, &value.to_le_bytes())
    }

    /// Writes the bits of a little-endian `f32`.
    fn write_f32(&self, address: Address, value: f32) -> Result<()> {
        self.write_u32(address, value.to_bits())
    }

    /// Reads a pointer of the target's width.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`MemoryExt::read_value`].
    fn read_pointer(&self, address: Address, width: PointerWidth) -> Result<Address> {
        match width {
            PointerWidth::Bits32 => self
                .read_u32(address)
                .map(|value| Address::new(u64::from(value))),
            PointerWidth::Bits64 => self.read_u64(address).map(Address::new),
        }
    }

    /// Resolves a pointer chain with each offset applied after one dereference.
    ///
    /// An empty offset slice returns `base`. A null pointer or width overflow
    /// fails closed.
    ///
    /// # Errors
    ///
    /// Returns read errors, [`Error::PointerChainNull`] or
    /// [`Error::PointerChainOverflow`].
    fn resolve_pointer_chain(
        &self,
        base: Address,
        offsets: &[u64],
        width: PointerWidth,
    ) -> Result<Address> {
        let mut current = base;
        for offset in offsets {
            let pointer = self.read_pointer(current, width)?;
            if pointer.is_null() {
                return Err(Error::PointerChainNull {
                    pid: self.pid(),
                    address: current,
                });
            }
            current = checked_pointer_add(width, pointer, *offset).ok_or(
                Error::PointerChainOverflow {
                    pid: self.pid(),
                    address: pointer,
                    offset: *offset,
                },
            )?;
        }
        Ok(current)
    }

    /// Reads a NUL-terminated byte string and returns it without decoding.
    ///
    /// At most `max_bytes` bytes are read. The result excludes the NUL and
    /// retains a readable prefix when a later mapping ends.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Memory::read`] on the first inaccessible
    /// chunk, or [`Error::InvalidLength`] when `max_bytes` is zero.
    fn read_c_bytes(&self, address: Address, max_bytes: usize) -> Result<Vec<u8>> {
        if max_bytes == 0 {
            return Err(Error::InvalidLength {
                pid: self.pid(),
                operation: "MemoryExt::read_c_bytes",
                address,
                len: 0,
            });
        }
        read_c_string_with(self.pid(), address, max_bytes, |at, buffer| {
            self.read_into(at, buffer)
        })
    }

    /// Strictly reads at most `max_length` bytes and rejects an absent NUL.
    ///
    /// Unlike [`MemoryExt::read_c_bytes`], the result is an error when no
    /// terminator occurs inside the complete requested window.
    ///
    /// # Errors
    ///
    /// Returns read errors, [`Error::UnterminatedString`], or
    /// [`Error::InvalidLength`] when `max_length` is zero.
    fn read_c_bytes_strict(&self, address: Address, max_length: usize) -> Result<Vec<u8>> {
        if max_length == 0 {
            return Err(Error::InvalidLength {
                pid: self.pid(),
                operation: "MemoryExt::read_c_bytes_strict",
                address,
                len: 0,
            });
        }
        let bytes = self.read_bytes(address, max_length)?;
        match bytes.iter().position(|byte| *byte == 0) {
            Some(position) => Ok(bytes[..position].to_vec()),
            None => Err(Error::UnterminatedString {
                pid: self.pid(),
                address,
                max_length,
            }),
        }
    }

    /// Reads and lossily decodes a bounded C string.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`MemoryExt::read_c_bytes`].
    fn read_c_string(&self, address: Address, max_bytes: usize) -> Result<String> {
        let bytes = self.read_c_bytes(address, max_bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads and lossily decodes a bounded UTF-16LE string.
    ///
    /// # Errors
    ///
    /// Returns read errors, [`Error::AddressRange`] or [`Error::Allocation`].
    fn read_utf16_string(&self, address: Address, max_units: usize) -> Result<String> {
        read_utf16_string_with(self.pid(), address, max_units, |at, buffer| {
            self.read_into(at, buffer)
        })
    }
}

impl<T: Memory + ?Sized> MemoryExt for T {}

impl Memory for Process {
    fn pid(&self) -> u32 {
        Process::pid(self)
    }

    fn read(&self, address: Address, buffer: &mut [u8]) -> Result<()> {
        Process::read(self, address, buffer)
    }

    fn write(&self, address: Address, bytes: &[u8]) -> Result<()> {
        Process::write(self, address, bytes)
    }

    fn write_code(&self, address: Address, bytes: &[u8]) -> Result<()> {
        Process::write_code(self, address, bytes)
    }

    fn query(&self, address: Address) -> Result<Option<Region>> {
        Process::region_at(self, address)
    }

    fn regions(&self) -> Result<Vec<Region>> {
        Process::regions(self)
    }

    fn is_readable(&self, address: Address, length: usize) -> bool {
        if length == 0 {
            return true;
        }
        let Ok(regions) = Process::regions(self) else {
            return false;
        };
        let last = match length
            .checked_sub(1)
            .and_then(|offset| address.checked_add(offset as u64))
        {
            Some(last) => last,
            None => return false,
        };
        let mut cursor = address;
        while cursor <= last {
            let Some(region) = regions.iter().find(|region| region.contains(cursor)) else {
                return false;
            };
            if !region.is_readable() {
                return false;
            }
            let region_end = region.end();
            if region_end <= cursor {
                return false;
            }
            if region_end > last {
                return true;
            }
            cursor = region_end;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_object_safe() {
        fn use_memory(memory: &dyn Memory) -> bool {
            memory.is_readable(Address::NULL, 0)
        }
        assert!(use_memory(
            &Process::open(std::process::id()).expect("self process")
        ));
    }

    #[test]
    fn default_is_readable_handles_empty_and_overflowing_ranges() {
        let process = Process::open(std::process::id()).expect("self process");
        assert!(process.is_readable(Address::NULL, 0));
        assert!(!process.is_readable(Address::new(u64::MAX), 2));
        assert_eq!(process.pid(), std::process::id());
    }
}
