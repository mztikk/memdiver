//! Raw typed accessors for addresses the caller already knows are valid.
//!
//! These helpers never create a reference to foreign memory and never require
//! the target's alignment. Their safe `LocalMemory` counterparts validate the
//! range first; the raw functions skip that validation for established
//! game/code addresses.

use std::ptr;

use bytemuck::Pod;

/// Reads one unaligned `T` from a known-valid local address.
///
/// # Safety
///
/// `address` must point to `size_of::<T>()` readable initialized bytes for
/// the duration of the call.
#[must_use]
pub unsafe fn read_unaligned<T>(address: usize) -> T
where
    T: Pod,
{
    // SAFETY: guaranteed by the caller; `Pod` accepts any initialized bits and
    // `read_unaligned` imposes no alignment.
    unsafe { ptr::read_unaligned(address as *const T) }
}

/// Writes one unaligned `T` to a known-valid local address.
///
/// # Safety
///
/// `address` must point to `size_of::<T>()` writable bytes, and writing those
/// bytes must not invalidate concurrently used Rust objects.
pub unsafe fn write_unaligned<T>(address: usize, value: T)
where
    T: Pod,
{
    // SAFETY: guaranteed by the caller; `Pod` has no invalid bit patterns.
    unsafe { ptr::write_unaligned(address as *mut T, value) };
}

/// Reads one unaligned `T` with volatile semantics.
///
/// # Safety
///
/// [`read_unaligned`], and the address must remain valid for volatile access.
#[must_use]
pub unsafe fn read_volatile<T>(address: usize) -> T
where
    T: Pod,
{
    let mut value = T::zeroed();
    let bytes = bytemuck::bytes_of_mut(&mut value);
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: the caller guarantees one readable byte at each unaligned
        // destination; byte reads require no alignment.
        *byte = unsafe { ptr::read_volatile(ptr::with_exposed_provenance::<u8>(address + offset)) };
    }
    value
}

/// Writes one unaligned `T` with volatile semantics.
///
/// # Safety
///
/// [`write_unaligned`], and the destination must remain valid for volatile
/// access.
pub unsafe fn write_volatile<T>(address: usize, value: T)
where
    T: Pod,
{
    for (offset, byte) in bytemuck::bytes_of(&value).iter().copied().enumerate() {
        // SAFETY: the caller guarantees one writable byte at each unaligned
        // destination; byte writes require no alignment.
        unsafe {
            ptr::write_volatile(
                ptr::with_exposed_provenance_mut::<u8>(address + offset),
                byte,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_accessors_work_on_unaligned_storage() {
        let mut storage = [0_u8; 32];
        let address = storage.as_mut_ptr() as usize + 1;
        // SAFETY: the odd address lies inside the live stack array and has at
        // least eight writable/readable bytes.
        unsafe {
            write_unaligned(address, 0x1122_3344_5566_7788_u64);
            assert_eq!(read_unaligned::<u64>(address), 0x1122_3344_5566_7788);
            write_volatile(address, 7_u32);
            assert_eq!(read_volatile::<u32>(address), 7);
        }
    }
}
