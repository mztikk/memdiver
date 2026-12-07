//! Fault-safe and hot-path in-process memory backends.
//!
//! [`LocalMemory`] selects one of three explicit read strategies:
//!
//! * [`LocalMode::ProcessSelf`]: one current-process OS transfer per read.
//!   Unmapped/stale pointers become errors instead of access violations.
//! * [`LocalMode::Direct`]: a volatile copy after cached region validation.
//!   It is the object-manager/hot path: callers bind it to the thread owning
//!   the copied structures and invalidate cached answers whenever game code
//!   may have run. Under Wine, one OS region query per small hot-path read is
//!   tens of microseconds after a frame; this mode amortizes that cost.
//! * [`LocalMode::Guarded`]: i686 Windows only. One `rep movsb` with a
//!   process-wide vectored exception handler turns a fault at that instruction
//!   into a refused read. The handler is installed and proved once, never
//!   removed, and the module must remain loaded for the process lifetime.
//!
//! Raw typed accessors in [`raw`] are for addresses the caller has already
//! established. All unsafe code is confined to this crate and
//! `memdiver-sys`.

#![deny(missing_docs)]
#![forbid(unsafe_op_in_unsafe_fn)]

mod local;
mod platform;
mod profile;
pub mod raw;
mod region_cache;

#[cfg(all(windows, target_arch = "x86"))]
mod guarded_copy;

pub use local::{DirectSession, LocalMemory, LocalMode, ProcessSelfMemory, local_address_fits};
pub use platform::RestoreFailure;
#[cfg(windows)]
pub use platform::WritableGuard;
pub use region_cache::{
    AccessMemory, MAX_USER_ADDRESS_EXCLUSIVE, MAX_USER_POINTER, MIN_USER_ADDRESS, ReadFault,
    Region, RegionCache, SnapshotMemory, field_f32, field_u32, field_u64, is_user_pointer,
    range_in_user_space, read_u32, read_u64,
};
