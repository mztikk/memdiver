//! Safe, cross-platform access to another process's memory.
//!
//! `memdiver-core` is the implementation behind the [`memdiver`] façade. It
//! exposes [`Process`], an owned handle that pins the target process, plus
//! process discovery, typed reads and writes, scoped code writes that restore
//! page protection, memory-region and module queries, pattern scanning, pointer
//! traversal, and bounded string reads.
//!
//! # Platform support
//!
//! | Operation | Linux | Windows |
//! |-----------|-------|---------|
//! | Open a process and pin it | `/proc/<pid>/mem` descriptor | `OpenProcess` handle |
//! | Enumerate processes / open by name | `/proc` scan | Tool Help snapshot |
//! | Read-only handles | read-only procfs descriptor | query/read rights only |
//! | Read / write bytes | `pread` / `pwrite` on `/proc/<pid>/mem` | `ReadProcessMemory` / `WriteProcessMemory` |
//! | Scoped code write | plain `/proc/<pid>/mem` write (no protection change) | per-page `VirtualProtectEx` + `WriteProcessMemory` + restore |
//! | Typed values | yes | yes |
//! | Generic `Memory` / `MemoryExt` access | object-safe, allocation-free reads | object-safe, allocation-free reads |
//! | In-process backends (`memdiver-local`) | ProcessSelf/Direct | ProcessSelf/Direct/Guarded (i686 only) |
//! | Memory regions | parsed from `/proc/<pid>/maps` | `VirtualQueryEx` |
//! | Modules | executable file mappings from `/proc/<pid>/maps` | `EnumProcessModulesEx` |
//! | Borrowed-slice pattern matching | first/all/unique offsets | first/all/unique offsets |
//! | Reusable signature snapshots | loaded PE modules | loaded PE modules |
//! | PE signature scanning/resolution | section evidence + checked rules | section evidence + checked rules |
//! | Process pattern scanning | chunked readable-memory reads | chunked readable-memory reads |
//! | Typed value scanning / batch I/O | yes | yes |
//! | Pointer width / chains | ELF class / implicit | `IsWow64Process2` (fallback `IsWow64Process`) / checked pointers |
//! | Strings | C and UTF-16LE helpers | C and UTF-16LE helpers |
//! | Wait for exit | pidfd `poll` (polling fallback) | `WaitForSingleObject` |
//! | Enable debug privilege | not supported | `SeDebugPrivilege` helper |
//! | Module exports | ELF module file | PE module file |
//! | Change protection | not supported | `VirtualProtectEx` |
//!
//! `Process::write_code` is available on every supported target. Its
//! instruction-cache coherence guarantee is limited to x86/x86_64; on other
//! architectures the target may execute stale instructions after a patch.
//!
//! Transfers are all-or-nothing from the API's point of view: an operating
//! system transfer that is shorter than requested produces
//! [`Error::PartialRead`] or [`Error::PartialWrite`] rather than silently
//! truncating data.
//!
//! # Panics
//!
//! The library does not panic on operating-system input or caller-provided
//! addresses. Invalid addresses, overflow, permission failures and malformed
//! procfs data are returned as [`Error`] values.
//!
//! # Example
//!
//! ```
//! use memdiver_core::{Address, Process};
//!
//! # fn main() -> Result<(), memdiver_core::Error> {
//! let process = Process::open(std::process::id())?;
//! let magic = std::hint::black_box(0xDEAD_BEEFu32);
//! let address = Address::new((&magic as *const u32) as u64);
//! let value: u32 = process.read_value(address)?;
//! assert_eq!(value, magic);
//! # Ok(())
//! # }
//! ```
//!
//! [`memdiver`]: https://github.com/mztikk/memdiver/tree/main/crates/memdiver

#![deny(missing_docs)]
#![forbid(unsafe_code)]

const SIMD_ENABLED: bool = cfg!(any(
    target_feature = "sse2",
    all(target_arch = "aarch64", target_feature = "neon")
));

mod address;
mod allocation;
mod batch;
mod error;
mod exports;
mod memory;
mod module;
mod pattern;
mod pointer;
mod privilege;
mod process;
mod process_info;
mod profile;
mod region;
mod scan;
mod signature;
mod strings;
#[cfg(feature = "testing")]
pub mod testing;
mod value;
mod wait;
mod wine;

pub use address::Address;
pub use allocation::{
    Allocation, MAX_NEAR_DISTANCE, allocate_local, allocate_local_near, protect_local,
};
pub use error::{Error, Result};
pub use exports::Export;
pub use memory::{Memory, MemoryExt};
pub use module::{Module, ModuleMap};
pub use pattern::{FindError, Pattern, ScanOptions};
pub use pointer::CycleCheck;
pub use privilege::enable_debug_privilege;
pub use process::{Process, ProcessAccess};
pub use process_info::ProcessInfo;
pub use region::{Region, RegionMap};
pub use signature::{
    Resolve, ResolvedSignature, SectionFilter, Signature, SignatureError, SignatureMatch,
    SignatureSnapshot, scan_image,
};

pub use wine::{
    ProcessView, WineImage, base_name, classify as classify_wine_process,
    discover as discover_wine_processes, looks_like_wine, mapped_image, matches_image,
};

pub use memdiver_sys::Error as OsError;
pub use memdiver_sys::ErrorKind as OsErrorKind;
pub use memdiver_sys::{PointerWidth, Protection, RegionKind};
