//! Optional profiling scopes.
//!
//! With the `profile-with-puffin` feature, [`profile_scope!`] expands to
//! `profiling::scope!` (which records a puffin scope once the consumer calls
//! `profiling::puffin::set_scopes_on(true)`). Without it the macro expands to
//! nothing, so the default build carries neither the dependency nor any code.
//!
//! The library never enables puffin, never ends a frame and never starts a
//! server; those belong to the consumer (memdiver invariant 17). This crate
//! opens one scope per operating-system operation: memory transfers, region
//! and module enumeration and process opening. Zero-length transfers, which
//! never reach the OS, record nothing.
//!
//! Operations that leave a resource in a transient state have no scope here:
//! page-protection changes, raw allocations (the address exists before its
//! owner does), frees (run from `Drop`) and the write inside a scoped code
//! write. A profiler callback (puffin's clock or reporter runs on scope entry
//! and exit) could otherwise unwind between the OS call and the hand-off of
//! the value needed to undo it, or run while `Process`'s protection lock is held.
//! `memdiver-core` scopes `Process::write_code` from outside that lock, and the
//! allocation functions wrap an owning `Allocation`; `Process::protect` has no
//! scope.

/// Opens a profiling scope that lasts until the end of the enclosing block.
/// The name must be a string literal.
#[cfg(feature = "profile-with-puffin")]
macro_rules! profile_scope {
    ($name:literal) => {
        profiling::scope!($name);
    };
}

/// Opens a profiling scope; compiled out without `profile-with-puffin`.
#[cfg(not(feature = "profile-with-puffin"))]
macro_rules! profile_scope {
    ($name:literal) => {};
}

pub(crate) use profile_scope;
