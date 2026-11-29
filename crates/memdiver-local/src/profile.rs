//! Optional profiling scopes.
//!
//! With the `profile-with-puffin` feature, [`profile_scope!`] expands to
//! `profiling::scope!` (which records a puffin scope once the consumer calls
//! `profiling::puffin::set_scopes_on(true)`). Without it the macro expands to
//! nothing, so the default build carries neither the dependency nor any code.
//!
//! The library never enables puffin, never ends a frame and never starts a
//! server; those belong to the consumer (memdiver invariant 17). Scopes sit
//! on the OS transfers, region queries and `LocalMemory` direct copies.
//! Reads through a [`crate::DirectSession`] are deliberately not
//! instrumented: they take a few nanoseconds, so a scope would cost more than
//! the work it measures and flood a frame with one entry per field.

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
