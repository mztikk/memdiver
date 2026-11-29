//! Optional profiling scopes.
//!
//! With the `profile-with-puffin` feature, [`profile_scope!`] expands to
//! `profiling::scope!` (which records a puffin scope once the consumer calls
//! `profiling::puffin::set_scopes_on(true)`). Without it the macro expands to
//! nothing, so the default build carries neither the dependency nor any code.
//!
//! The library never enables puffin, never ends a frame and never starts a
//! server; those belong to the consumer (memdiver invariant 17). This crate
//! opens scopes on the composite operations (process open, scans, batches,
//! export resolution, signature resolution, allocation search and Wine
//! discovery). The OS operations they perform are scoped by `memdiver-sys`
//! and nest underneath.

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
