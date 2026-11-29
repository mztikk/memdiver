//! Optional profiling scopes.
//!
//! With the `profile-with-puffin` feature, [`profile_scope!`] expands to
//! `profiling::scope!` (which records a puffin scope once the consumer calls
//! `profiling::puffin::set_scopes_on(true)`). Without it the macro expands to
//! nothing, so the default build carries neither the dependency nor any code.
//!
//! This crate performs no I/O and starts nothing: scopes sit only on the
//! parsing entry points, so the cost of a large image parse shows up next to
//! the file or memory read that produced its bytes.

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
