set shell := ["bash", "-euo", "pipefail", "-c"]

default := "check"

# Format all crates in place.
fmt:
    cargo fmt --all

# Fail when formatting is not canonical.
fmt-check:
    cargo fmt --all -- --check

# Lint every target with warnings denied.
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run unit, integration, and fixture tests under cargo-nextest (one process
# per test). Install once with `cargo install cargo-nextest --locked`.
test:
    cargo nextest run --workspace --all-targets --all-features

# Run documentation tests (the examples in rustdoc comments). nextest does not
# run doc tests, so these stay on `cargo test`.
doc-test:
    cargo test --workspace --doc --all-features

# Build API documentation with warnings denied.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Everything that must pass on the host before a commit.
check: fmt-check clippy test doc-test doc

# Type-check every target of the Windows backend from a non-Windows host.
# Direct syscalls are enabled for x86_64 and the i686 Wine transition.
windows-check:
    cargo check --workspace --all-targets --all-features --target x86_64-pc-windows-gnu
    cargo check --workspace --all-targets --all-features --target i686-pc-windows-gnu

# Lint every target of the Windows backend from a non-Windows host.
windows-clippy:
    cargo clippy --workspace --all-targets --all-features --target x86_64-pc-windows-gnu -- -D warnings
    cargo clippy --workspace --all-targets --all-features --target i686-pc-windows-gnu -- -D warnings

# Type-check and lint the default Windows backend. With
# `windows-direct-syscalls` on, `--all-features` gates compile the standard
# Win32 backend out on x86 targets; this is the configuration users get by
# default.
windows-default:
    cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
    cargo check --workspace --all-targets --target i686-pc-windows-gnu
    cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
    cargo clippy --workspace --all-targets --target i686-pc-windows-gnu -- -D warnings

# Run Windows x64 and x86 tests in ignored workspace-local Wine prefixes.
wine-test:
    WINEPREFIX="$PWD/target/wine-x64" WINEDEBUG=-all WINEDLLOVERRIDES=winevulkan=d VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine cargo nextest run --profile wine --workspace --all-targets --all-features --target x86_64-pc-windows-gnu
    WINEPREFIX="$PWD/target/wine-wow64" WINEDEBUG=-all WINEDLLOVERRIDES=winevulkan=d VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.json CARGO_TARGET_I686_PC_WINDOWS_GNU_RUNNER=wine cargo nextest run --profile wine --workspace --all-targets --all-features --target i686-pc-windows-gnu

# The complete local gate, including the Windows cross-checks.
ci: check windows-check windows-clippy windows-default

# Build all crates and test targets.
build:
    cargo build --workspace --all-targets --all-features

# Run the process inspection example.
example:
    cargo run -p memdiver --example inspect

# Run the self-read example.
example-self:
    cargo run -p memdiver --example read_self

# List the files that would be packaged for each library crate.
package:
    cargo package --list --allow-dirty -p memdiver-sys
    cargo package --list --allow-dirty -p memdiver-image
    cargo package --list --allow-dirty -p memdiver-local
    cargo package --list --allow-dirty -p memdiver-core
    cargo package --list --allow-dirty -p memdiver

# Benchmark slice pattern scans on synthetic data and consumer-derived distributions.
bench-pattern:
    cargo bench -p memdiver-core --bench pattern_scan

# Compare PE signature resolution with fresh and reused copies.
bench-signatures:
    cargo bench -p memdiver-core --features testing --bench signatures

# Benchmark memdiver-local with the profiling scopes compiled out.
bench-local:
    cargo bench -p memdiver-local --bench local_reads -- --save-baseline off

# Benchmark with the puffin scopes compiled in but off at run time.
bench-local-puffin:
    cargo bench -p memdiver-local --features profile-with-puffin --bench local_reads -- --save-baseline puffin-off

# Benchmark with puffin recording every scope.
bench-local-puffin-on:
    MEMDIVER_BENCH_PUFFIN_SCOPES=1 cargo bench -p memdiver-local --features profile-with-puffin --bench local_reads -- --save-baseline puffin-on

# All three benchmark configurations, for the instrumentation overhead.
bench-local-all: bench-local bench-local-puffin bench-local-puffin-on

# Benchmark string reads and maps parsing. Set MEMDIVER_TEST_PE to include PE tables.
bench-parsing:
    cargo bench -p memdiver-core --features testing --bench parsing
