//! Profiling scopes across the whole stack (`profile-with-puffin`).
//!
//! One test in its own binary: puffin's switch and frame sink are process-wide
//! state, so this must not share a process with other tests. It drives the
//! public API against the fixture child and checks that every layer
//! (`memdiver-sys`, `memdiver-core`, `memdiver-image`, `memdiver-local`)
//! recorded its scopes, and that nothing is recorded while puffin is off.
#![cfg(feature = "profile-with-puffin")]
#![allow(
    missing_docs,
    unreachable_pub,
    reason = "integration-test crate: the shared harness in `common` is `pub` for its tests"
)]

mod common;

use common::{Fixture, module_signature_text};
use memdiver::local::LocalMemory;
use memdiver::{
    Address, Memory, Pattern, PointerWidth, Process, Protection, ScanOptions, allocate_local,
    discover_wine_processes,
};
use profiling::puffin;

/// Scopes expected from [`exercise`], by layer.
const EXPECTED: &[&str] = &[
    // memdiver-sys
    "ProcessHandle::open_with",
    "ProcessHandle::read",
    "ProcessHandle::write",
    "ProcessHandle::regions",
    "ProcessHandle::regions_without_paths",
    "ProcessHandle::modules",
    "ProcessHandle::read_module_file",
    // memdiver-core
    "Process::open_with",
    "Process::read_many",
    "Process::write_many",
    "Process::write_code",
    "Process::find_pattern",
    "Process::find_patterns",
    "scan_chunk",
    "Process::resolve_pointer_chain",
    "Process::module_exports_of",
    "read_c_string",
    "allocate_local",
    "wine::discover",
    // memdiver-image
    "PeImage::parse_with_layout",
    // memdiver-local
    "ProcessSelf::read",
    "platform::query_region",
];

fn recorded(view: &puffin::GlobalFrameView, name: &str) -> bool {
    view.lock()
        .scope_collection()
        .scopes_by_name()
        .contains_key(name)
}

/// Index of the newest frame puffin delivered, if any.
fn latest_frame(view: &puffin::GlobalFrameView) -> Option<u64> {
    view.lock().latest_frame().map(|frame| frame.frame_index())
}

/// A scoped code write on the fixture's executable, non-writable code target
/// that puts back the bytes already there (AGENTS.md testing rules). The page
/// protection must be identical afterwards, with recording on or off.
fn code_write(fixture: &mut Fixture) {
    let (code, len) = fixture.code_target();
    let process = &fixture.process;
    let before = process
        .region_at(code)
        .expect("region query")
        .expect("the code target is mapped");
    assert!(
        before.is_executable() && !before.is_writable(),
        "the code target must start executable and non-writable"
    );
    let bytes = process.read_bytes(code, len).expect("read code");
    process.write_code(code, &bytes).expect("write_code");
    let after = process
        .region_at(code)
        .expect("region query")
        .expect("the code target is still mapped");
    assert_eq!(
        before.protection(),
        after.protection(),
        "write_code changed the page protection"
    );
}

/// Runs one operation from every instrumented layer against the fixture.
fn exercise(fixture: &mut Fixture) {
    code_write(fixture);
    let process = &fixture.process;
    let address = fixture.address;

    // Opening.
    Process::open(process.pid()).expect("open");

    // Transfers.
    let original = process.read_bytes(address, 64).expect("read");
    process.write(address, &original).expect("write");
    process
        .read_many(&[(address, 8), (address, 16)])
        .expect("read_many");
    process
        .write_many(&[(address, &original[..8])])
        .expect("write_many");
    process.read_c_string(address, 16).expect("read_c_string");

    // Enumeration and navigation.
    process.regions().expect("regions");
    process.modules().expect("modules");
    process
        .resolve_pointer_chain(address, &[], PointerWidth::Bits64)
        .expect("pointer chain");

    // Scans.
    let signature = Pattern::parse(&module_signature_text()).expect("signature pattern");
    process
        .find_pattern(&signature)
        .expect("find_pattern")
        .expect("signature is present");
    let options = ScanOptions::new().with_max_results(1);
    let buffer_start = Pattern::exact(&original[..16]);
    process
        .find_patterns(&buffer_start, &options)
        .expect("find_patterns");

    // Exports come from a module file: libc on Linux, ntdll on Windows.
    let modules = process.modules().expect("modules");
    let system = modules
        .iter()
        .find(|module| {
            module.name().contains("libc") || module.name().eq_ignore_ascii_case("ntdll.dll")
        })
        .expect("system library module");
    process
        .module_exports(system.name())
        .expect("module exports");

    // Other layers.
    let _ = memdiver::image::PeImage::parse(&[0_u8; 64]);
    let _ = discover_wine_processes(&["memdiver-profile-test.exe".to_owned()]);
    drop(allocate_local(4096, Protection::READ | Protection::WRITE).expect("allocate_local"));
    let local = LocalMemory::process_self().expect("local memory");
    let source = std::hint::black_box([3_u8; 8]);
    let source_address = Address::new(source.as_ptr() as usize as u64);
    let mut out = [0_u8; 8];
    local.read(source_address, &mut out).expect("local read");
    local.query(source_address).expect("local query");
}

#[test]
fn every_layer_records_scopes_only_while_puffin_is_on() {
    let view = puffin::GlobalFrameView::default();
    let mut fixture = Fixture::spawn();

    // Puffin defaults to off: the whole workload records nothing. Puffin drops
    // empty frames, so having no frame at all proves it.
    exercise(&mut fixture);
    profiling::finish_frame!();
    assert_eq!(latest_frame(&view), None, "a frame while puffin is off");
    for name in EXPECTED {
        assert!(
            !recorded(&view, name),
            "{name} recorded while puffin is off"
        );
    }

    puffin::set_scopes_on(true);

    // The scoped code write runs with its protection lock held, so only its
    // outer `memdiver-core` scope may record: not the sys write inside it.
    // Nothing has written with recording on yet, so the scope metadata is
    // still empty of `ProcessHandle::write`.
    code_write(&mut fixture);
    profiling::finish_frame!();
    assert!(recorded(&view, "Process::write_code"));
    assert!(
        !recorded(&view, "ProcessHandle::write"),
        "a sys write scope ran inside the code write"
    );

    exercise(&mut fixture);
    profiling::finish_frame!();
    let recording = latest_frame(&view);
    assert!(recording.is_some(), "no frame while puffin is on");

    let missing: Vec<&&str> = EXPECTED
        .iter()
        .filter(|name| !recorded(&view, name))
        .collect();
    assert!(missing.is_empty(), "scopes were not recorded: {missing:?}");

    // Turning puffin off again stops recording: no new frame appears.
    puffin::set_scopes_on(false);
    exercise(&mut fixture);
    profiling::finish_frame!();
    assert_eq!(
        latest_frame(&view),
        recording,
        "recorded after set_scopes_on(false)"
    );
}
