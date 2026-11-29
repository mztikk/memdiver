//! The optional profiling scopes are recorded, and only when puffin is on.
//!
//! This is a separate test binary with a single test because puffin's switch
//! and frame sink are process-wide state: a unit test sharing the process
//! with other tests would see their scopes too.

#![cfg(feature = "profile-with-puffin")]

use memdiver_core::{Memory, Protection, allocate_local};
use memdiver_local::{LocalMemory, SnapshotMemory};
use profiling::puffin;

fn recorded(view: &puffin::GlobalFrameView, name: &str) -> bool {
    view.lock()
        .scope_collection()
        .scopes_by_name()
        .contains_key(name)
}

/// Index of the newest frame puffin delivered, if any. Puffin drops empty
/// frames, so an unchanged index proves nothing was recorded since.
fn latest_frame(view: &puffin::GlobalFrameView) -> Option<u64> {
    view.lock().latest_frame().map(|frame| frame.frame_index())
}

#[test]
fn scopes_are_recorded_only_while_puffin_is_on() {
    let view = puffin::GlobalFrameView::default();
    // An owned mapping: the writes below go to memory nothing else borrows.
    // Allocated while puffin is off, because `allocate_local` has a scope too.
    let target = allocate_local(4096, Protection::READ | Protection::WRITE).expect("allocate");
    let address = target.base();
    let mut out = [0_u8; 64];

    let process_self = LocalMemory::process_self().expect("open /proc/self/mem");
    let direct = LocalMemory::direct(None).expect("direct memory");
    direct.bind_current_thread();

    // Puffin defaults to off: running every instrumented path records nothing.
    process_self.read(address, &mut out).expect("read");
    process_self.write(address, &[]).expect("empty write");
    process_self.query(address).expect("query");
    process_self.regions().expect("regions");
    direct.read(address, &mut out).expect("direct read");
    profiling::finish_frame!();
    assert_eq!(latest_frame(&view), None, "a frame while puffin is off");
    for name in [
        "ProcessSelf::read",
        "platform::query_region",
        "platform::enumerate_regions",
        "DirectMemory::copy_checked",
    ] {
        assert!(
            !recorded(&view, name),
            "{name} recorded while puffin is off"
        );
    }

    puffin::set_scopes_on(true);

    // Zero-length operations are no-ops and must not open a scope.
    process_self.read(address, &mut []).expect("empty read");
    direct.read(address, &mut []).expect("empty direct read");
    profiling::finish_frame!();
    assert_eq!(latest_frame(&view), None, "a zero-length read recorded");

    // Reads through a session are never instrumented, whether the region is
    // cached or has to be queried from the operating system.
    direct.invalidate();
    {
        let session = direct.session().expect("session on the bound thread");
        session
            .read_into(address, &mut out)
            .expect("cold session read");
        session
            .read_into(address, &mut out)
            .expect("warm session read");
    }
    profiling::finish_frame!();
    assert_eq!(latest_frame(&view), None, "a session read recorded a scope");

    process_self.read(address, &mut out).expect("read");
    process_self.write(address, &[7]).expect("write");
    process_self.query(address).expect("query");
    process_self.regions().expect("regions");
    direct.invalidate();
    direct.read(address, &mut out).expect("direct read");
    profiling::finish_frame!();
    let recording = latest_frame(&view);
    assert!(recording.is_some(), "no frame while puffin is on");
    for name in [
        "ProcessSelf::read",
        "ProcessSelf::write",
        "platform::query_region",
        "platform::enumerate_regions",
        "DirectMemory::copy_checked",
    ] {
        assert!(recorded(&view, name), "{name} was not recorded");
    }

    // Turning puffin off again stops recording.
    puffin::set_scopes_on(false);
    process_self.read(address, &mut out).expect("read");
    direct.read(address, &mut out).expect("direct read");
    profiling::finish_frame!();
    assert_eq!(
        latest_frame(&view),
        recording,
        "recorded after set_scopes_on(false)"
    );
}
