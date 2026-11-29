//! Memory allocation and local protection through the public façade.
//!
//! Every test that allocates holds `ALLOCATION_LOCK`, so a freed range cannot
//! be re-acquired by a sibling test between the free and its verification.
#![allow(missing_docs, unreachable_pub)]

mod common;

use std::sync::{Mutex, MutexGuard};

use memdiver::{
    Address, Error, MAX_NEAR_DISTANCE, Protection, allocate_local, allocate_local_near,
    protect_local,
};

/// Serializes allocation tests inside this test binary.
static ALLOCATION_LOCK: Mutex<()> = Mutex::new(());

fn locked() -> MutexGuard<'static, ()> {
    ALLOCATION_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const RW: Protection = Protection::READ.union(Protection::WRITE);

/// Asserts the allocation's exact span is gone from this process.
///
/// A freed range can be re-claimed by the process's own allocator before the
/// query (Windows hint-less allocation takes the lowest free block); a
/// re-claim is a smaller or differently-based region and is accepted. Only
/// the exact span we owned still being mapped means the release failed. The
/// strict no-reuse proof runs against the quiescent fixture child instead.
fn assert_released(process: &memdiver::Process, base: Address, size: usize) {
    if let Some(region) = process.region_at(base).expect("query") {
        assert!(
            !(region.base() == base && region.size() == size as u64),
            "the allocation at {base:?} is still mapped as its exact span"
        );
    }
}

#[test]
fn local_allocations_round_trip_and_free_exactly_once() {
    let _guard = locked();
    // A large, distinctive size keeps the post-free address check
    // deterministic against the test binary's own allocator.
    let allocation = allocate_local(0x20_0000, RW).expect("allocate");
    assert!(allocation.size() >= 0x20_0000);
    assert_eq!(allocation.pid(), std::process::id());
    assert!(!allocation.base().is_null());

    let process = memdiver::Process::open(std::process::id()).expect("open self");
    let base = allocation.base();
    process.write(base, &[1, 2, 3, 4]).expect("write");
    let mut out = [0_u8; 4];
    process.read(base, &mut out).expect("read");
    assert_eq!(out, [1, 2, 3, 4]);
    assert!(
        process
            .region_at(base)
            .expect("query")
            .is_some_and(|region| region.contains(base))
    );

    let base = allocation.base();
    let size = allocation.size();
    allocation.free().expect("free");
    assert_released(&process, base, size);
}

#[test]
fn dropped_allocations_are_released() {
    let _guard = locked();
    let process = memdiver::Process::open(std::process::id()).expect("open self");
    // A large, distinctive size: the test binary's own allocator must not
    // re-map exactly this span in the microseconds between drop and query.
    let allocation = allocate_local(0x20_0000, RW).expect("allocate");
    let base = allocation.base();
    let size = allocation.size();
    drop(allocation);
    assert_released(&process, base, size);
}

#[test]
fn local_near_allocations_lie_within_the_signed_window() {
    let _guard = locked();
    let target = local_near_allocations_lie_within_the_signed_window as *const () as usize as u64;
    let allocation = allocate_local_near(Address::new(target), 0x1000, RW).expect("near");
    let distance = allocation.base().get().abs_diff(target);
    assert!(
        distance <= MAX_NEAR_DISTANCE,
        "distance {distance:#x} exceeds the signed 32-bit window"
    );
    let process = memdiver::Process::open(std::process::id()).expect("open self");
    assert!(
        process
            .region_at(allocation.base())
            .expect("query")
            .is_some_and(|region| region.contains(allocation.base()))
    );
}

#[test]
fn impossible_allocation_requests_are_refused() {
    let _guard = locked();
    let target = Address::new(impossible_allocation_requests_are_refused as *const () as u64);
    assert!(matches!(
        allocate_local(0, RW),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        allocate_local(usize::MAX, RW),
        Err(Error::AddressRange { .. })
    ));
    assert!(matches!(
        allocate_local_near(target, 0, RW),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        allocate_local_near(target, usize::MAX, RW),
        Err(Error::AddressRange { .. })
    ));
}

#[test]
fn executable_allocations_report_their_protection() {
    let _guard = locked();
    let rwx = Protection::READ
        .union(Protection::WRITE)
        .union(Protection::EXECUTE);
    let allocation = allocate_local(0x1000, rwx).expect("allocate");
    let process = memdiver::Process::open(std::process::id()).expect("open self");
    let region = process
        .region_at(allocation.base())
        .expect("query")
        .expect("committed");
    assert!(region.protection().is_executable());
    assert!(region.protection().is_writable());
}

#[test]
fn protect_local_reports_the_previous_protection() {
    let _guard = locked();
    let page = 0x1000;
    let allocation = allocate_local(page, RW).expect("allocate");
    let previous = protect_local(allocation.base(), page, Protection::READ).expect("protect");
    assert!(previous.contains(RW));
    let process = memdiver::Process::open(std::process::id()).expect("open self");
    let region = process
        .region_at(allocation.base())
        .expect("query")
        .expect("committed");
    assert!(region.protection().is_readable());
    assert!(!region.protection().is_writable());
    let restored = protect_local(allocation.base(), page, RW).expect("restore");
    assert!(restored.contains(Protection::READ));
}

mod remote {
    use super::*;
    use common::Fixture;

    #[test]
    fn remote_allocation_semantics_match_the_platform() {
        let fixture = Fixture::spawn();
        let process = &fixture.process;
        #[cfg(target_os = "linux")]
        {
            // Linux cannot allocate in another process without attaching to
            // it; the library refuses instead of faking success.
            assert!(matches!(
                process.allocate(0x1000, RW),
                Err(Error::Unsupported { .. })
            ));
            assert!(matches!(
                process.allocate_near(Address::new(0x40_0000), 0x1000, RW),
                Err(Error::Unsupported { .. })
            ));
        }
        // A read-only handle refuses allocation on every platform, before
        // any OS call (invariant 10 pattern).
        let readonly = memdiver::Process::open_readonly(process.pid()).expect("read-only open");
        assert!(matches!(
            readonly.allocate(0x1000, RW),
            Err(Error::ReadOnly { .. })
        ));
        assert!(matches!(
            readonly.allocate_near(Address::new(0x40_0000), 0x1000, RW),
            Err(Error::ReadOnly { .. })
        ));
        #[cfg(windows)]
        {
            let allocation = process.allocate(0x2000, RW).expect("allocate");
            assert!(allocation.size() >= 0x2000);
            assert_eq!(allocation.pid(), process.pid());
            let base = allocation.base();
            process.write(base, &[9, 8, 7, 6]).expect("write");
            let mut out = [0_u8; 4];
            process.read(base, &mut out).expect("read");
            assert_eq!(out, [9, 8, 7, 6]);
            assert!(
                process
                    .region_at(base)
                    .expect("query")
                    .is_some_and(|region| region.contains(base))
            );
            allocation.free().expect("free");
            assert!(process.region_at(base).expect("query").is_none());

            // A near allocation must land within one signed 32-bit
            // displacement of the fixture image.
            let module = process
                .module(&fixture.name())
                .expect("module query")
                .expect("fixture module");
            let target = module.base().get();
            let near = process
                .allocate_near(Address::new(target), 0x1000, RW)
                .expect("near");
            let distance = near.base().get().abs_diff(target);
            assert!(
                distance <= MAX_NEAR_DISTANCE,
                "distance {distance:#x} exceeds the signed 32-bit window"
            );
        }
    }
}
