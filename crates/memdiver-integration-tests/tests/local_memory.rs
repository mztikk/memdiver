//! In-process local memory backends through the public façade.
//!
//! These tests exercise `memdiver::local` in the test process itself; no
//! fixture child is involved.

use memdiver::local::{
    AccessMemory, LocalMemory, LocalMode, ProcessSelfMemory, ReadFault, SnapshotMemory,
};
use memdiver::testing::BufferMemory;
use memdiver::{Address, Error, Memory, MemoryExt};

#[test]
fn process_self_round_trips_local_storage() {
    let mut value = 0x1122_3344_u32;
    let address = Address::new(std::ptr::from_mut(&mut value) as usize as u64);
    let memory = LocalMemory::process_self().expect("self");
    assert_eq!(memory.read_u32(address).expect("read"), 0x1122_3344);
    memory.write_u32(address, 0x5566_7788).expect("write");
    assert_eq!(value, 0x5566_7788);
    assert!(memory.query(address).expect("query").is_some());
    assert!(!memory.regions().expect("regions").is_empty());

    let read_only = ProcessSelfMemory::current().expect("read only");
    assert_eq!(read_only.read_u32(address).expect("read"), 0x5566_7788);
    assert!(matches!(
        read_only.write_u32(address, 1),
        Err(Error::ReadOnly { .. })
    ));
}

#[test]
fn zero_length_operations_are_no_ops() {
    let value = 0xABCD_u32;
    let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
    let memory = LocalMemory::process_self().expect("self");
    memory.write(address, &[]).expect("empty write");
    memory.write_code(address, &[]).expect("empty code write");
    assert_eq!(value, 0xABCD);
    let read_only = ProcessSelfMemory::current().expect("read only");
    read_only.write(address, &[]).expect("empty write");
    read_only
        .write_code(address, &[])
        .expect("empty code write");
    assert!(matches!(
        read_only.write_code(address, &[1]),
        Err(Error::ReadOnly { .. })
    ));
}

#[test]
fn unmapped_process_self_reads_fail_with_context() {
    let memory = LocalMemory::process_self().expect("self");
    let mut out = [0_u8; 4];
    let error = memory
        .read(Address::NULL, &mut out)
        .expect_err("unmapped read");
    match error {
        Error::Read {
            pid,
            address,
            len,
            source,
        } => {
            assert_eq!(pid, std::process::id());
            assert_eq!(address, Address::NULL);
            assert_eq!(len, 4);
            assert_eq!(source.kind(), memdiver::OsErrorKind::InvalidAddress);
        }
        other => panic!("expected a contextual read error, got {other}"),
    }
}

#[test]
fn unmapped_queries_return_no_region() {
    let memory = LocalMemory::process_self().expect("self");
    assert!(memory.query(Address::NULL).expect("query").is_none());
}

#[test]
fn direct_reads_need_a_binding_and_agree_with_process_self() {
    let memory = LocalMemory::direct(None).expect("direct");
    assert_eq!(memory.mode(), LocalMode::Direct);
    memory.self_test().expect("self test");

    let value = 0x0BAD_C0DE_u32;
    let address = Address::new(std::ptr::from_ref(&value) as usize as u64);
    let mut out = [0_u8; 4];
    assert_eq!(
        memory.try_read_into(address, &mut out),
        Err(ReadFault::WrongThread),
        "unbound reads are refused"
    );

    memory.bind_current_thread();
    assert_eq!(memory.read_u32(address).expect("read"), value);
    let session = memory.session().expect("session");
    let mut bytes = [0_u8; 4];
    SnapshotMemory::read_into(&session, address, &mut bytes).expect("session read");
    assert_eq!(u32::from_le_bytes(bytes), value);
    drop(session);
    memory.invalidate();
    assert_eq!(memory.read_u32(address).expect("read"), value);
}

#[test]
fn access_memory_adapts_the_buffer_test_double() {
    let memory = BufferMemory::from_bytes(Address::new(0x1000_0000), vec![0; 0x100]);
    memory
        .write_u32(Address::new(0x1000_0010), 0xDEAD_BEEF)
        .expect("seed");
    let access = AccessMemory(&memory);
    let mut out = [0_u8; 4];
    SnapshotMemory::read_into(&access, Address::new(0x1000_0010), &mut out).expect("read");
    assert_eq!(u32::from_le_bytes(out), 0xDEAD_BEEF);
    assert_eq!(
        SnapshotMemory::read_into(&access, Address::new(0x2000_0000), &mut out),
        Err(ReadFault::Unreadable)
    );
    assert_eq!(
        SnapshotMemory::read_into(&access, Address::new(u64::MAX - 1), &mut out),
        Err(ReadFault::OutOfRange)
    );
}

#[test]
fn local_regions_report_kind_and_paths() {
    use memdiver::RegionKind;
    let memory = LocalMemory::process_self().expect("self");
    let regions = memory.regions().expect("regions");
    assert!(
        regions
            .iter()
            .any(|region| matches!(region.kind(), RegionKind::Mapped | RegionKind::Image))
    );
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().expect("exe");
        let exe_name = exe.file_name().expect("exe name");
        assert!(
            regions.iter().any(|region| {
                region.kind() == RegionKind::Mapped
                    && region.path().and_then(|path| path.file_name()) == Some(exe_name)
            }),
            "the test executable's mapping must report its path"
        );
    }
    #[cfg(windows)]
    {
        assert!(
            regions
                .iter()
                .any(|region| region.kind() == RegionKind::Image)
        );
        assert!(
            regions
                .iter()
                .filter(|region| region.kind() == RegionKind::Image)
                .all(|region| region.path().is_none())
        );
    }
}

#[test]
fn scoped_local_code_write_restores_the_original_protection() {
    #[inline(never)]
    fn code_target() -> u32 {
        0x1357_9BDF
    }

    let memory = LocalMemory::process_self().expect("self");
    let address = Address::new(code_target as *const () as usize as u64);
    let before = memory.query(address).expect("query").expect("mapped");
    let bytes = memory.read_bytes(address, 8).expect("read code");
    memory.write_code(address, &bytes).expect("code write");
    let after = memory.query(address).expect("query").expect("mapped");
    assert_eq!(before.protection(), after.protection());
    assert_eq!(code_target(), 0x1357_9BDF);
}
