//! Cross-implementation tests for the generic `Memory` API.
#![allow(missing_docs, unreachable_pub)]

mod common;

use common::{BUFFER_LEN, Fixture, pattern};
use memdiver::testing::{BufferMemory, BufferRegion, ReadFault};
use memdiver::{Address, Error, Memory, MemoryExt, PointerWidth, Protection, Result};

fn read_u32_via_dyn(memory: &dyn Memory, address: Address) -> Result<u32> {
    let mut bytes = [0_u8; 4];
    memory.read_into(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_summary(memory: &dyn Memory, address: Address) -> Result<(u32, Vec<u8>, bool)> {
    Ok((
        memory.read_u32(address)?,
        memory.read_c_bytes(address.checked_add(1).expect("address"), 4)?,
        memory.is_readable(address, 8),
    ))
}

fn round_trip_unaligned_value(memory: &dyn Memory, address: Address) -> Result<u32> {
    memory.write_value(address, 0xA1B2_C3D4_u32)?;
    memory.read_value::<u32>(address)
}

#[test]
fn the_same_dyn_code_runs_against_process_and_buffer_memory() {
    let fixture = Fixture::spawn();
    let bytes = pattern(BUFFER_LEN);
    fixture
        .process
        .write(fixture.address, &bytes)
        .expect("write fixture");

    let buffer = BufferMemory::from_bytes(fixture.address, bytes.clone());
    let process_result = read_summary(&fixture.process, fixture.address).expect("process");
    let buffer_result = read_summary(&buffer, fixture.address).expect("buffer");
    assert_eq!(process_result, buffer_result);
    assert_eq!(
        process_result.0,
        u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"))
    );
    assert_eq!(
        read_u32_via_dyn(&fixture.process, fixture.address).expect("process u32"),
        process_result.0
    );
    assert_eq!(
        read_u32_via_dyn(&buffer, fixture.address).expect("buffer u32"),
        process_result.0
    );
    let unaligned = fixture.address.checked_add(0x101).expect("address");
    assert_eq!(
        round_trip_unaligned_value(&fixture.process, unaligned).expect("process unaligned"),
        0xA1B2_C3D4
    );
    assert_eq!(
        round_trip_unaligned_value(&buffer, unaligned).expect("buffer unaligned"),
        0xA1B2_C3D4
    );

    assert!(fixture.process.is_readable(fixture.address, BUFFER_LEN));
    assert!(buffer.is_readable(fixture.address, BUFFER_LEN));
    assert!(!fixture.process.is_readable(Address::new(u64::MAX), 2));
    assert!(!buffer.is_readable(Address::new(0), 1));
}

#[test]
fn typed_helpers_write_code_and_chains_share_the_trait() {
    let memory = BufferMemory::new(Address::new(0x1000), 0x100);
    memory
        .write_value(Address::new(0x1000), 0x1122_3344_u32)
        .expect("write value");
    assert_eq!(
        memory
            .read_value::<u32>(Address::new(0x1000))
            .expect("read value"),
        0x1122_3344
    );
    memory
        .write_code(Address::new(0x1010), &[0x90, 0x90])
        .expect("code");
    assert_eq!(
        memory.read_array::<2>(Address::new(0x1010)).expect("bytes"),
        [0x90, 0x90]
    );
    memory
        .write_u32(Address::new(0x1020), 0x1038)
        .expect("pointer");
    assert_eq!(
        memory
            .resolve_pointer_chain(Address::new(0x1020), &[0], PointerWidth::Bits32)
            .expect("chain"),
        Address::new(0x1038)
    );
}

#[test]
fn sparse_buffer_faults_prove_failures_are_structured() {
    let memory = BufferMemory::empty();
    memory
        .map_region(BufferRegion {
            base: Address::new(0x2000),
            bytes: vec![1, 2, 3, 4],
            protection: Protection::READ | Protection::WRITE,
        })
        .expect("map");
    memory
        .inject_read_fault(Address::new(0x2000), 4, ReadFault::Fail)
        .expect("fault");
    let mut bytes = [0_u8; 4];
    assert!(matches!(
        memory.read_into(Address::new(0x2000), &mut bytes),
        Err(Error::MemoryRange { .. })
    ));
    memory
        .read_into(Address::new(0x2000), &mut bytes)
        .expect("recovered");
    assert_eq!(memory.read_count(), 1);
}
