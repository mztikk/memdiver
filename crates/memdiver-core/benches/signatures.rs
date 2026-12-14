//! Time eight resolutions including live reads of a synthetic loaded PE32+ image.

use std::hint::black_box;
use std::time::Duration;

use criterion::Criterion;
use memdiver_core::{Pattern, Process, Signature, testing::module_for_bytes};

fn workload() -> (Vec<u8>, Vec<Signature>) {
    const START: usize = 0x1000;
    const SIZE: usize = 1024 * 1024;
    let mut image = vec![0u8; START + SIZE];
    image[..2].copy_from_slice(b"MZ");
    image[0x3c] = 0x80;
    image[0x80..0x84].copy_from_slice(b"PE\0\0");
    image[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    image[0x86] = 1;
    image[0x94] = 0xf0;
    let opt = 0x98;
    image[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let section = opt + 0xf0;
    for (offset, value) in [
        (opt + 24, 0x400000),
        (opt + 32, START),
        (opt + 36, 0x200),
        (opt + 56, image.len()),
        (opt + 60, START),
        (section + 8, SIZE),
        (section + 12, START),
        (section + 16, SIZE),
        (section + 20, START),
        (section + 36, 0x4000_0040),
    ] {
        image[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
    }
    let mut state = 0x1234_5678u32;
    for byte in &mut image[START..] {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *byte = (state >> 24) as u8;
    }
    let signatures = (0..8)
        .map(|i| {
            let rva = START + i * (SIZE / 8);
            Signature::new(format!("sample-{i}"), Pattern::exact(&image[rva..rva + 32]))
                .with_expected_rva(rva as u32)
        })
        .collect();
    (image, signatures)
}

fn main() {
    let mut criterion = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(2))
        .configure_from_args();
    let (image, signatures) = workload();
    let module = module_for_bytes(&image);
    let process = Process::open_readonly(std::process::id()).expect("open benchmark process");
    let snapshot = process.signature_snapshot_of(&module).unwrap();
    for signature in &signatures {
        assert_eq!(
            snapshot.resolve(signature).unwrap(),
            process
                .resolve_signature_in_module_of(&module, signature)
                .unwrap()
        );
    }
    drop(snapshot);
    criterion.bench_function("signatures/fresh", |b| {
        b.iter(|| {
            for signature in &signatures {
                black_box(
                    process
                        .resolve_signature_in_module_of(&module, signature)
                        .unwrap(),
                );
            }
        });
    });
    criterion.bench_function("signatures/reused", |b| {
        b.iter(|| {
            let snapshot = process.signature_snapshot_of(&module).unwrap();
            for signature in &signatures {
                black_box(snapshot.resolve(signature).unwrap());
            }
        });
    });
    criterion.final_summary();
}
