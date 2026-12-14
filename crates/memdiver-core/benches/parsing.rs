//! String reads and maps parsing, plus PE tables when MEMDIVER_TEST_PE is set.

use std::hint::black_box;
use std::time::Duration;

use criterion::Criterion;
use memdiver_core::testing::BufferMemory;
use memdiver_core::{Address, MemoryExt, mapped_image};
use memdiver_image::PeImage;

fn main() {
    let mut criterion = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(2))
        .configure_from_args();

    let base = Address::new(0x1000);
    for (name, len, end) in [("short", 32, 10), ("early", 4096, 24), ("late", 4096, 4095)] {
        let mut bytes = vec![b'a'; len];
        bytes[end] = 0;
        let memory = BufferMemory::from_bytes(base, bytes);
        criterion.bench_function(&format!("strict_c/{name}"), |b| {
            b.iter(|| memory.read_c_bytes_strict(base, black_box(len)).unwrap());
        });
    }
    for (name, len, end) in [("short", 12, 10), ("early", 2048, 12), ("late", 2048, 2047)] {
        let mut bytes = [b'a', 0].repeat(len);
        bytes[end * 2] = 0;
        let memory = BufferMemory::from_bytes(base, bytes);
        criterion.bench_function(&format!("utf16/{name}"), |b| {
            b.iter(|| memory.read_utf16_string(base, black_box(len)).unwrap());
        });
    }

    let names = ["app.exe".to_owned()];
    let line = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 43     /usr/lib/libexample.so\n";
    for count in [1, 4096] {
        let maps = line.repeat(count);
        criterion.bench_function(&format!("maps/no_match/{count}"), |b| {
            b.iter(|| mapped_image(black_box(&maps), &names));
        });
    }

    // Decode real tables, keeping file I/O and header parsing outside the timings.
    if let Some(path) = std::env::var_os("MEMDIVER_TEST_PE") {
        let bytes = std::fs::read(path).expect("read MEMDIVER_TEST_PE");
        let image = PeImage::parse(&bytes).expect("parse PE headers");
        criterion.bench_function("pe/exports", |b| {
            b.iter(|| black_box(&image).exports().unwrap());
        });
        criterion.bench_function("pe/imports", |b| {
            b.iter(|| black_box(&image).imports().unwrap());
        });
    }
    criterion.final_summary();
}
