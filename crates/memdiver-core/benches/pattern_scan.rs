//! Full slice searches with pre-parsed patterns. Run with `just bench-pattern`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, Throughput};
use memdiver_core::Pattern;

fn main() {
    let mut criterion = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(2))
        .configure_from_args();
    let mut group = criterion.benchmark_group("pattern/find_all");
    let mut state = 0xcafe_beefu32;
    let random: Vec<u8> = (0..1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let zeros = vec![0; random.len()];
    for (name, text, data) in [
        ("exact", "48 8B 05 11 22 33 44", &random[..]),
        ("mixed", "48 8B ?? ?? ?7 1?", &random[..]),
        ("nibbles", "4? ?B ?? 5? ?? 1?", &random[..]),
        ("absent_anchor", "48 8B 05 ?? ?? ?? ??", &zeros[..]),
        ("dense_anchor", "00 ?? 07 ??", &zeros[..]),
        ("short", "48 8B ?? 05", &random[..32]),
    ] {
        let pattern = Pattern::parse(text).expect("benchmark pattern");
        group.throughput(Throughput::Bytes(data.len() as u64));
        group.bench_function(name, |bench| {
            bench.iter(|| pattern.find_all(black_box(data)));
        });
    }
    group.finish();
    criterion.final_summary();
}
