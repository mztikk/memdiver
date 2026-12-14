//! Full slice searches with pre-parsed patterns. Run with `just bench-pattern`.

#[path = "../tests/support/mod.rs"]
mod support;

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
    let random: Vec<u8> = support::random_words(0xcafe_beef)
        .take(1024 * 1024)
        .map(|word| word as u8)
        .collect();
    let zeros = vec![0; random.len()];
    // Every fourth start passes the old exact + nibble filter, but the
    // middle exact byte rejects it. A dense result case exercises the visitor.
    let near_misses = [0x48, 0, 0, 0x1f].repeat(random.len() / 4);
    for (name, text, data) in [
        ("exact", "48 8B 05 11 22 33 44", &random[..]),
        ("mixed", "48 8B ?? ?? ?7 1?", &random[..]),
        ("trailing_nibble", "48 8B ?? 1?", &near_misses[..]),
        ("dense_results", "00 ?? 00", &zeros[..]),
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
    for case in support::workloads() {
        assert_eq!(
            case.pattern.find_all(&case.data),
            [case.offset],
            "{}",
            case.name
        );
        group.throughput(Throughput::Bytes(case.data.len() as u64));
        group.bench_function(case.name, |bench| {
            bench.iter(|| case.pattern.find_all(black_box(&case.data)));
        });
    }
    group.finish();
    criterion.final_summary();
}
