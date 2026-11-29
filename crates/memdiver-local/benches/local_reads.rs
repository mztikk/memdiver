//! Benchmarks for the in-process read, query and write paths.
//!
//! Run through the `Justfile` recipes (`just bench-local`,
//! `just bench-local-puffin`, `just bench-local-puffin-on`). The same source
//! measures three configurations so the cost of the optional instrumentation
//! can be compared:
//!
//! * no feature: the scopes are compiled out,
//! * `profile-with-puffin`: scopes are compiled in but puffin is switched off
//!   at run time (the cost a consumer pays for merely linking the feature),
//! * `profile-with-puffin` with `MEMDIVER_BENCH_PUFFIN_SCOPES=1`: puffin
//!   records every scope, and a background thread ends a frame every 16 ms so
//!   the recorded data is released like it would be in a game loop.

#![allow(
    missing_docs,
    reason = "`criterion_group!` generates an undocumented public function"
)]

use std::hint::black_box;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group};
use memdiver_core::{Address, Allocation, Memory, Protection, allocate_local};
use memdiver_local::{LocalMemory, SnapshotMemory, read_u32, read_u64};

/// Read sizes: a field, a small struct and a page.
const SIZES: [usize; 3] = [8, 64, 4096];
/// Size of the buffer the benchmarks read from and write to.
const BUFFER_LEN: usize = 64 * 1024;

/// An owned, page-aligned mapping filled with a deterministic pattern. It is
/// written through the OS and never borrowed as a Rust slice, so the benchmark
/// writes touch memory nothing else references.
fn source_buffer() -> Allocation<'static> {
    let allocation = allocate_local(BUFFER_LEN, Protection::READ | Protection::WRITE)
        .expect("allocate the benchmark buffer");
    let pattern: Vec<u8> = (0..BUFFER_LEN).map(|index| (index % 251) as u8).collect();
    LocalMemory::process_self()
        .expect("open /proc/self/mem")
        .write(allocation.base(), &pattern)
        .expect("fill the benchmark buffer");
    allocation
}

fn address_of(buffer: &Allocation<'_>) -> Address {
    buffer.base()
}

fn bench_process_self(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::process_self().expect("open /proc/self/mem");
    let mut group = criterion.benchmark_group("read/process_self");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |bench, &size| {
            let mut out = vec![0_u8; size];
            bench.iter(|| {
                memory
                    .read(black_box(address), black_box(&mut out))
                    .expect("read");
            });
        });
    }
    group.finish();
}

fn bench_direct_warm(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::direct(None).expect("direct memory");
    memory.bind_current_thread();
    let mut group = criterion.benchmark_group("read/direct_warm");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |bench, &size| {
            let mut out = vec![0_u8; size];
            memory.read(address, &mut out).expect("warm the cache");
            bench.iter(|| {
                memory
                    .read(black_box(address), black_box(&mut out))
                    .expect("read");
            });
        });
    }
    group.finish();
}

fn bench_direct_session(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::direct(None).expect("direct memory");
    memory.bind_current_thread();
    let mut group = criterion.benchmark_group("read/direct_session");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |bench, &size| {
            let mut out = vec![0_u8; size];
            let session = memory.session().expect("session on the bound thread");
            session.read_into(address, &mut out).expect("warm");
            bench.iter(|| {
                session
                    .read_into(black_box(address), black_box(&mut out))
                    .expect("read");
            });
        });
    }
    group.finish();
}

/// One snapshot batch: the cache is dropped and then the first read pays the
/// region query, like the first read after game code ran.
fn bench_direct_cold(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::direct(None).expect("direct memory");
    memory.bind_current_thread();
    let mut group = criterion.benchmark_group("read/direct_cold");
    group.throughput(Throughput::Bytes(64));
    group.bench_function("64", |bench| {
        let mut out = [0_u8; 64];
        bench.iter(|| {
            memory.invalidate();
            memory
                .read(black_box(address), black_box(&mut out))
                .expect("read");
        });
    });
    group.finish();
}

/// Reads whose region survives `invalidate` because the caller declared the
/// containing mapping as lasting.
fn bench_direct_lasting(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let probe = LocalMemory::process_self().expect("open /proc/self/mem");
    let region = probe
        .query(address)
        .expect("query")
        .expect("the buffer is mapped");
    let memory = LocalMemory::direct(Some((region.base(), region.size()))).expect("direct memory");
    memory.bind_current_thread();
    let mut group = criterion.benchmark_group("read/direct_lasting");
    group.throughput(Throughput::Bytes(64));
    group.bench_function("64", |bench| {
        let mut out = [0_u8; 64];
        memory.read(address, &mut out).expect("warm the cache");
        bench.iter(|| {
            memory.invalidate();
            memory
                .read(black_box(address), black_box(&mut out))
                .expect("read");
        });
    });
    group.finish();
}

/// The typed snapshot helpers an object-manager walk is made of.
fn bench_snapshot_fields(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::direct(None).expect("direct memory");
    memory.bind_current_thread();
    let session = memory.session().expect("session on the bound thread");
    read_u32(&session, address).expect("warm");
    let mut group = criterion.benchmark_group("snapshot");
    group.bench_function("read_u32", |bench| {
        bench.iter(|| read_u32(&session, black_box(address)).expect("read"));
    });
    group.bench_function("read_u64", |bench| {
        bench.iter(|| read_u64(&session, black_box(address)).expect("read"));
    });
    group.bench_function("walk_256_u32", |bench| {
        bench.iter(|| {
            let mut sum = 0_u32;
            for index in 0..256_u64 {
                sum = sum.wrapping_add(
                    read_u32(&session, Address::new(address.get() + index * 4)).expect("read"),
                );
            }
            sum
        });
    });
    group.finish();
}

fn bench_queries(criterion: &mut Criterion) {
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::process_self().expect("open /proc/self/mem");
    let mut group = criterion.benchmark_group("region");
    group.bench_function("query", |bench| {
        bench.iter(|| memory.query(black_box(address)).expect("query"));
    });
    group.bench_function("regions", |bench| {
        bench.iter(|| memory.regions().expect("regions"));
    });
    group.finish();
}

fn bench_writes(criterion: &mut Criterion) {
    // Written through the OS, never through a Rust reference; the buffer only
    // has to stay alive until the group is finished.
    let buffer = source_buffer();
    let address = address_of(&buffer);
    let memory = LocalMemory::process_self().expect("open /proc/self/mem");
    let mut group = criterion.benchmark_group("write");
    group.throughput(Throughput::Bytes(8));
    group.bench_function("process_self_8", |bench| {
        let bytes = [0xAB_u8; 8];
        bench.iter(|| {
            memory
                .write(black_box(address), black_box(&bytes))
                .expect("write");
        });
    });
    // Scoped code write. On Linux it is a `/proc/self/mem` write that skips
    // protection; it reopens the descriptor on every call.
    group.bench_function("write_code_8", |bench| {
        let bytes = [0xCD_u8; 8];
        bench.iter(|| {
            memory
                .write_code(black_box(address), black_box(&bytes))
                .expect("write_code");
        });
    });
    group.finish();
    black_box(&buffer);
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(2));
    targets =
        bench_process_self,
        bench_direct_warm,
        bench_direct_session,
        bench_direct_cold,
        bench_direct_lasting,
        bench_snapshot_fields,
        bench_queries,
        bench_writes,
}

/// Ends a puffin frame every 16 ms until dropped, so recorded scopes are
/// released the way a frame loop releases them.
#[cfg(feature = "profile-with-puffin")]
struct FrameTicker {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "profile-with-puffin")]
impl FrameTicker {
    fn start() -> Self {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(16));
                profiling::finish_frame!();
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

#[cfg(feature = "profile-with-puffin")]
impl Drop for FrameTicker {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn main() {
    #[cfg(feature = "profile-with-puffin")]
    let _ticker = if std::env::var_os("MEMDIVER_BENCH_PUFFIN_SCOPES").is_some_and(|v| v == "1") {
        profiling::puffin::set_scopes_on(true);
        eprintln!("puffin scopes: on");
        Some(FrameTicker::start())
    } else {
        eprintln!("puffin scopes: compiled in, off at run time");
        None
    };
    #[cfg(not(feature = "profile-with-puffin"))]
    eprintln!("puffin scopes: compiled out");

    benches();
    Criterion::default().configure_from_args().final_summary();
}
