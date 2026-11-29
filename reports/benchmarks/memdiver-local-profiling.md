# memdiver-local benchmarks and profiling overhead

Run with `just bench-local-all` (Criterion, 1 s warm-up, 2 s measurement per
benchmark; medians). Source: `crates/memdiver-local/benches/local_reads.rs`.

Re-run after the round-2 review fixes (owned benchmark mappings, session cache-miss
query and protection/allocation paths unscoped).

Environment: Linux 7.3 (CachyOS), Intel i7-13700K, rustc 1.100.1, release
profile, CPU governor `powersave` (not pinned, so absolute numbers drift;
compare the columns, not the machines). Windows and Wine were not benchmarked.

Configurations:

* **off**: default build, scopes compiled out.
* **scopes off**: `--features profile-with-puffin`, puffin switched off at run
  time (the cost of merely enabling the feature).
* **recording**: same build with `profiling::puffin::set_scopes_on(true)` and a
  16 ms frame ticker thread.

| benchmark | off | scopes off | recording |
|---|---|---|---|
| read/direct_cold/64 | 7.53 µs | 7.42 µs (-1%) | 8.23 µs (+9%) |
| read/direct_lasting/64 | 41.3 ns | 41.8 ns (+1%) | 106.4 ns (+158%) |
| read/direct_session/4096 | 109.0 ns | 107.0 ns (-2%) | 106.8 ns (-2%) |
| read/direct_session/64 | 5.4 ns | 5.7 ns (+6%) | 5.8 ns (+7%) |
| read/direct_session/8 | 4.1 ns | 4.8 ns (+16%) | 4.8 ns (+15%) |
| read/direct_warm/4096 | 127.9 ns | 127.9 ns (-0%) | 197.9 ns (+55%) |
| read/direct_warm/64 | 30.4 ns | 31.7 ns (+4%) | 100.6 ns (+231%) |
| read/direct_warm/8 | 29.3 ns | 31.0 ns (+6%) | 99.0 ns (+238%) |
| read/process_self/4096 | 268.7 ns | 270.9 ns (+1%) | 359.5 ns (+34%) |
| read/process_self/64 | 236.2 ns | 237.3 ns (+0%) | 330.1 ns (+40%) |
| read/process_self/8 | 236.4 ns | 238.0 ns (+1%) | 330.0 ns (+40%) |
| region/query | 7.29 µs | 7.35 µs (+1%) | 8.19 µs (+12%) |
| region/regions | 9.97 µs | 10.06 µs (+1%) | 10.83 µs (+9%) |
| snapshot/read_u32 | 3.8 ns | 3.8 ns (-0%) | 3.8 ns (-1%) |
| snapshot/read_u64 | 5.5 ns | 5.5 ns (-0%) | 5.7 ns (+3%) |
| snapshot/walk_256_u32 | 898.4 ns | 961.1 ns (+7%) | 963.5 ns (+7%) |
| write/process_self_8 | 258.9 ns | 270.4 ns (+4%) | 347.4 ns (+34%) |
| write/write_code_8 | 881.1 ns | 894.6 ns (+2%) | 1.01 µs (+15%) |

## Reading the numbers

* Compiled in but off costs about one atomic load per scope: within noise
  (the few-nanosecond session benchmarks wander by ±10% between runs, which is
  larger than any real difference).
* A recorded scope costs roughly 65–90 ns. That is a third of a
  `/proc/self/mem` syscall but three times a warm `Direct` read, so enable
  recording when diagnosing, not as a default.
* `DirectSession` reads are not instrumented on purpose: they take 4–6 ns, so
  a scope would dominate them and flood the frame. The recording column shows
  them unchanged, which also confirms no scope fires on that path.

## Findings (not changed here)

* On Linux, every region-cache miss (`read/direct_cold`, `region/query`) takes
  about 7.3–7.5 µs because `query_region_linux` reads and parses all of
  `/proc/self/maps` per query. Lasting bounds avoid it, which is why
  `direct_lasting` is about 180x cheaper after `invalidate`.
* `write_code` on Linux costs about 3.4x a plain write because it reopens
  `/proc/self/mem` on each call.
