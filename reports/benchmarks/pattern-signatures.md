# Pattern scanning and PE signature reuse

Measured on Linux x86_64 with an Intel Core i7-13700K, pinned to logical CPU 2,
Rust 1.100.1, default release target features, and no compiler wrapper.
The baseline used the library at `d3fa988` with the new benchmark inputs and
test module helper. Both builds used the same deterministic bytes. Criterion
point estimates below use 50 samples, 0.4 s warm-up, 1 s measurement time
and 5,000 resamples. Lower times are better. Small differences can be noise.

## Slice searches

`just bench-pattern` runs full overlapping `find_all` searches with pre-parsed
patterns. Inputs are 1 MiB except for the 32-byte short case.

| Workload | Before | After | Time change |
|---|---:|---:|---:|
| Exact | 26.91 µs | 22.22 µs | −17.4% |
| Mixed | 28.11 µs | 22.06 µs | −21.5% |
| Sparse | 26.85 µs | 22.41 µs | −16.5% |
| Moderate | 27.71 µs | 23.34 µs | −15.8% |
| Frequent | 27.90 µs | 25.56 µs | −8.4% |
| Trailing nibble stress case | 326.45 µs | 20.83 µs | −93.6% |
| Nibbles only | 43.15 µs | 48.73 µs | +12.9% |
| Absent anchor | 5.67 µs | 5.67 µs | 0.0% |
| Dense first anchor | 26.71 µs | 20.46 µs | −23.4% |
| Dense results | 1.599 ms | 1.602 ms | +0.2% |
| Short | 7.36 ns | 7.02 ns | −4.6% |

The trailing-nibble case deliberately puts a false candidate at every fourth
start for the old probe pair. Selecting the second exact byte rejects them
in the SIMD filter. The nibble-only case still uses masks and regressed in
this build. The dense-results case includes collecting 1,048,574 offsets.

A separate large-buffer check repeated the sparse input 145 times, flipping
the second byte of the final match in the first 144 copies. Each search found
only the last possible start. The median of 21 scans fell from 9.38 ms to
8.66 ms (−7.7%). Cache-resident throughput overstates the gain on larger inputs.

## Eight signatures in one loaded PE

`just bench-signatures` reads a synthetic PE32+ image in the benchmark process
via a pinned read-only process handle. It resolves eight distinct 32-byte
patterns in a 1 MiB section and checks each expected RVA. Setup and the
equivalence check are outside the timings. Each timed iteration includes
all captures, scans and resolutions.

| Method | Time for eight |
|---|---:|
| Before, eight fresh copies | 870.87 µs |
| After, eight fresh copies | 815.97 µs |
| After, one shared snapshot | 259.73 µs |

Sharing reduced elapsed time by 70.2% against the baseline and 68.2% against
fresh copies in the same build. Each resolution still parses and scans the
saved image. Snapshot reuse is appropriate when the caller wants all eight
queries to see the same saved bytes. Timings depend on the OS, image size,
section layout, CPU and cache state.

## Reproduction

The recipes use longer Criterion defaults. For the settings in this report,
run the following on an available CPU, adjusting the CPU number as needed.

```sh
taskset -c 2 cargo bench -p memdiver-core --bench pattern_scan -- \
  --warm-up-time 0.4 --measurement-time 1 --sample-size 50 --nresamples 5000
taskset -c 2 cargo bench -p memdiver-core --features testing --bench signatures -- \
  --warm-up-time 0.4 --measurement-time 1 --sample-size 50 --nresamples 5000
```

For the old library, use the same benchmark files, benchmark registration
and `testing::module_for_bytes` helper. Remove the snapshot equivalence check
and the `signatures/reused` case, which require the new API.
