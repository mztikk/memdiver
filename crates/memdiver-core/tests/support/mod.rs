//! Deterministic slice inputs shared by scanner tests and Criterion.

use memdiver_core::Pattern;

pub(super) const NEAR_MISS: usize = 63;

pub(super) fn random_words(mut state: u32) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        Some(state)
    })
}

pub(super) struct Workload {
    pub name: &'static str,
    pub pattern: Pattern,
    pub data: Vec<u8>,
    pub offset: usize,
}

// Component-wise lower medians from three groups of 13, 36 and 38 scans.
// Columns: length, wildcard runs (four bytes each), first-byte hits/MiB,
// two-probe hits/MiB. The generated probes occupy the first and last bytes.
// Only aggregate counts come from the samples.
pub(super) fn workloads() -> impl Iterator<Item = Workload> {
    [
        ("sparse", 32, 2, 3837, 46),
        ("moderate", 28, 1, 9695, 160),
        ("frequent", 33, 1, 67286, 213),
    ]
    .into_iter()
    .map(|(name, len, runs, first, pair)| {
        const MIB: usize = 1 << 20;
        // Reserve FE and FF for the first and last probes. With independent
        // draws, P(last) = P(both) / P(first).
        let last = (pair as u64 * MIB as u64 / first as u64) as u32;
        let mut data: Vec<u8> = random_words(0x1234_5678)
            .take(MIB)
            .map(|word| match word >> 12 {
                n if n < first => 0xfe,
                n if n < first + last => 0xff,
                _ => (word as u8) % 254,
            })
            .collect();

        let mut bytes: Vec<u8> = (0..len as u8).collect();
        bytes[0] = 0xfe;
        bytes[len - 1] = 0xff;
        let mut tokens: Vec<_> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        for run in 1..=runs {
            let start = run * len / (runs + 1);
            tokens[start..start + 4].fill("??".to_owned());
            bytes[start..start + 4].fill(0xa5);
        }
        let pattern = Pattern::parse(&tokens.join(" ")).expect("generated pattern");
        // A late mismatch passes both probes. Only the final start matches.
        data[NEAR_MISS..NEAR_MISS + len].copy_from_slice(&bytes);
        data[NEAR_MISS + len - 2] ^= 1;
        let offset = data.len() - len;
        data[offset..].copy_from_slice(&bytes);
        Workload {
            name,
            pattern,
            data,
            offset,
        }
    })
}
