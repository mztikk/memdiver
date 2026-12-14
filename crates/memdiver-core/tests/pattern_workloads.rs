//! Scanner correctness on the same generated inputs used by the benchmark.

mod support;

use memdiver_core::FindError;
use support::NEAR_MISS;

#[test]
fn distinguishes_full_matches_from_probe_hits() {
    for case in support::workloads() {
        let support::Workload {
            name,
            pattern,
            mut data,
            offset,
        } = case;
        assert_eq!(pattern.find_first(&data), Some(offset), "{name}");
        assert_eq!(pattern.find_all(&data), [offset], "{name}");
        assert_eq!(pattern.find_unique(&data), Ok(offset), "{name}");

        // Repair the near miss, then truncate the final match.
        data[NEAR_MISS + pattern.len() - 2] ^= 1;
        assert!(
            matches!(
                pattern.find_unique(&data),
                Err(FindError::Ambiguous { count: 2, first: NEAR_MISS, second, .. }) if second == offset
            ),
            "{name}"
        );
        data.pop();
        assert_eq!(pattern.find_unique(&data), Ok(NEAR_MISS), "{name}");
    }
}
