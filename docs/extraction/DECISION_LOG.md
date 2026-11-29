# Extraction decision log

The owner decisions in `extraction-plan-v2.md` section 0 are fixed. This log records only deviations or conflicts discovered during implementation.

## DL-001: baseline Wine correction in setup

The mandatory x86_64 Wine gate exposed an existing failure in `c_string_prefix_at_a_mapping_boundary`: Wine can return `ERROR_PARTIAL_COPY` with a zero transfer count and without copying the prefix. The setup change therefore includes a narrowly scoped sys-layer correction that uses `VirtualQueryEx` to prove a shorter readable region, retries exactly that prefix, and reports it only after a complete successful retry. The same newly executed Wine suite also exposed an incorrect existing test expectation for `Process::protect`: restoring read-only over read/write must return the replaced read/write protection. The assertion is corrected without changing the API or weakening the final-protection check. No extraction design or owner decision changes.
