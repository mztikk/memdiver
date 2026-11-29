# Extraction decision log

The owner decisions in `extraction-plan-v2.md` section 0 are fixed. This log records only deviations or conflicts discovered during implementation.

## DL-001: baseline Wine correction in setup

The mandatory x86_64 Wine gate exposed an existing failure in `c_string_prefix_at_a_mapping_boundary`: Wine can return `ERROR_PARTIAL_COPY` with a zero transfer count and without copying the prefix. The setup change therefore includes a narrowly scoped sys-layer correction that uses `VirtualQueryEx` to prove a shorter readable region, retries exactly that prefix, and reports it only after a complete successful retry. The same newly executed Wine suite also exposed an incorrect existing test expectation for `Process::protect`: restoring read-only over read/write must return the replaced read/write protection. The assertion is corrected without changing the API or weakening the final-protection check. No extraction design or owner decision changes.

## DL-002: memory trait compatibility choices

`MemoryExt::resolve_pointer_chain` keeps memdiver's established production semantics: each offset is applied after one dereference and a null pointer is an error, rather than SenLoom's pre-dereference offsets and `Ok(None)`. SenLoom currently has no production chain call sites; its test fixture layout is adapted to the retained semantic in P4 and named in the parity map. `read_c_bytes` preserves memdiver's readable-prefix behavior with a fail-closed zero window, while `read_c_bytes_strict` ports SenLoom's missing-terminator error. The strict helper eagerly reads its bounded window and therefore turns an unmapped tail into `PartialRead`, unlike SenLoom's chunked reader which can return an earlier readable prefix. `windows_backend`/`WritableGuard` behavior is deferred to P5. These are compatibility/policy choices, not changes to owner decisions.
