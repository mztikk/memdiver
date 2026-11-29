# P1 pattern parity map

Sources read completely: SenLoom `senloom-pattern/src/lib.rs`; Grimoire `grimoire-pattern/src/lib.rs` and `tests/anchors_real_client.rs`; existing memdiver `pattern.rs` and `scan.rs`.

| Source item | memdiver destination / disposition |
|---|---|
| SenLoom spaced and compact IDA grammar, `??`, lone `?`, nibble masks | `Pattern::parse`; retain memdiver `Error::InvalidPattern` and 1 MiB bound |
| SenLoom `PatternByte` constructors/accessors | Intentionally not public: no consumer use outside source tests; retain memdiver's existing byte/mask vectors |
| SenLoom `exact` and `try_exact` | Public `Pattern::exact` (documented non-empty contract) and `Pattern::try_exact` (untrusted input); value scans use `try_exact` |
| SenLoom `len` / `is_empty` | Existing methods retained |
| SenLoom `bytes` / `is_exact` | Intentionally not ported: internal representation exposure is unnecessary for all observed consumers |
| SenLoom `matches_at(haystack, offset)` | Public checked-offset predicate; process scanner uses the same predicate |
| SenLoom `find_first` / overlapping deterministic `find_all` | Public methods with existing memchr anchor acceleration |
| SenLoom `find_unique` and `FindError` | Public typed `FindError`; zero/multiple hits fail, ambiguity count and first/second offsets are exact; error display includes the pattern per invariant 20 |
| SenLoom `Display<Pattern>` | Ported so unique-resolution errors identify the pattern |
| SenLoom longest exact-run anchor | Intentionally retain memdiver's first exact-byte anchor, the phase's required anchor-byte/memchr strategy; property tests compare against naive matching |
| SenLoom parse error enum/positions | Folded into existing `memdiver_core::Error::InvalidPattern`; bounded error previews retained, no second public parse-error hierarchy |
| Grimoire hex + `??` grammar | Covered by the same parser; compact/nibble extensions are additive |
| Grimoire `matches` | `matches_at(haystack, 0)` plus checked offsets |
| Grimoire strict zero/many unique policy | `Pattern::find_unique`; never falls back to the first hit |
| Grimoire `scan`, `ScanMatch`, `resolve_unique`, expected-RVA evidence | P3 scope, deliberately not implemented in P1 |
| Grimoire real-client ignored test | P3 live-evidence scope; no stock client is supplied and no new ignored test is added |

Tests ported/adapted: grammar equivalence and malformed inputs; nibble wildcards; overlapping and wildcard-only hits; short haystacks; unique missing/unique/ambiguous results; exact constructors; 200 deterministic generated cases comparing optimized and naive scanners. Added: offset overflow/bounds, error pattern naming, and a 16 MiB haystack with a 1 MiB mostly wildcard pattern that requires the linear anchored path rather than quadratic candidate matching.
