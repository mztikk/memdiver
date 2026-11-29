# P3 signature resolution parity map

Sources: SenLoom `senloom-game/src/resolve.rs` and the signature types in `profile.rs`; Grimoire `grimoire-pattern/src/lib.rs`, `grimoire-core/src/anchors.rs` evidence header and `grimoire-core/src/testing.rs`; memdiver P1 `Pattern` and P2 `PeImage`.

| Source item | memdiver destination / disposition |
|---|---|
| SenLoom `SectionFilter::{Any,Executable,Data}` | Same public enum and `allows` behavior |
| SenLoom `ResolveSpec` six rules | `Resolve::{Match,MatchMinus,Rel32,AbsolutePointer,AddressOperand32,RipRelative32}` with the same operand semantics |
| SenLoom `scan_image` over captured sections | `scan_image(&PeImage,&Pattern,SectionFilter)` over exact file/loaded section bytes; no cross-section matches |
| SenLoom resolved section/index/offset evidence | `SignatureMatch` and `ResolvedSignature` retain section, offset, match RVA/file offset and final address |
| SenLoom checked relative, pointer and match-minus arithmetic | Checked u32 RVA/u64 address arithmetic plus instruction-length validation and 32-bit bounds. Relative targets are evaluated in PE RVA space; a hypothetical signed target outside `0..=u32::MAX` fails closed instead of retaining SenLoom's VA-space result. All operand/instruction offsets must fit inside the matched pattern. |
| SenLoom malformed/missing/ambiguous resolution failures | `SignatureError` variants with signature names and exact ambiguity count |
| SenLoom profile keys, required flags, signature kinds and game tables | Stay in SenLoom; the library resolves one generic `Signature` at a time |
| Grimoire anchor name + pattern + expected RVA | `Signature::{name,pattern,expected_rva}` |
| Grimoire unique AND expected-RVA policy | Always enforced when `expected_rva` is present; expected RVA is evidence, never a fallback |
| Grimoire missing/ambiguous/unexpected-RVA errors | Named `SignatureError` variants |
| Grimoire file offset and RVA match evidence | `SignatureMatch::{rva,file_offset,section,offset}` |
| Grimoire synthetic PE test support | Generic PE32/PE32+ signature fixtures are built inline in core tests rather than through Grimoire's game-specific `testing` builder; no WoW banner/resource/version data is ported. Shared test-support builders may be consolidated with P4's `testing` feature. |
| Grimoire `raw_bytes` skipping unavailable sections | Intentionally stricter: `scan_image` reports `SectionRead` for a complete unavailable section instead of silently omitting possible matches |
| Grimoire `AnchorKey`, `Anchor`, `CodePatch`, anchor tables | Stay in Grimoire |
| Live-process requirement | `Process::resolve_signature_in_module[_of]` copies a loaded PE module and resolves against its live base |

Tests: SenLoom Match/MatchMinus/Rel32/AbsolutePointer/AddressOperand32/RipRelative32, signed displacement and underflow cases; section filters, missing, ambiguous and malformed cases; Grimoire exact unique/RVA evidence policy and no cross-section matching. Add file-vs-loaded parity, PE32+ pointers, invalid instruction/operand bounds, null/overflow cases, and a real Windows fixture test comparing offline file evidence with live process resolution. Real stock-client anchors remain consumer data and require owner-supplied live validation.
