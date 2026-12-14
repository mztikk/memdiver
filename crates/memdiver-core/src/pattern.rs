//! Byte-pattern parsing and scanning options.

use std::fmt;

use memchr::{memchr, memchr_iter};
use wide::u8x64;

use crate::{Error, Result, SIMD_ENABLED};

const SIMD_LANES: usize = u8x64::LANES as usize;

const MAX_PATTERN_LEN: usize = 1024 * 1024;

/// A byte pattern with wildcard support, in IDA-style notation.
///
/// Whitespace between bytes is optional. Each byte is exactly two hexadecimal
/// nibbles, except that a lone `?` is accepted as a full wildcard:
///
/// ```text
/// 48 8B 05 ?? ?? ?? ??   exact bytes with full wildcards
/// 488B05????????        the same bytes without whitespace
/// 4? 8? 0?              high nibble fixed, low nibble wildcard
/// ?F 8B                 high nibble wildcard, low nibble fixed
/// ```
///
/// Slice searches return byte offsets, report overlapping matches in ascending
/// order, and share the same matcher used by process-memory scans. On SSE2
/// and AArch64 NEON targets, the scanner filters blocks of possible starts
/// with SIMD before checking each surviving match against the full pattern.
#[derive(Clone, Debug)]
pub struct Pattern {
    bytes: Vec<u8>,
    masks: Vec<u8>,
    probes: Option<Probes>,
    source: String,
}

#[derive(Clone, Copy, Debug)]
struct Probes {
    pair: (usize, usize),
    // MAX_PATTERN_LEN fits in u32. Keep Pattern and FindError compact.
    third: Option<u32>,
}

impl Pattern {
    /// Parses a textual pattern with optional whitespace between bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPattern`] for an empty pattern, an incomplete or
    /// non-hexadecimal byte, or a pattern longer than one mebibyte.
    pub fn parse(text: &str) -> Result<Self> {
        let mut bytes = Vec::new();
        let mut masks = Vec::new();
        let mut characters = text.char_indices().peekable();

        while let Some((position, character)) = characters.next() {
            if character.is_whitespace() {
                continue;
            }
            let (byte, mask) = if character == '?' {
                match characters.peek().copied() {
                    Some((_, '?')) => {
                        characters.next();
                        (0, 0)
                    }
                    Some((low_position, low)) if low.is_ascii_hexdigit() => {
                        characters.next();
                        let low = hex_nibble(low).ok_or_else(|| Error::InvalidPattern {
                            reason: format!("invalid low nibble at byte position {low_position}"),
                        })?;
                        (low, 0x0F)
                    }
                    _ => (0, 0),
                }
            } else if character.is_ascii_hexdigit() {
                let high = hex_nibble(character).ok_or_else(|| Error::InvalidPattern {
                    reason: format!("invalid high nibble at byte position {position}"),
                })?;
                let Some((low_position, low)) = characters.next() else {
                    return Err(Error::InvalidPattern {
                        reason: format!(
                            "lone hexadecimal nibble at byte position {position}; two nibbles are required"
                        ),
                    });
                };
                if low == '?' {
                    (high << 4, 0xF0)
                } else if let Some(low) = hex_nibble(low) {
                    ((high << 4) | low, 0xFF)
                } else if low.is_whitespace() {
                    return Err(Error::InvalidPattern {
                        reason: format!(
                            "lone hexadecimal nibble at byte position {position}; two nibbles are required"
                        ),
                    });
                } else {
                    return Err(invalid_pattern_character(text, low_position, low));
                }
            } else {
                return Err(invalid_pattern_character(text, position, character));
            };
            push_pattern_byte(&mut bytes, &mut masks, byte, mask)?;
        }

        if bytes.is_empty() {
            return Err(Error::InvalidPattern {
                reason: "pattern must contain at least one byte".to_owned(),
            });
        }
        Ok(Self {
            probes: select_probes(&bytes, &masks),
            bytes,
            masks,
            source: text.to_owned(),
        })
    }

    /// Builds a pattern that matches an exact byte sequence.
    ///
    /// # Panics
    ///
    /// Panics when `bytes` is empty or longer than one mebibyte. Use
    /// [`Pattern::try_exact`] when the length is not a caller-guaranteed
    /// invariant.
    #[must_use]
    pub fn exact(bytes: &[u8]) -> Self {
        Self::try_exact(bytes).expect("an exact pattern must contain 1..=1 MiB of bytes")
    }

    /// Builds a pattern that matches an exact byte sequence.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPattern`] when `bytes` is empty or longer than
    /// one mebibyte.
    pub fn try_exact(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::InvalidPattern {
                reason: "pattern must contain at least one byte".to_owned(),
            });
        }
        if bytes.len() > MAX_PATTERN_LEN {
            return Err(Error::InvalidPattern {
                reason: format!("pattern is longer than {MAX_PATTERN_LEN} bytes"),
            });
        }
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut source = String::with_capacity(bytes.len() * 3 - 1);
        for (index, byte) in bytes.iter().copied().enumerate() {
            if index != 0 {
                source.push(' ');
            }
            source.push(char::from(HEX[usize::from(byte >> 4)]));
            source.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
        let masks = vec![0xFF; bytes.len()];
        Ok(Self {
            probes: select_probes(bytes, &masks),
            bytes: bytes.to_vec(),
            masks,
            source,
        })
    }

    /// Returns the number of bytes in the pattern.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the pattern is empty.
    ///
    /// Parsed and exact patterns are never empty; this exists for completeness.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn is_all_wildcards(&self) -> bool {
        self.probes.is_none()
    }

    /// Tests whether the pattern matches at `offset` in `haystack`.
    ///
    /// Returns `false` when the offset or pattern end is outside the haystack,
    /// including when the end offset overflows `usize`.
    #[must_use]
    pub fn matches_at(&self, haystack: &[u8], offset: usize) -> bool {
        let Some(end) = offset.checked_add(self.bytes.len()) else {
            return false;
        };
        let Some(window) = haystack.get(offset..end) else {
            return false;
        };
        if self.is_all_wildcards() {
            return true;
        }
        self.bytes
            .iter()
            .zip(&self.masks)
            .zip(window)
            .all(|((expected, mask), actual)| actual & mask == expected & mask)
    }

    /// Finds the first match offset.
    #[must_use]
    pub fn find_first(&self, haystack: &[u8]) -> Option<usize> {
        let mut first = None;
        self.visit_matches(haystack, |offset| {
            first = Some(offset);
            false
        });
        first
    }

    /// Finds every overlapping match offset in ascending order.
    #[must_use]
    pub fn find_all(&self, haystack: &[u8]) -> Vec<usize> {
        let mut matches = Vec::new();
        self.visit_matches(haystack, |offset| {
            matches.push(offset);
            true
        });
        matches
    }

    /// Finds exactly one match.
    ///
    /// # Errors
    ///
    /// Returns [`FindError::NotFound`] when there is no match and
    /// [`FindError::Ambiguous`] when there is more than one. The ambiguity count
    /// is exact; this method never silently selects the first match.
    pub fn find_unique(&self, haystack: &[u8]) -> std::result::Result<usize, FindError> {
        let matches = self.find_all(haystack);
        match matches.as_slice() {
            [] => Err(FindError::NotFound {
                pattern: self.clone(),
            }),
            [offset] => Ok(*offset),
            many => Err(FindError::Ambiguous {
                pattern: self.clone(),
                count: many.len(),
                first: many[0],
                second: many[1],
            }),
        }
    }

    fn visit_matches(&self, haystack: &[u8], mut visit: impl FnMut(usize) -> bool) {
        self.visit_candidates(haystack, |start| {
            !self.matches_at(haystack, start) || visit(start)
        });
    }

    /// Visits possible starts in order until the callback returns false.
    /// Process scans check absolute alignment before verifying the full pattern.
    pub(crate) fn visit_candidates(&self, haystack: &[u8], mut visit: impl FnMut(usize) -> bool) {
        if self.is_empty() || haystack.len() < self.len() {
            return;
        }
        let count = haystack.len() - self.len() + 1;
        let Some(probes) = self.probes else {
            (0..count).all(visit);
            return;
        };

        let (a, b) = probes.pair;
        let tail = if SIMD_ENABLED && count >= SIMD_LANES && (a != b || self.masks[a] != 0xff) {
            let Some(tail) = self.visit_blocks(haystack, count, probes, &mut visit) else {
                return;
            };
            tail
        } else {
            0
        };

        // Also handles short inputs, lone exact bytes and non-SIMD targets.
        if self.masks[a] == 0xff {
            memchr_iter(self.bytes[a], &haystack[a + tail..a + count]).all(|i| visit(tail + i));
        } else {
            (tail..count).all(visit);
        }
    }

    /// Returns the first unprocessed start, or None when the scan is done.
    fn visit_blocks(
        &self,
        haystack: &[u8],
        count: usize,
        probes: Probes,
        visit: &mut impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        // Each shifted slice has one byte per legal start, including the last.
        let (a, b) = probes.pair;
        let primary = &haystack[a..a + count];
        let secondary = &haystack[b..b + count];
        // An absent exact byte is common in zero-filled pages. Skip the
        // empty prefix once, then filter candidates in parallel.
        let first = if self.masks[a] == 0xff {
            memchr(self.bytes[a], primary)?
        } else {
            0
        };
        let (left, remainder) = primary[first..].as_chunks::<SIMD_LANES>();
        let (right, _) = secondary[first..].as_chunks::<SIMD_LANES>();
        // Specialize once per slice. Surviving starts still require full verification.
        if self.masks[a] == 0xff && self.masks[b] == 0xff {
            let value_a = u8x64::splat(self.bytes[a]);
            let value_b = u8x64::splat(self.bytes[b]);
            filter_blocks(left, right, first, visit, |_, x, y| {
                x.simd_eq(value_a) & y.simd_eq(value_b)
            })?;
        } else {
            // Parsing already clears wildcard bits in the probe values.
            let probe = |i: usize| {
                let mask = u8x64::splat(self.masks[i]);
                let value = u8x64::splat(self.bytes[i]);
                move |x: u8x64| (x & mask).simd_eq(value)
            };
            let (check_a, check_b) = (probe(a), probe(b));
            if let Some(c) = probes.third {
                let c = c as usize;
                // All three shifted slices cover count - first starts, so
                // extra has exactly as many complete blocks as left and right.
                let (extra, _) = haystack[c + first..c + count].as_chunks::<SIMD_LANES>();
                let check_c = probe(c);
                filter_blocks(left, right, first, visit, |block, x, y| {
                    let pair = check_a(x) & check_b(y);
                    if pair.any() {
                        pair & check_c(u8x64::from_array(extra[block]))
                    } else {
                        pair
                    }
                })?;
            } else {
                filter_blocks(left, right, first, visit, |_, x, y| check_a(x) & check_b(y))?;
            }
        }
        Some(primary.len() - remainder.len())
    }
}

fn filter_blocks(
    left: &[[u8; SIMD_LANES]],
    right: &[[u8; SIMD_LANES]],
    first: usize,
    visit: &mut impl FnMut(usize) -> bool,
    compare: impl Fn(usize, u8x64, u8x64) -> u8x64,
) -> Option<()> {
    for (block, (&x, &y)) in left.iter().zip(right).enumerate() {
        let hits = compare(block, u8x64::from_array(x), u8x64::from_array(y));
        if !hits.any() {
            continue;
        }
        let base = first + block * SIMD_LANES;
        let mut bits = hits.to_bitmask();
        while bits != 0 {
            if !visit(base + bits.trailing_zeros() as usize) {
                return None;
            }
            bits &= bits - 1;
        }
    }
    Some(())
}

/// Prefer two distinct exact bytes, even with a trailing nibble. A conflicting
/// nibble still rejects runs of the first byte better than a repeated byte.
/// Compute once, even when scanning many separate chunks.
fn select_probes(bytes: &[u8], masks: &[u8]) -> Option<Probes> {
    let a = masks
        .iter()
        .position(|&m| m == 0xff)
        .or_else(|| masks.iter().position(|&m| m != 0))?;
    if masks[a] == 0xff
        && let Some(b) = (a + 1..bytes.len())
            .rev()
            .find(|&i| masks[i] == 0xff && bytes[i] != bytes[a])
    {
        return Some(Probes {
            pair: (a, b),
            third: None,
        });
    }
    let b = (0..bytes.len())
        .rev()
        .find(|&i| (bytes[i] ^ bytes[a]) & masks[i] & masks[a] != 0)
        .or_else(|| (a + 1..bytes.len()).rev().find(|&i| masks[i] == 0xff))
        .or_else(|| (0..bytes.len()).rev().find(|&i| i != a && masks[i] != 0))
        .unwrap_or(a);
    // Two nibbles constrain only eight bits. Use another constrained
    // position on surviving blocks if the pattern has no exact byte.
    let third = if masks[a] == 0xff {
        None
    } else {
        (a + 1..bytes.len())
            .find(|&i| i != b && masks[i] != 0)
            .map(|i| i as u32)
    };
    Some(Probes {
        pair: (a, b),
        third,
    })
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.masks == other.masks
    }
}

impl Eq for Pattern {}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

/// Failure to find a unique pattern match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindError {
    /// The pattern does not occur.
    NotFound {
        /// Pattern that produced no matches.
        pattern: Pattern,
    },
    /// The pattern occurs more than once.
    Ambiguous {
        /// Pattern that produced the matches.
        pattern: Pattern,
        /// Exact number of matches.
        count: usize,
        /// First match offset.
        first: usize,
        /// Second match offset.
        second: usize,
    },
}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { pattern } => write!(f, "pattern `{pattern}` did not match"),
            Self::Ambiguous {
                pattern,
                count,
                first,
                second,
            } => write!(
                f,
                "pattern `{pattern}` matched {count} times (first at 0x{first:x}, second at 0x{second:x})"
            ),
        }
    }
}

impl std::error::Error for FindError {}

fn push_pattern_byte(bytes: &mut Vec<u8>, masks: &mut Vec<u8>, byte: u8, mask: u8) -> Result<()> {
    if bytes.len() == MAX_PATTERN_LEN {
        return Err(Error::InvalidPattern {
            reason: format!("pattern is longer than {MAX_PATTERN_LEN} bytes"),
        });
    }
    bytes.push(byte);
    masks.push(mask);
    Ok(())
}

fn invalid_pattern_character(text: &str, position: usize, character: char) -> Error {
    Error::InvalidPattern {
        reason: format!(
            "invalid character {character:?} at byte position {position} near {:?}",
            token_preview(&text[position..])
        ),
    }
}

/// Shortens malformed input before it is embedded in an error message.
fn token_preview(token: &str) -> String {
    const MAX_CHARS: usize = 32;
    let mut chars = token.chars();
    let mut preview: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        preview.push_str("...");
    }
    preview
}

fn hex_nibble(character: char) -> Option<u8> {
    match character {
        '0'..='9' => Some(character as u8 - b'0'),
        'a'..='f' => Some(character as u8 - b'a' + 10),
        'A'..='F' => Some(character as u8 - b'A' + 10),
        _ => None,
    }
}

/// Options controlling a memory scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    alignment: usize,
    max_results: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            alignment: 1,
            max_results: 1024,
        }
    }
}

impl ScanOptions {
    /// Creates default scan options: byte alignment and at most 1024 hits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the required alignment of a match's address.
    ///
    /// A value of `0` is normalized to `1`. Alignment is applied to the
    /// absolute target address, not to the region offset.
    #[must_use]
    pub fn with_alignment(mut self, alignment: usize) -> Self {
        self.alignment = alignment.max(1);
        self
    }

    /// Sets the maximum number of hits (`0` means unlimited).
    ///
    /// Unlimited scans can allocate a large result vector; prefer a bound for
    /// broad scans. [`Process::find_pattern`](crate::Process::find_pattern)
    /// always stops at the first hit.
    #[must_use]
    pub fn with_max_results(mut self, max_results: usize) -> Self {
        self.max_results = max_results;
        self
    }

    /// Returns the required address alignment.
    #[must_use]
    pub fn alignment(&self) -> usize {
        self.alignment
    }

    /// Returns the maximum number of hits, or `0` for unlimited.
    #[must_use]
    pub fn max_results(&self) -> usize {
        self.max_results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_and_wildcard_bytes() {
        let pattern = Pattern::parse("48 8B 05 ?? 4? ?F A?").expect("valid pattern");
        assert_eq!(pattern.len(), 7);
        assert_eq!(pattern.probes.expect("exact probe").pair.0, 0);
        assert!(pattern.matches_at(&[0x48, 0x8B, 0x05, 0xAA, 0x4F, 0x3F, 0xA1], 0));
        assert!(pattern.matches_at(&[0x48, 0x8B, 0x05, 0x00, 0x4A, 0xFF, 0xAF], 0));
        assert!(!pattern.matches_at(&[0x48, 0x8B, 0x05, 0xAA, 0x5F, 0x3F, 0xA1], 0));
    }

    #[test]
    fn whitespace_is_optional() {
        let spaced = Pattern::parse("48 8B 05 ?? ??").expect("spaced");
        let compact = Pattern::parse("488B05????").expect("compact");
        assert_eq!(spaced, compact);
        assert_eq!(spaced.len(), 5);
        assert_eq!(compact.find_all(&[0x48, 0x8B, 0x05, 1, 2]), vec![0]);
    }

    #[test]
    fn detects_all_wildcard_patterns() {
        assert!(
            Pattern::parse("?? ? ??")
                .expect("all wildcards")
                .is_all_wildcards()
        );
        assert!(
            !Pattern::parse("A? ??")
                .expect("nibble mask")
                .is_all_wildcards()
        );
        assert!(!Pattern::parse("AA").expect("exact").is_all_wildcards());
    }

    #[test]
    fn lone_question_mark_is_a_full_wildcard() {
        let pattern = Pattern::parse("AA ? BB").expect("valid pattern");
        assert!(pattern.matches_at(&[0xAA, 0x42, 0xBB], 0));
    }

    #[test]
    fn rejects_empty_and_malformed_patterns() {
        for text in [
            "", "   ", "4", "GG", "123", "4 8", "48 8", "48 XY", "0x55", "?55",
        ] {
            let error = Pattern::parse(text).expect_err("must reject");
            assert!(
                matches!(error, Error::InvalidPattern { .. }),
                "{text:?}: {error:?}"
            );
        }
    }

    #[test]
    fn accepts_the_exact_pattern_limit() {
        let text = format!("{}AA", "AA ".repeat(MAX_PATTERN_LEN - 1));
        let pattern = Pattern::parse(&text).expect("exactly the limit must be accepted");
        assert_eq!(pattern.len(), MAX_PATTERN_LEN);
    }

    #[test]
    fn rejects_oversized_patterns() {
        let text = "AA ".repeat(MAX_PATTERN_LEN + 1);
        assert!(matches!(
            Pattern::parse(&text),
            Err(Error::InvalidPattern { .. })
        ));
        assert!(Pattern::try_exact(&vec![0; MAX_PATTERN_LEN + 1]).is_err());
    }

    #[test]
    fn malformed_giant_tokens_do_not_echo_the_whole_token() {
        let text = "Z".repeat(100_000);
        let error = Pattern::parse(&text).expect_err("giant token must be rejected");
        let message = error.to_string();
        assert!(
            message.len() < 200,
            "error message must stay short, got {} bytes",
            message.len()
        );
        assert!(message.contains("..."), "{message}");
    }

    #[test]
    fn exact_constructors_round_trip() {
        let pattern = Pattern::exact(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(pattern.to_string(), "DE AD BE EF");
        assert_eq!(pattern.find_first(&[0, 0xDE, 0xAD, 0xBE, 0xEF, 0]), Some(1));
        assert!(Pattern::try_exact(&[]).is_err());
    }

    #[test]
    fn matching_checks_offsets_and_overflow() {
        let pattern = Pattern::parse("AA BB").expect("pattern");
        assert!(pattern.matches_at(&[0, 0xAA, 0xBB], 1));
        assert!(!pattern.matches_at(&[0xAA, 0xBB], 1));
        assert!(!pattern.matches_at(&[0xAA, 0xBB], usize::MAX));
        assert_eq!(pattern.find_all(&[0xAA]), Vec::<usize>::new());
        assert_eq!(pattern.find_first(&[0xAA]), None);
    }

    #[test]
    fn finds_overlapping_matches() {
        let pattern = Pattern::parse("AA AA").expect("pattern");
        assert_eq!(pattern.find_all(&[0xAA, 0xAA, 0xAA, 0]), vec![0, 1]);
        assert_eq!(pattern.find_first(&[0xAA, 0xAA, 0xAA, 0]), Some(0));
    }

    #[test]
    fn wildcard_only_patterns_match_everywhere() {
        let pattern = Pattern::parse("??").expect("pattern");
        assert_eq!(pattern.find_all(&[1, 2, 3]), vec![0, 1, 2]);
        assert!(matches!(
            pattern.find_unique(&[1, 2]),
            Err(FindError::Ambiguous { count: 2, .. })
        ));
    }

    #[test]
    fn unique_search_reports_missing_and_exact_ambiguity() {
        let pattern = Pattern::parse("AA").expect("pattern");
        assert_eq!(
            pattern.find_unique(&[1, 2, 3]),
            Err(FindError::NotFound {
                pattern: pattern.clone()
            })
        );
        assert_eq!(pattern.find_unique(&[0xAA]), Ok(0));
        let error = pattern.find_unique(&[0xAA, 0, 0xAA, 0xAA]);
        assert!(matches!(
            error,
            Err(FindError::Ambiguous {
                count: 3,
                first: 0,
                second: 2,
                ..
            })
        ));
        let error = pattern.find_unique(&[1, 2]).expect_err("missing");
        assert!(error.to_string().contains("AA"), "{error}");
    }

    #[test]
    fn distinct_exact_probes_reject_false_hits_before_a_trailing_nibble() {
        let pattern = Pattern::parse("?A 48 8B ?? 1?").unwrap();
        assert_eq!(pattern.probes.map(|p| p.pair), Some((1, 2)));
        let mut data = [0x0a, 0x48, 0, 0, 0x1f].repeat(40);
        data[2] = 0x8b;
        data[4] = 0x2f; // Both probes pass but full verification must fail.
        data[67] = 0x8b;
        data[197] = 0x8b;
        assert_eq!(pattern.find_all(&data), [65, 195]);
        if SIMD_ENABLED {
            let mut candidates = Vec::new();
            pattern.visit_candidates(&data, |start| {
                candidates.push(start);
                start < 65
            });
            assert_eq!(candidates, [0, 65]);
        }
    }

    #[test]
    fn repeated_probes_prefer_conflicts_then_full_bytes() {
        for (text, pair) in [
            ("00 00 F?", (0, 2)),
            ("00 00 0?", (0, 1)),
            ("AA ?? AA", (0, 2)),
            ("?? BB ??", (1, 1)),
            ("?A ?? 2?", (0, 2)),
            ("?? 2? ??", (1, 1)),
        ] {
            let probes = Pattern::parse(text).unwrap().probes.unwrap();
            assert_eq!(probes.pair, pair, "{text}");
            assert_eq!(probes.third, None, "{text}");
        }
    }

    #[test]
    fn third_nibble_filters_candidates_but_still_verifies_other_bytes() {
        let pattern = Pattern::parse("?? 4? ?B ?? 5? ?? 1?").unwrap();
        let probes = pattern.probes.unwrap();
        assert_eq!(probes.pair, (1, 6));
        assert_eq!(probes.third, Some(2));

        let mut data = [0; 151];
        for start in [0, 20, 63, 100, 120, 144] {
            data[start..start + 7].copy_from_slice(&[0, 0x4f, 0xab, 0, 0x52, 0, 0x17]);
        }
        data[2] = 0; // Rejected by the third probe.
        data[24] = 0; // Rejected only by full verification.
        data[102] = 0; // Third probe in the second SIMD block.
        assert_eq!(pattern.find_all(&data), [63, 120, 144]);
        assert_eq!(pattern.find_first(&data), Some(63));
        if SIMD_ENABLED {
            let mut candidates = Vec::new();
            pattern.visit_candidates(&data, |start| {
                candidates.push(start);
                start < 120
            });
            assert_eq!(candidates, [20, 63, 120]);
        }
    }

    #[test]
    fn shifted_probes_cover_block_edges_and_tail() {
        let pattern = Pattern::parse("?? A? 12 ?? ?B").expect("pattern");
        let mut storage = [0; 160];
        let data = &mut storage[1..];
        // The first exact byte starts the search at offset 3. It fails the
        // second probe. Offset 10 passes both probes but fails the full check.
        data[5] = 0x12;
        data[12] = 0x12;
        data[14] = 0x2b;
        let last = data.len() - pattern.len();
        for start in [20, 66, 73, 130, 135, last] {
            data[start..start + 5].copy_from_slice(&[0, 0xaf, 0x12, 0, 0xcb]);
        }
        let expected = [20, 66, 73, 130, 135, last];
        assert_eq!(pattern.find_all(data), expected);
        assert_eq!(pattern.find_first(data), Some(20));
        assert!(matches!(
            pattern.find_unique(data),
            Err(FindError::Ambiguous {
                count: 6,
                first: 20,
                second: 66,
                ..
            })
        ));
        if SIMD_ENABLED {
            // The SIMD filter must reject offset 3 before scalar verification.
            let mut candidates = Vec::new();
            pattern.visit_candidates(data, |start| {
                candidates.push(start);
                candidates.len() < 2
            });
            assert_eq!(candidates, [10, 20]);
        }
    }

    #[test]
    fn dense_overlaps_stop_inside_a_block() {
        let data = [0xaa; 140];
        for pattern in [
            Pattern::exact(&[0xaa, 0xaa]),
            Pattern::parse("A? ?A").expect("nibbles"),
            Pattern::parse("A? ?A A?").expect("three nibbles"),
            Pattern::parse("?? ?A").expect("one nibble"),
        ] {
            assert_eq!(
                pattern.find_all(&data),
                (0..=data.len() - pattern.len()).collect::<Vec<_>>()
            );
            let mut visited = Vec::new();
            pattern.visit_matches(&data, |start| {
                visited.push(start);
                start < 65
            });
            assert_eq!(visited, (0..=65).collect::<Vec<_>>());
        }
    }

    #[test]
    fn matches_at_the_final_start_for_every_remainder() {
        for pattern in [
            Pattern::parse("?? A? ?? ?B").expect("nibbles"),
            Pattern::parse("?? A? 0? ?B").expect("three nibbles"),
            Pattern::parse("?? 12 ?? 34").expect("exact probes"),
        ] {
            for count in 1..=2 * SIMD_LANES + 1 {
                let mut data = vec![0; count + pattern.len() - 1];
                data[1] = pattern.bytes[1];
                data[count] = pattern.bytes[1];
                data[count + 2] = pattern.bytes[3];
                assert_eq!(pattern.find_all(&data), [count - 1], "{pattern}, {count}");
            }
        }
    }

    /// Compares the optimized scanner against a naive implementation over
    /// deterministic pseudo-random haystacks and patterns with and without anchors.
    #[test]
    fn optimized_scanner_agrees_with_naive_scanner() {
        let mut state = 0x1234_5678_u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };

        for _case in 0..200 {
            let haystack_length = (next() % 256) as usize;
            let haystack: Vec<u8> = (0..haystack_length)
                .map(|_| (next() as u8) & 0x33)
                .collect();
            let pattern_length = (next() % 8) as usize + 1;
            let mut bytes = Vec::with_capacity(pattern_length);
            let mut masks = Vec::with_capacity(pattern_length);
            for _ in 0..pattern_length {
                let (byte, mask) = match next() % 4 {
                    0 => (0, 0),
                    1 => (next() as u8 & 0x03, 0x0F),
                    2 => (next() as u8 & 0x30, 0xF0),
                    _ => (next() as u8 & 0x33, 0xFF),
                };
                bytes.push(byte);
                masks.push(mask);
            }
            let pattern = Pattern {
                probes: select_probes(&bytes, &masks),
                bytes,
                masks,
                source: "generated".to_owned(),
            };
            let naive: Vec<usize> = haystack
                .windows(pattern.len())
                .enumerate()
                .filter(|(_, window)| {
                    window
                        .iter()
                        .enumerate()
                        .all(|(i, actual)| (actual ^ pattern.bytes[i]) & pattern.masks[i] == 0)
                })
                .map(|(offset, _)| offset)
                .collect();
            assert_eq!(pattern.find_all(&haystack), naive);
            assert_eq!(pattern.find_first(&haystack), naive.first().copied());
        }
    }

    #[test]
    fn large_mostly_wildcard_search_uses_the_linear_anchor_path() {
        let text = format!("{}FF", "?? ".repeat(MAX_PATTERN_LEN - 1));
        let pattern = Pattern::parse(&text).expect("large pattern");
        let haystack = vec![0; 16 * 1024 * 1024];
        assert!(pattern.find_all(&haystack).is_empty());
    }

    #[test]
    fn options_are_chainable() {
        let options = ScanOptions::new().with_alignment(0).with_max_results(7);
        assert_eq!(options.alignment(), 1);
        assert_eq!(options.max_results(), 7);
        assert_eq!(ScanOptions::default().alignment(), 1);
    }
}
