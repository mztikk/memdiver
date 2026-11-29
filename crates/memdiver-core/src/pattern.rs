//! Byte-pattern parsing and scanning options.

use std::fmt;

use memchr::memchr_iter;

use crate::{Error, Result};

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
/// order, and share the same matcher used by process-memory scans.
#[derive(Clone, Debug)]
pub struct Pattern {
    bytes: Vec<u8>,
    masks: Vec<u8>,
    anchor: Option<(usize, u8)>,
    source: String,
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
        let mut anchor = None;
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
            push_pattern_byte(&mut bytes, &mut masks, &mut anchor, byte, mask)?;
        }

        if bytes.is_empty() {
            return Err(Error::InvalidPattern {
                reason: "pattern must contain at least one byte".to_owned(),
            });
        }
        Ok(Self {
            bytes,
            masks,
            anchor,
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
        Ok(Self {
            bytes: bytes.to_vec(),
            masks: vec![0xFF; bytes.len()],
            anchor: Some((0, bytes[0])),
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

    pub(crate) fn anchor(&self) -> Option<(usize, u8)> {
        self.anchor
    }

    /// Returns `true` when every byte is a full wildcard.
    pub(crate) fn is_all_wildcards(&self) -> bool {
        self.masks.iter().all(|mask| *mask == 0)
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
        if self.bytes.is_empty() || haystack.len() < self.bytes.len() {
            return;
        }
        let last_start = haystack.len() - self.bytes.len();
        if self.is_all_wildcards() {
            for start in 0..=last_start {
                if !visit(start) {
                    break;
                }
            }
            return;
        }
        if let Some((anchor_index, needle)) = self.anchor {
            let anchor_end = last_start + anchor_index;
            for start in memchr_iter(needle, &haystack[anchor_index..=anchor_end]) {
                if self.matches_at(haystack, start) && !visit(start) {
                    break;
                }
            }
        } else {
            for start in 0..=last_start {
                if self.matches_at(haystack, start) && !visit(start) {
                    break;
                }
            }
        }
    }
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

fn push_pattern_byte(
    bytes: &mut Vec<u8>,
    masks: &mut Vec<u8>,
    anchor: &mut Option<(usize, u8)>,
    byte: u8,
    mask: u8,
) -> Result<()> {
    if bytes.len() == MAX_PATTERN_LEN {
        return Err(Error::InvalidPattern {
            reason: format!("pattern is longer than {MAX_PATTERN_LEN} bytes"),
        });
    }
    if anchor.is_none() && mask == 0xFF {
        *anchor = Some((bytes.len(), byte));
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
        assert_eq!(pattern.anchor(), Some((0, 0x48)));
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
            let haystack_length = (next() % 64) as usize;
            let haystack: Vec<u8> = (0..haystack_length).map(|_| (next() % 8) as u8).collect();
            let pattern_length = (next() % 8) as usize + 1;
            let mut bytes = Vec::with_capacity(pattern_length);
            let mut masks = Vec::with_capacity(pattern_length);
            let mut anchor = None;
            for index in 0..pattern_length {
                let (byte, mask) = match next() % 4 {
                    0 => (0, 0),
                    1 => ((next() % 8) as u8, 0x0F),
                    2 => ((next() % 8) as u8, 0xF0),
                    _ => ((next() % 8) as u8, 0xFF),
                };
                if mask == 0xFF && anchor.is_none() {
                    anchor = Some((index, byte));
                }
                bytes.push(byte);
                masks.push(mask);
            }
            let pattern = Pattern {
                bytes,
                masks,
                anchor,
                source: "generated".to_owned(),
            };
            let naive: Vec<usize> = if haystack.len() < pattern.len() {
                Vec::new()
            } else {
                (0..=haystack.len() - pattern.len())
                    .filter(|offset| pattern.matches_at(&haystack, *offset))
                    .collect()
            };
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
