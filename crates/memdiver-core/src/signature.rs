//! Generic PE signature scanning and address resolution.

use crate::profile::profile_scope;
use memdiver_image::{ImageLayout, PeError, PeImage};
use thiserror::Error;

use crate::{Address, Error, Module, Pattern, Process, Result};

/// Which sections a signature may match in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SectionFilter {
    /// Any file-backed section.
    Any,
    /// Only sections declaring `IMAGE_SCN_MEM_EXECUTE`.
    Executable,
    /// Only non-executable sections.
    Data,
}

impl SectionFilter {
    /// Returns `true` when a section with this executable flag is eligible.
    #[must_use]
    pub const fn allows(self, executable: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Executable => executable,
            Self::Data => !executable,
        }
    }
}

/// How to turn one pattern match into a usable address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Resolve {
    /// The matched address itself.
    Match,
    /// A function entry `distance` bytes before the match.
    MatchMinus {
        /// Bytes from the function entry to the match.
        distance: u64,
    },
    /// A 32-bit PC-relative displacement inside a matched instruction.
    Rel32 {
        /// Byte offset of the displacement relative to the match.
        operand_offset: usize,
        /// Byte offset of the next instruction relative to the match.
        next_instruction_offset: usize,
    },
    /// A pointer-sized absolute address stored at an offset in the match.
    AbsolutePointer {
        /// Byte offset of the pointer relative to the match.
        operand_offset: usize,
    },
    /// A 32-bit absolute address operand.
    AddressOperand32 {
        /// Byte offset of the operand relative to the match.
        operand_offset: usize,
    },
    /// A 32-bit RIP-relative displacement.
    RipRelative32 {
        /// Byte offset of the displacement relative to the match.
        operand_offset: usize,
        /// Total instruction length containing the displacement.
        instruction_length: usize,
    },
}

/// A named pattern and its resolution/evidence policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    name: String,
    pattern: Pattern,
    expected_rva: Option<u32>,
    sections: SectionFilter,
    resolve: Resolve,
}

impl Signature {
    /// Creates a signature with `Match`, `Any`, and no expected RVA.
    #[must_use]
    pub fn new(name: impl Into<String>, pattern: Pattern) -> Self {
        Self {
            name: name.into(),
            pattern,
            expected_rva: None,
            sections: SectionFilter::Any,
            resolve: Resolve::Match,
        }
    }

    /// Parses a pattern into a signature with `Match`, `Any`, and no expected RVA.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::InvalidPattern`] when the pattern is malformed.
    pub fn parse(
        name: impl Into<String>,
        pattern: &str,
    ) -> std::result::Result<Self, SignatureError> {
        let name = name.into();
        let pattern = Pattern::parse(pattern).map_err(|source| SignatureError::InvalidPattern {
            name: name.clone(),
            source: Box::new(source),
        })?;
        Ok(Self::new(name, pattern))
    }

    /// Requires the unique match to be at this RVA.
    #[must_use]
    pub const fn with_expected_rva(mut self, rva: u32) -> Self {
        self.expected_rva = Some(rva);
        self
    }

    /// Sets the section filter.
    #[must_use]
    pub const fn with_sections(mut self, sections: SectionFilter) -> Self {
        self.sections = sections;
        self
    }

    /// Sets the address-resolution rule.
    #[must_use]
    pub const fn with_resolve(mut self, resolve: Resolve) -> Self {
        self.resolve = resolve;
        self
    }

    /// Returns the stable signature name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the compiled pattern.
    #[must_use]
    pub fn pattern(&self) -> &Pattern {
        &self.pattern
    }

    /// Returns the expected match RVA used as mandatory evidence, if present.
    #[must_use]
    pub const fn expected_rva(&self) -> Option<u32> {
        self.expected_rva
    }

    /// Returns the section filter.
    #[must_use]
    pub const fn sections(&self) -> SectionFilter {
        self.sections
    }

    /// Returns the resolution rule.
    #[must_use]
    pub const fn resolve_rule(&self) -> Resolve {
        self.resolve
    }

    /// Finds exactly one match and applies this signature's resolution rule.
    ///
    /// The result's live address is relative to the image's preferred base.
    /// Use [`Signature::resolve_at_base`] for an alternate live base.
    ///
    /// # Errors
    ///
    /// Fails closed for malformed/missing matches, ambiguity, expected-RVA
    /// disagreement, unreadable operands, null targets, and overflow.
    pub fn resolve(
        &self,
        image: &PeImage<'_>,
    ) -> std::result::Result<ResolvedSignature, SignatureError> {
        let base = Address::new(image.image_base());
        self.resolve_at_base(image, base)
    }

    /// Finds exactly one match and resolves it against `base`.
    ///
    /// # Errors
    ///
    /// Same failures as [`Signature::resolve`].
    pub fn resolve_at_base(
        &self,
        image: &PeImage<'_>,
        base: Address,
    ) -> std::result::Result<ResolvedSignature, SignatureError> {
        let matches = scan_image(image, &self.pattern, self.sections)?;
        match matches.as_slice() {
            [] => Err(SignatureError::Missing {
                name: self.name.clone(),
            }),
            [matched] => {
                if let Some(expected) = self.expected_rva
                    && expected != matched.rva
                {
                    return Err(SignatureError::UnexpectedRva {
                        name: self.name.clone(),
                        expected,
                        found: matched.rva,
                    });
                }
                let (address, resolved_rva) = self.resolve_match(image, matched, base)?;
                if address.is_null() {
                    return Err(self.invalid("resolved to a null address"));
                }
                Ok(ResolvedSignature {
                    address,
                    resolved_rva,
                    matched: *matched,
                })
            }
            many => Err(SignatureError::Ambiguous {
                name: self.name.clone(),
                count: many.len(),
            }),
        }
    }

    fn resolve_match(
        &self,
        image: &PeImage<'_>,
        matched: &SignatureMatch,
        base: Address,
    ) -> std::result::Result<(Address, Option<u32>), SignatureError> {
        match self.resolve {
            Resolve::Match => Ok((
                rva_address(base, matched.rva, image.is_64_bit(), &self.name)?,
                Some(matched.rva),
            )),
            Resolve::MatchMinus { distance } => {
                let distance = u32::try_from(distance)
                    .map_err(|_| self.invalid("match distance exceeds 32 bits"))?;
                let rva = matched.rva.checked_sub(distance).ok_or_else(|| {
                    self.invalid("match is closer to the image start than its entry distance")
                })?;
                Ok((
                    rva_address(base, rva, image.is_64_bit(), &self.name)?,
                    Some(rva),
                ))
            }
            Resolve::Rel32 {
                operand_offset,
                next_instruction_offset,
            } => {
                self.validate_relative(operand_offset, next_instruction_offset)?;
                let target = relative_target(
                    image,
                    &self.name,
                    matched.rva,
                    operand_offset,
                    next_instruction_offset,
                )?;
                Ok((
                    rva_address(base, target, image.is_64_bit(), &self.name)?,
                    Some(target),
                ))
            }
            Resolve::AbsolutePointer { operand_offset } => {
                let operand = operand_address(matched.rva, operand_offset, &self.name)?;
                let width = if image.is_64_bit() { 8 } else { 4 };
                self.validate_operand(operand_offset, width)?;
                let bytes = self.read(image, operand, width)?;
                let value = if width == 8 {
                    u64::from_le_bytes(
                        bytes
                            .try_into()
                            .map_err(|_| self.invalid("truncated pointer operand"))?,
                    )
                } else {
                    u64::from(u32::from_le_bytes(
                        bytes
                            .try_into()
                            .map_err(|_| self.invalid("truncated pointer operand"))?,
                    ))
                };
                if value == 0 {
                    return Err(self.invalid("absolute pointer operand is null"));
                }
                Ok((Address::new(value), None))
            }
            Resolve::AddressOperand32 { operand_offset } => {
                self.validate_operand(operand_offset, 4)?;
                let operand = operand_address(matched.rva, operand_offset, &self.name)?;
                let bytes = self.read(image, operand, 4)?;
                let value = u32::from_le_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| self.invalid("truncated address operand"))?,
                );
                if value == 0 {
                    return Err(self.invalid("address operand is null"));
                }
                let address = Address::new(u64::from(value));
                let end = base
                    .checked_add(u64::from(image.size_of_image()))
                    .ok_or_else(|| self.invalid("image end overflows"))?;
                if address < base || address >= end {
                    return Err(self.invalid("address operand points outside the image"));
                }
                Ok((address, None))
            }
            Resolve::RipRelative32 {
                operand_offset,
                instruction_length,
            } => {
                self.validate_relative(operand_offset, instruction_length)?;
                let target = relative_target(
                    image,
                    &self.name,
                    matched.rva,
                    operand_offset,
                    instruction_length,
                )?;
                Ok((
                    rva_address(base, target, image.is_64_bit(), &self.name)?,
                    Some(target),
                ))
            }
        }
    }

    fn validate_relative(
        &self,
        operand_offset: usize,
        next_instruction_offset: usize,
    ) -> std::result::Result<(), SignatureError> {
        let operand_end = operand_offset
            .checked_add(4)
            .ok_or_else(|| self.invalid("operand offset overflows"))?;
        if next_instruction_offset < operand_end {
            return Err(self.invalid("next instruction does not cover the 32-bit operand"));
        }
        if next_instruction_offset > self.pattern.len() {
            return Err(self.invalid("instruction extends beyond the matched pattern"));
        }
        Ok(())
    }

    fn validate_operand(
        &self,
        operand_offset: usize,
        width: usize,
    ) -> std::result::Result<(), SignatureError> {
        let end = operand_offset
            .checked_add(width)
            .ok_or_else(|| self.invalid("operand offset overflows"))?;
        if end > self.pattern.len() {
            return Err(self.invalid("operand extends beyond the matched pattern"));
        }
        Ok(())
    }

    fn read<'a>(
        &self,
        image: &'a PeImage<'a>,
        rva: u32,
        length: usize,
    ) -> std::result::Result<&'a [u8], SignatureError> {
        image
            .read_rva(rva, length)
            .map_err(|source| SignatureError::ResolutionRead {
                name: self.name.clone(),
                rva,
                length,
                source,
            })
    }

    fn invalid(&self, reason: impl Into<String>) -> SignatureError {
        SignatureError::InvalidResolution {
            name: self.name.clone(),
            reason: reason.into(),
        }
    }
}

/// One section-local pattern match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureMatch {
    /// RVA of the first matched byte.
    pub rva: u32,
    /// Offset in the borrowed file or loaded-image bytes.
    pub file_offset: usize,
    /// Zero-based section table index containing the match.
    pub section: usize,
    /// Offset from the start of the containing section.
    pub offset: usize,
}

/// A resolved signature with its match evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSignature {
    /// Resolved target address.
    pub address: Address,
    /// Resolved RVA for image-relative rules, `None` for absolute operands.
    pub resolved_rva: Option<u32>,
    /// Evidence of the unique pattern match.
    pub matched: SignatureMatch,
}

/// Failure while parsing or resolving a signature.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// The pattern text is malformed.
    #[error("signature {name:?} has an invalid pattern: {source}")]
    InvalidPattern {
        /// Signature name.
        name: String,
        /// Pattern parser failure.
        #[source]
        source: Box<Error>,
    },
    /// The signature does not occur.
    #[error("signature {name:?} did not match")]
    Missing {
        /// Signature name.
        name: String,
    },
    /// The signature occurs more than once.
    #[error("signature {name:?} matched {count} times")]
    Ambiguous {
        /// Signature name.
        name: String,
        /// Exact number of matches.
        count: usize,
    },
    /// The unique match is not at the recorded evidence RVA.
    #[error("signature {name:?} matched at RVA {found:#x}; evidence says {expected:#x}")]
    UnexpectedRva {
        /// Signature name.
        name: String,
        /// Expected match RVA.
        expected: u32,
        /// Found match RVA.
        found: u32,
    },
    /// A complete section could not be read for scanning.
    #[error("section {section} cannot be read for signature scanning: {source}")]
    SectionRead {
        /// Section table index.
        section: usize,
        /// Parser bounds failure.
        #[source]
        source: PeError,
    },
    /// A resolution operand could not be read.
    #[error("signature {name:?} cannot read {length} bytes at RVA {rva:#x}: {source}")]
    ResolutionRead {
        /// Signature name.
        name: String,
        /// Operand RVA.
        rva: u32,
        /// Operand length.
        length: usize,
        /// Parser bounds failure.
        #[source]
        source: PeError,
    },
    /// A match or resolution rule is inconsistent or overflows.
    #[error("signature {name:?} cannot resolve: {reason}")]
    InvalidResolution {
        /// Signature name.
        name: String,
        /// Description of the inconsistency.
        reason: String,
    },
}

fn operand_address(
    match_rva: u32,
    operand_offset: usize,
    name: &str,
) -> std::result::Result<u32, SignatureError> {
    let offset = u32::try_from(operand_offset).map_err(|_| SignatureError::InvalidResolution {
        name: name.to_owned(),
        reason: "operand offset exceeds 32 bits".to_owned(),
    })?;
    match_rva
        .checked_add(offset)
        .ok_or_else(|| SignatureError::InvalidResolution {
            name: name.to_owned(),
            reason: "operand RVA overflow".to_owned(),
        })
}

fn relative_target(
    image: &PeImage<'_>,
    name: &str,
    match_rva: u32,
    operand_offset: usize,
    next_instruction_offset: usize,
) -> std::result::Result<u32, SignatureError> {
    let invalid = |reason: &str| SignatureError::InvalidResolution {
        name: name.to_owned(),
        reason: reason.to_owned(),
    };
    let operand = operand_address(match_rva, operand_offset, name)?;
    let next_offset = u32::try_from(next_instruction_offset)
        .map_err(|_| invalid("next instruction offset exceeds 32 bits"))?;
    let next_rva = match_rva
        .checked_add(next_offset)
        .ok_or_else(|| invalid("next-instruction RVA overflow"))?;
    let bytes = image
        .read_rva(operand, 4)
        .map_err(|source| SignatureError::ResolutionRead {
            name: name.to_owned(),
            rva: operand,
            length: 4,
            source,
        })?;
    let displacement = i32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("truncated relative displacement"))?,
    );
    let target = i128::from(next_rva) + i128::from(displacement);
    u32::try_from(target).map_err(|_| invalid("relative target is outside the image RVA space"))
}

fn rva_address(
    base: Address,
    rva: u32,
    is_64_bit: bool,
    name: &str,
) -> std::result::Result<Address, SignatureError> {
    let address =
        base.checked_add(u64::from(rva))
            .ok_or_else(|| SignatureError::InvalidResolution {
                name: name.to_owned(),
                reason: "resolved address overflow".to_owned(),
            })?;
    if !is_64_bit && address.get() > u64::from(u32::MAX) {
        return Err(SignatureError::InvalidResolution {
            name: name.to_owned(),
            reason: "resolved address exceeds the 32-bit address space".to_owned(),
        });
    }
    Ok(address)
}

/// Finds every section-local match of `pattern`, in RVA order across sections.
///
/// Matches never span section boundaries. Each entry includes the backing-byte
/// offset, which is a file offset for [`ImageLayout::File`] and an RVA-based
/// loaded-image offset for [`ImageLayout::Loaded`].
///
/// # Errors
///
/// Returns [`SignatureError::SectionRead`] when a complete eligible section is
/// unavailable in the borrowed bytes, or overflow details for a match.
pub fn scan_image(
    image: &PeImage<'_>,
    pattern: &Pattern,
    sections: SectionFilter,
) -> std::result::Result<Vec<SignatureMatch>, SignatureError> {
    profile_scope!("scan_image");
    let mut matches = Vec::new();
    for (index, section) in image.sections().iter().enumerate() {
        if !sections.allows(section.is_executable()) {
            continue;
        }
        let length = match image.layout() {
            ImageLayout::File => section.size_of_raw_data,
            ImageLayout::Loaded => section.virtual_span(),
        };
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        if length == 0 {
            continue;
        }
        let bytes = image
            .read_rva(section.virtual_address, length)
            .map_err(|source| SignatureError::SectionRead {
                section: index,
                source,
            })?;
        for offset in pattern.find_all(bytes) {
            let rva = section
                .virtual_address
                .checked_add(u32::try_from(offset).map_err(|_| {
                    SignatureError::InvalidResolution {
                        name: pattern.to_string(),
                        reason: "section offset exceeds 32 bits".to_owned(),
                    }
                })?)
                .ok_or_else(|| SignatureError::InvalidResolution {
                    name: pattern.to_string(),
                    reason: "match RVA overflow".to_owned(),
                })?;
            let file_offset =
                image
                    .rva_to_offset(rva)
                    .ok_or_else(|| SignatureError::InvalidResolution {
                        name: pattern.to_string(),
                        reason: "match is not backed by the borrowed bytes".to_owned(),
                    })?;
            matches.push(SignatureMatch {
                rva,
                file_offset,
                section: index,
                offset,
            });
        }
    }
    matches.sort_by_key(|matched| matched.rva);
    Ok(matches)
}

/// An owned copy of one loaded PE image and its live base at capture time.
///
/// Created by [`Process::signature_snapshot_of`]. The header and sections
/// are read separately, so capture is not atomic. Resolutions use only the
/// saved bytes, even after process exit. Capture again after changes and
/// verify liveness before using a resolved address in the target.
pub struct SignatureSnapshot {
    pid: u32,
    module: String,
    base: Address,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for SignatureSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureSnapshot")
            .field("pid", &self.pid)
            .field("module", &self.module)
            .field("base", &self.base)
            .field("size", &self.bytes.len())
            .finish()
    }
}

impl SignatureSnapshot {
    /// Resolves one signature using the captured bytes and load address.
    /// Each call borrows the image and parses its headers locally.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signature`] with the original PID, module and signature
    /// name for invalid image data, missing or ambiguous matches, mismatched
    /// RVA evidence or invalid operands.
    pub fn resolve(&self, signature: &Signature) -> Result<ResolvedSignature> {
        resolve_copy(&self.bytes, self.pid, &self.module, self.base, signature)
    }
}

fn resolve_copy(
    bytes: &[u8],
    pid: u32,
    module: &str,
    base: Address,
    signature: &Signature,
) -> Result<ResolvedSignature> {
    let failure = |source| Error::Signature {
        pid,
        module: module.to_owned(),
        name: signature.name().to_owned(),
        source,
    };
    let image = PeImage::parse_with_layout(bytes, ImageLayout::Loaded)
        .map_err(|error| failure(Box::new(error)))?;
    signature
        .resolve_at_base(&image, base)
        .map_err(|error| failure(Box::new(error)))
}

impl Process {
    /// Captures the uniquely named loaded PE module for repeated resolution.
    ///
    /// # Errors
    ///
    /// Returns a module lookup error for a missing or ambiguous name, or any
    /// error from [`Process::signature_snapshot_of`].
    pub fn signature_snapshot(&self, module: &str) -> Result<SignatureSnapshot> {
        self.signature_snapshot_of(&self.require_module(module)?)
    }

    /// Copies the loaded PE headers and sections through the pinned handle.
    /// The returned snapshot owns one `SizeOfImage` buffer. Each call makes
    /// a fresh copy. The process may change during capture.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SignatureSnapshot`] for invalid PE headers or ranges,
    /// [`Error::Allocation`] for allocation failure, or the original read error.
    pub fn signature_snapshot_of(&self, module: &Module) -> Result<SignatureSnapshot> {
        profile_scope!("Process::signature_snapshot_of");
        let bytes = self.copy_signature_image(module, None)?;
        Ok(SignatureSnapshot {
            pid: self.pid,
            module: module.name().to_owned(),
            base: module.base(),
            bytes,
        })
    }

    /// Resolves a signature in a loaded PE module named `module`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ModuleNotFound`], [`Error::AmbiguousModuleName`], the
    /// read/allocation error for copying the module, or [`Error::Signature`]
    /// for an invalid image or failed resolution.
    pub fn resolve_signature_in_module(
        &self,
        module: &str,
        signature: &Signature,
    ) -> Result<ResolvedSignature> {
        let module = self.require_module(module)?;
        self.resolve_signature_in_module_of(&module, signature)
    }

    /// Resolves a signature in a specific loaded PE module.
    ///
    /// The copied loaded-image bytes are read through the pinned process
    /// handle. Resolution uses the module's live base; when the signature has
    /// an expected RVA, it is mandatory evidence on every path.
    ///
    /// # Errors
    ///
    /// Returns the read/allocation error for copying the module, or
    /// [`Error::Signature`] when the headers are not PE, the image does not fit
    /// the live module, or resolution fails.
    pub fn resolve_signature_in_module_of(
        &self,
        module: &Module,
        signature: &Signature,
    ) -> Result<ResolvedSignature> {
        profile_scope!("Process::resolve_signature_in_module_of");
        let bytes = self.copy_signature_image(module, Some(signature.name()))?;
        resolve_copy(&bytes, self.pid, module.name(), module.base(), signature)
    }

    // Preserve the one-shot API's named signature errors. Capturing a
    // reusable image has no signature name yet.
    fn copy_signature_image(&self, module: &Module, name: Option<&str>) -> Result<Vec<u8>> {
        let failure = |source| match name {
            Some(name) => Error::Signature {
                pid: self.pid,
                module: module.name().to_owned(),
                name: name.to_owned(),
                source,
            },
            None => Error::SignatureSnapshot {
                pid: self.pid,
                module: module.name().to_owned(),
                source,
            },
        };
        let invalid = |reason: &str| match name {
            Some(name) => failure(Box::new(SignatureError::InvalidResolution {
                name: name.to_owned(),
                reason: reason.to_owned(),
            })),
            None => failure(reason.to_owned().into()),
        };
        let header_len = usize::try_from(module.size())
            .ok()
            .filter(|&size| size > 0)
            .ok_or_else(|| invalid("module does not fit this host"))?
            .min(64 * 1024);
        let header = self.read_bytes(module.base(), header_len)?;
        let parsed = PeImage::parse_with_layout(&header, ImageLayout::Loaded)
            .map_err(|error| failure(Box::new(error)))?;
        let image_len = usize::try_from(parsed.size_of_image())
            .map_err(|_| invalid("image size does not fit this host"))?;
        if image_len < header_len || u64::from(parsed.size_of_image()) > module.size() {
            return Err(invalid("declared image size does not fit the live module"));
        }

        let mut image = Vec::new();
        image
            .try_reserve_exact(image_len)
            .map_err(|source| Error::Allocation {
                len: image_len,
                source,
            })?;
        image.resize(image_len, 0);
        image[..header.len()].copy_from_slice(&header);
        for section in parsed.sections() {
            let length = usize::try_from(section.virtual_span()).unwrap_or(usize::MAX);
            if length == 0 {
                continue;
            }
            let start = usize::try_from(section.virtual_address)
                .map_err(|_| invalid("section RVA does not fit this host"))?;
            let end = start
                .checked_add(length)
                .ok_or_else(|| invalid("section range overflows"))?;
            let destination = image
                .get_mut(start..end)
                .ok_or_else(|| invalid("section extends beyond SizeOfImage"))?;
            let address = module
                .base()
                .checked_add(u64::from(section.virtual_address))
                .ok_or_else(|| invalid("section address overflow"))?;
            self.read(address, destination)?;
        }
        Ok(image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// PE32/PE32+ with unique `.text` and `.rdata` operand fixtures.
    fn fixture(is_64: bool) -> Vec<u8> {
        let mut file = vec![0x90_u8; 0xC00];
        file[..2].copy_from_slice(b"MZ");
        put32(&mut file, 0x3C, 0x80);
        file[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut file, 0x84, if is_64 { 0x8664 } else { 0x014C });
        put16(&mut file, 0x86, 2);
        put16(&mut file, 0x94, if is_64 { 0xF0 } else { 0xE0 });
        let optional = 0x98;
        put16(&mut file, optional, if is_64 { 0x20B } else { 0x10B });
        put32(&mut file, optional + 16, 0x1000);
        if is_64 {
            put64(&mut file, optional + 24, 0x0000_0001_4000_0000);
        } else {
            put32(&mut file, optional + 28, 0x0040_0000);
        }
        put32(&mut file, optional + 32, 0x1000);
        put32(&mut file, optional + 36, 0x200);
        put32(&mut file, optional + 56, 0x3000);
        put32(&mut file, optional + 60, 0x400);
        let count_offset = if is_64 { 108 } else { 92 };
        put32(&mut file, optional + count_offset, 16);
        let table = optional + if is_64 { 0xF0 } else { 0xE0 };
        file[table..table + 8].copy_from_slice(b".text\0\0\0");
        put32(&mut file, table + 8, 0x400);
        put32(&mut file, table + 12, 0x1000);
        put32(&mut file, table + 16, 0x400);
        put32(&mut file, table + 20, 0x400);
        put32(&mut file, table + 36, 0x6000_0020);
        file[table + 40..table + 48].copy_from_slice(b".rdata\0\0");
        put32(&mut file, table + 48, 0x400);
        put32(&mut file, table + 52, 0x2000);
        put32(&mut file, table + 56, 0x400);
        put32(&mut file, table + 60, 0x800);
        put32(&mut file, table + 76, 0x4000_0040);

        let text = 0x400;
        file[text..text + 6].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10]);
        file[text + 0x10..text + 0x15].copy_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
        file[text + 0x30..text + 0x33].copy_from_slice(&[0x48, 0x8B, 0x05]);
        put32(&mut file, text + 0x33, 0x20);
        file[text + 0x40..text + 0x43].copy_from_slice(&[0x48, 0x8B, 0x05]);
        put32(&mut file, text + 0x43, 0xFFFF_FFF0_u32);
        file[text + 0x50..text + 0x53].copy_from_slice(&[0x48, 0x8B, 0x05]);
        put32(&mut file, text + 0x53, 0xFFFF_E000_u32);
        file[text + 0x200..text + 0x204].copy_from_slice(&[0xAA, 0xAA, 0xAA, 0x00]);
        if is_64 {
            put64(&mut file, text + 0x100, 0x0000_0001_4000_2044);
        } else {
            put32(&mut file, text + 0x100, 0x0040_2044);
        }
        put32(&mut file, 0x820, 0x0040_2000);
        file
    }

    fn loaded(file: &[u8]) -> Vec<u8> {
        let image = PeImage::parse(file).expect("file fixture");
        let mut loaded = vec![0; image.size_of_image() as usize];
        loaded[..0x400].copy_from_slice(&file[..0x400]);
        for section in image.sections() {
            let raw = section.pointer_to_raw_data as usize;
            let rva = section.virtual_address as usize;
            let size = section.size_of_raw_data as usize;
            loaded[rva..rva + size].copy_from_slice(&file[raw..raw + size]);
        }
        loaded
    }

    fn parse(data: &[u8], layout: ImageLayout) -> PeImage<'_> {
        PeImage::parse_with_layout(data, layout).expect("fixture image")
    }

    #[test]
    fn snapshot_preserves_base_evidence_and_error_context() {
        for is_64 in [false, true] {
            let snapshot = SignatureSnapshot {
                pid: 7,
                module: "test.exe".into(),
                base: Address::new(0x500000),
                bytes: loaded(&fixture(is_64)),
            };
            let first = Signature::parse("first", "55 8B EC 83 EC 10")
                .unwrap()
                .with_expected_rva(0x1000);
            let second = Signature::parse("second", "E8 10 00 00 00")
                .unwrap()
                .with_resolve(Resolve::Rel32 {
                    operand_offset: 1,
                    next_instruction_offset: 5,
                });
            assert_eq!(
                snapshot.resolve(&first).unwrap().address,
                Address::new(0x501000)
            );
            let bad = first.clone().with_expected_rva(0x1001);
            assert!(matches!(
                snapshot.resolve(&bad),
                Err(Error::Signature { pid: 7, module, name, source })
                    if module == "test.exe" && name == "first"
                    && matches!(source.downcast_ref::<SignatureError>(),
                        Some(SignatureError::UnexpectedRva { found: 0x1000, expected: 0x1001, .. }))
            ));
            assert_eq!(
                snapshot.resolve(&second).unwrap().address,
                Address::new(0x501025)
            );
        }
    }

    #[cfg(feature = "testing")]
    #[test]
    fn captures_are_independent_and_reject_invalid_sections() {
        let process = Process::open_readonly(std::process::id()).unwrap();
        let mut image = loaded(&fixture(true));
        let module = crate::testing::module_for_bytes(&image);
        let sig = Signature::parse("sample", "55 8B EC 83 EC 10").unwrap();
        let snapshot = process.signature_snapshot_of(&module).unwrap();
        let expected = process
            .resolve_signature_in_module_of(&module, &sig)
            .unwrap();
        image[0x1000] = 0;
        assert_eq!(snapshot.resolve(&sig).unwrap(), expected);
        let fresh = process.signature_snapshot_of(&module).unwrap();
        assert!(
            matches!(fresh.resolve(&sig), Err(Error::Signature { source, .. })
            if matches!(source.downcast_ref::<SignatureError>(), Some(SignatureError::Missing { .. })))
        );
        put32(&mut image, 0x98 + 0xf0 + 12, 0x3000);
        assert!(matches!(
            process.signature_snapshot_of(&module),
            Err(Error::SignatureSnapshot { .. })
        ));
        assert!(
            matches!(process.resolve_signature_in_module_of(&module, &sig),
            Err(Error::Signature { name, source, .. }) if name == "sample" &&
                matches!(source.downcast_ref::<SignatureError>(), Some(SignatureError::InvalidResolution { .. })))
        );
    }

    #[test]
    fn section_filters_select_only_eligible_sections() {
        for is_64 in [false, true] {
            let file = fixture(is_64);
            let image = parse(&file, ImageLayout::File);
            let text = scan_image(
                &image,
                &Pattern::exact(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10]),
                SectionFilter::Executable,
            )
            .expect("text scan");
            assert_eq!(text.len(), 1);
            assert_eq!(text[0].section, 0);
            assert!(
                scan_image(
                    &image,
                    &Pattern::exact(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10]),
                    SectionFilter::Data
                )
                .expect("data scan")
                .is_empty()
            );
        }
    }

    #[test]
    fn file_and_loaded_scans_share_rva_evidence() {
        let file = fixture(false);
        let loaded = loaded(&file);
        let pattern = Pattern::exact(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10]);
        let file_image = parse(&file, ImageLayout::File);
        let loaded_image = parse(&loaded, ImageLayout::Loaded);
        let file_match = scan_image(&file_image, &pattern, SectionFilter::Any)
            .expect("file scan")
            .pop()
            .expect("file match");
        let loaded_match = scan_image(&loaded_image, &pattern, SectionFilter::Any)
            .expect("loaded scan")
            .pop()
            .expect("loaded match");
        assert_eq!(file_match.rva, 0x1000);
        assert_eq!(loaded_match.rva, 0x1000);
        assert_eq!(file_match.file_offset, 0x400);
        assert_eq!(loaded_match.file_offset, 0x1000);
    }

    #[test]
    fn matches_do_not_cross_sections() {
        let mut file = fixture(false);
        file[0x7FE..0x802].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let image = parse(&file, ImageLayout::File);
        let pattern = Pattern::exact(&[0x01, 0x02, 0x03, 0x04]);
        assert!(
            scan_image(&image, &pattern, SectionFilter::Any)
                .expect("scan")
                .is_empty()
        );
    }

    #[test]
    fn resolves_match_match_minus_relative_and_absolute_pointer() {
        for is_64 in [false, true] {
            let file = fixture(is_64);
            let image = parse(&file, ImageLayout::File);
            let base = if is_64 {
                Address::new(0x0000_0001_4000_0000)
            } else {
                Address::new(0x0040_0000)
            };

            let matched = Signature::parse("prologue", "55 8B EC 83 EC 10")
                .expect("pattern")
                .with_sections(SectionFilter::Executable)
                .resolve_at_base(&image, base)
                .expect("match");
            assert_eq!(matched.address, base.checked_add(0x1000).expect("address"));
            assert_eq!(matched.resolved_rva, Some(0x1000));
            assert_eq!(matched.matched.file_offset, 0x400);

            let entry = Signature::parse("entry", "E8 ?? ?? ?? ??")
                .expect("pattern")
                .with_sections(SectionFilter::Executable)
                .with_resolve(Resolve::MatchMinus { distance: 0x10 })
                .resolve_at_base(&image, base)
                .expect("match minus");
            assert_eq!(entry.address, base.checked_add(0x1000).expect("address"));

            let relative = Signature::parse("call", "E8 ?? ?? ?? ??")
                .expect("pattern")
                .with_sections(SectionFilter::Executable)
                .with_resolve(Resolve::Rel32 {
                    operand_offset: 1,
                    next_instruction_offset: 5,
                })
                .resolve_at_base(&image, base)
                .expect("rel32");
            assert_eq!(relative.address, base.checked_add(0x1025).expect("address"));
            assert_eq!(relative.resolved_rva, Some(0x1025));

            let pointer_bytes = if is_64 {
                0x0000_0001_4000_2044_u64.to_le_bytes().to_vec()
            } else {
                0x0040_2044_u32.to_le_bytes().to_vec()
            };
            let pattern_text = pointer_bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let pointer = Signature::parse("pointer", &pattern_text)
                .expect("pattern")
                .with_sections(SectionFilter::Executable)
                .with_resolve(Resolve::AbsolutePointer { operand_offset: 0 })
                .resolve_at_base(&image, base)
                .expect("pointer");
            assert_eq!(
                pointer.address,
                Address::new(if is_64 {
                    0x0000_0001_4000_2044
                } else {
                    0x0040_2044
                })
            );
        }
    }

    #[test]
    fn resolves_address_operands_and_rip_relative_targets() {
        let file = fixture(false);
        let image = parse(&file, ImageLayout::File);
        let base = Address::new(0x0040_0000);
        let operand = Signature::parse("global", "00 20 40 00")
            .expect("pattern")
            .with_sections(SectionFilter::Data)
            .with_resolve(Resolve::AddressOperand32 { operand_offset: 0 })
            .resolve_at_base(&image, base)
            .expect("address operand");
        assert_eq!(operand.address, Address::new(0x0040_2000));
        assert_eq!(operand.resolved_rva, None);

        let file = fixture(true);
        let image = parse(&file, ImageLayout::File);
        let base = Address::new(0x0000_0001_4000_0000);
        let positive = Signature::parse("rip-positive", "48 8B 05 20 00 00 00")
            .expect("pattern")
            .with_resolve(Resolve::RipRelative32 {
                operand_offset: 3,
                instruction_length: 7,
            })
            .resolve_at_base(&image, base)
            .expect("positive rip");
        assert_eq!(positive.address, base.checked_add(0x1057).expect("address"));

        let negative = Signature::parse("rip-negative", "48 8B 05 F0 FF FF FF")
            .expect("pattern")
            .with_resolve(Resolve::RipRelative32 {
                operand_offset: 3,
                instruction_length: 7,
            })
            .resolve_at_base(&image, base)
            .expect("negative rip");
        assert_eq!(negative.address, base.checked_add(0x1037).expect("address"));
    }

    #[test]
    fn expected_rva_is_mandatory_evidence() {
        let file = fixture(false);
        let image = parse(&file, ImageLayout::File);
        let signature = Signature::parse("prologue", "55 8B EC 83 EC 10")
            .expect("pattern")
            .with_expected_rva(0x1001);
        assert!(matches!(
            signature.resolve(&image),
            Err(SignatureError::UnexpectedRva {
                expected: 0x1001,
                found: 0x1000,
                ..
            })
        ));
        assert!(
            Signature::parse("prologue", "55 8B EC 83 EC 10")
                .expect("pattern")
                .with_expected_rva(0x1000)
                .resolve(&image)
                .is_ok()
        );
    }

    #[test]
    fn missing_ambiguous_and_malformed_signatures_fail_closed() {
        let file = fixture(false);
        let image = parse(&file, ImageLayout::File);
        assert!(matches!(
            Signature::parse("missing", "DE AD").expect("pattern").resolve(&image),
            Err(SignatureError::Missing { name }) if name == "missing"
        ));
        assert!(matches!(
            Signature::parse("ambiguous", "AA")
                .expect("pattern")
                .resolve(&image),
            Err(SignatureError::Ambiguous { count: 3, .. })
        ));
        let error = Signature::parse("bad", "not a pattern").expect_err("malformed");
        assert!(matches!(error, SignatureError::InvalidPattern { name, .. } if name == "bad"));
    }

    #[test]
    fn relative_rules_validate_instruction_bounds_and_targets() {
        let file = fixture(true);
        let image = parse(&file, ImageLayout::File);
        let base = Address::new(0x0000_0001_4000_0000);
        let bad_bounds = Signature::parse("bad-bounds", "48 8B 05 20 00 00 00")
            .expect("pattern")
            .with_resolve(Resolve::RipRelative32 {
                operand_offset: 3,
                instruction_length: 6,
            });
        assert!(matches!(
            bad_bounds.resolve_at_base(&image, base),
            Err(SignatureError::InvalidResolution { .. })
        ));

        let negative = Signature::parse("underflow", "48 8B 05 00 E0 FF FF")
            .expect("pattern")
            .with_resolve(Resolve::RipRelative32 {
                operand_offset: 3,
                instruction_length: 7,
            });
        assert!(matches!(
            negative.resolve_at_base(&image, base),
            Err(SignatureError::InvalidResolution { .. })
        ));

        let match_minus = Signature::parse("underflow-entry", "48 8B 05 F0 FF FF FF")
            .expect("pattern")
            .with_resolve(Resolve::MatchMinus { distance: 0x2000 });
        assert!(matches!(
            match_minus.resolve_at_base(&image, base),
            Err(SignatureError::InvalidResolution { .. })
        ));

        let overflowing = Signature::parse("overflow", "E8 10 00 00 00")
            .expect("pattern")
            .with_sections(SectionFilter::Executable)
            .with_resolve(Resolve::Rel32 {
                operand_offset: 1,
                next_instruction_offset: 5,
            });
        assert!(matches!(
            overflowing.resolve_at_base(&image, Address::new(u64::MAX - 0x200)),
            Err(SignatureError::InvalidResolution { .. })
        ));
    }

    #[test]
    fn null_and_out_of_image_address_operands_fail() {
        let mut file = fixture(false);
        put32(&mut file, 0x820, 0);
        let image = parse(&file, ImageLayout::File);
        let signature = Signature::parse("null", "00 00 00 00")
            .expect("pattern")
            .with_sections(SectionFilter::Data)
            .with_resolve(Resolve::AddressOperand32 { operand_offset: 0 });
        assert!(matches!(
            signature.resolve(&image),
            Err(SignatureError::InvalidResolution { .. })
        ));

        let mut file = fixture(false);
        put32(&mut file, 0x820, 0x5000_0000);
        let image = parse(&file, ImageLayout::File);
        let signature = Signature::parse("outside", "00 00 00 50")
            .expect("pattern")
            .with_sections(SectionFilter::Data)
            .with_resolve(Resolve::AddressOperand32 { operand_offset: 0 });
        assert!(matches!(
            signature.resolve(&image),
            Err(SignatureError::InvalidResolution { .. })
        ));
    }

    #[test]
    fn truncated_sections_report_signature_read_errors() {
        let file = fixture(true);
        let truncated = &file[..0x700];
        let image = parse(truncated, ImageLayout::File);
        let pattern = Pattern::exact(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10]);
        assert!(matches!(
            scan_image(&image, &pattern, SectionFilter::Executable),
            Err(SignatureError::SectionRead { section: 0, .. })
        ));
    }

    #[test]
    fn exposes_signature_metadata() {
        let signature = Signature::parse("metadata", "AA ??")
            .expect("pattern")
            .with_expected_rva(0x1234)
            .with_sections(SectionFilter::Executable)
            .with_resolve(Resolve::MatchMinus { distance: 2 });
        assert_eq!(signature.name(), "metadata");
        assert_eq!(signature.expected_rva(), Some(0x1234));
        assert_eq!(signature.sections(), SectionFilter::Executable);
        assert_eq!(
            signature.resolve_rule(),
            Resolve::MatchMinus { distance: 2 }
        );
        assert_eq!(signature.pattern().len(), 2);
        assert!(SectionFilter::Any.allows(true) && SectionFilter::Any.allows(false));
        assert!(SectionFilter::Executable.allows(true));
        assert!(SectionFilter::Data.allows(false));
    }

    #[test]
    fn fail_closed_validation_rejects_null_and_out_of_pattern_operands() {
        let mut file = fixture(false);
        put32(&mut file, 0x98 + 0xE0 + 12, 0); // `.text` starts at RVA 0.
        let image = parse(&file, ImageLayout::File);
        let null_target = Signature::parse("null-match", "4D 5A")
            .expect("MZ pattern")
            .with_sections(SectionFilter::Executable);
        assert!(matches!(
            null_target.resolve_at_base(&image, Address::NULL),
            Err(SignatureError::InvalidResolution { reason, .. })
                if reason.contains("null address")
        ));

        let file = fixture(false);
        let image = parse(&file, ImageLayout::File);
        let operand_overhang = Signature::parse("operand-overhang", "E8 10 00 00 00")
            .expect("call pattern")
            .with_resolve(Resolve::AddressOperand32 { operand_offset: 2 });
        assert!(matches!(
            operand_overhang.resolve(&image),
            Err(SignatureError::InvalidResolution { reason, .. })
                if reason.contains("beyond the matched pattern")
        ));

        let instruction_overhang = Signature::parse("instruction-overhang", "48 8B 05 20 00 00 00")
            .expect("rip pattern")
            .with_resolve(Resolve::RipRelative32 {
                operand_offset: 3,
                instruction_length: 8,
            });
        let file = fixture(true);
        let image = parse(&file, ImageLayout::File);
        assert!(matches!(
            instruction_overhang.resolve(&image),
            Err(SignatureError::InvalidResolution { reason, .. })
                if reason.contains("beyond the matched pattern")
        ));
    }

    #[test]
    fn resolution_failure_types_are_distinguishable() {
        let file = fixture(false);
        let image = parse(&file, ImageLayout::File);
        let missing = Signature::parse("one", "DE AD")
            .expect("pattern")
            .resolve(&image)
            .expect_err("missing");
        let ambiguous = Signature::parse("two", "90")
            .expect("pattern")
            .resolve(&image)
            .expect_err("ambiguous");
        assert_ne!(missing.to_string(), ambiguous.to_string());
    }
}
