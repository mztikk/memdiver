//! Base relocations.
//!
//! When the loader maps an image at a base other than its preferred one, it
//! adds the difference to every field the base relocation directory names. This
//! module decodes that directory and reproduces the loader's result for an RVA
//! range, so offline bytes can be compared with a live module that was rebased.

use crate::profile::profile_scope;
use crate::{DataDirectory, PeError, PeImage, Result, read_u32};

/// Index of the base relocation table among the data directories.
const DIRECTORY: usize = 5;
/// COFF `IMAGE_FILE_RELOCS_STRIPPED`: the image can only be mapped at its
/// preferred base.
const RELOCS_STRIPPED: u16 = 0x0001;
/// Size of a block header (`VirtualAddress`, `SizeOfBlock`).
const BLOCK_HEADER: usize = 8;
/// A block's entries address one 4 KiB page through a 12-bit offset.
const PAGE: u64 = 0x1000;
/// The widest field a supported relocation patches.
const MAX_FIELD: u64 = 8;
/// `IMAGE_REL_BASED_ABSOLUTE`: padding, skipped by the loader.
const TYPE_ABSOLUTE: u16 = 0;
/// `IMAGE_REL_BASED_HIGHLOW`.
const TYPE_HIGHLOW: u16 = 3;
/// `IMAGE_REL_BASED_DIR64`.
const TYPE_DIR64: u16 = 10;
/// Maximum number of relocations [`PeImage::base_relocations`] decodes.
pub(crate) const MAX_DECODED_RELOCATIONS: usize = 8 * 1024 * 1024;

/// How the loader patches a relocated field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RelocationKind {
    /// `IMAGE_REL_BASED_HIGHLOW`: the low 32 bits of the base difference are
    /// added to a 32-bit field.
    HighLow,
    /// `IMAGE_REL_BASED_DIR64`: the base difference is added to a 64-bit
    /// field. Valid only in PE32+ images.
    Dir64,
}

impl RelocationKind {
    /// Width of the patched field in bytes.
    #[must_use]
    pub const fn width(self) -> usize {
        match self {
            Self::HighLow => 4,
            Self::Dir64 => 8,
        }
    }
}

/// One field the loader patches when it maps the image away from its preferred
/// base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BaseRelocation {
    /// RVA of the patched field.
    pub rva: u32,
    /// How the field is patched.
    pub kind: RelocationKind,
}

/// One block of the relocation table: the page it addresses and its raw
/// 16-bit entries.
struct Block<'a> {
    page: u32,
    entries: &'a [u8],
}

impl PeImage<'_> {
    /// The base relocation directory, when the image declares one.
    #[must_use]
    pub fn base_relocation_directory(&self) -> Option<DataDirectory> {
        self.directory(DIRECTORY)
            .filter(|directory| !directory.is_empty())
    }

    /// Decodes every base relocation, in table order.
    ///
    /// Padding entries (`IMAGE_REL_BASED_ABSOLUTE`) are skipped. A block whose
    /// `SizeOfBlock` is zero ends the table, as it does for the Windows and
    /// Wine loaders. An image without the directory has no relocations.
    ///
    /// # Errors
    ///
    /// Returns [`PeError::BadRelocations`] when the table is not fully present,
    /// a block header is truncated or declares an invalid size, a field lies
    /// outside the image, an entry uses a type other than `HIGHLOW` or (in a
    /// PE32+ image) `DIR64`, or more than the decoded budget of relocations
    /// would be returned.
    pub fn base_relocations(&self) -> Result<Vec<BaseRelocation>> {
        profile_scope!("PeImage::base_relocations");
        let Some(table) = self.relocation_table()? else {
            return Ok(Vec::new());
        };
        let mut relocations = Vec::with_capacity((table.len() / 2).min(MAX_DECODED_RELOCATIONS));
        let mut offset = 0;
        while let Some(block) = next_block(table, &mut offset)? {
            for entry in block.entries.as_chunks::<2>().0 {
                if let Some(relocation) = self.decode(block.page, u16::from_le_bytes(*entry))? {
                    push_relocation(&mut relocations, relocation)?;
                }
            }
        }
        Ok(relocations)
    }

    /// Reads `length` RVA-addressed bytes as the loader maps them when it
    /// places the image at `load_base`.
    ///
    /// The range is read like [`PeImage::read_rva`], then every base
    /// relocation whose field overlaps it is applied for the difference
    /// between `load_base` and the preferred image base. A field that straddles
    /// either end of the range contributes only its bytes inside the range.
    /// The backing bytes are taken to be unrelocated, as an on-disk file is:
    /// do not pass a loaded copy that the loader has already relocated.
    ///
    /// At the preferred base, or for an empty range, the bytes are returned
    /// unchanged without reading the relocation table. Only the blocks that can
    /// reach the range have their entries decoded; every block header is
    /// still checked.
    ///
    /// # Errors
    ///
    /// Returns [`PeError::OutOfBounds`] when the range itself cannot be read,
    /// [`PeError::CannotRelocate`] when a PE32 image is asked for a base above
    /// 4 GiB or the image's relocations were stripped, and
    /// [`PeError::BadRelocations`] when the table is malformed (see
    /// [`PeImage::base_relocations`]), two relocated fields overlap within
    /// seven bytes of the range (the widest field less one), or a relocated
    /// field in the range is not backed by the image bytes.
    pub fn read_rva_relocated(&self, rva: u32, length: usize, load_base: u64) -> Result<Vec<u8>> {
        profile_scope!("PeImage::read_rva_relocated");
        let mut bytes = self.read_rva(rva, length)?.to_vec();
        let delta = self.base_delta(load_base)?;
        if delta == 0 || length == 0 {
            return Ok(bytes);
        }
        let Some(table) = self.relocation_table()? else {
            return Ok(bytes);
        };
        let start = u64::from(rva);
        let end = start + bytes.len() as u64;
        // A field that reaches into the range starts at most `MAX_FIELD - 1`
        // bytes before it, and any field overlapping that one starts at most
        // `MAX_FIELD - 1` bytes after the range. Fields are collected over the
        // widened span so such an overlap is seen, then applied only inside
        // the range.
        let reach_start = start.saturating_sub(MAX_FIELD - 1);
        let reach_end = end + MAX_FIELD - 1;
        let mut fields = Vec::new();
        let mut offset = 0;
        while let Some(block) = next_block(table, &mut offset)? {
            let page = u64::from(block.page);
            if page + PAGE + MAX_FIELD <= reach_start || page >= reach_end {
                continue;
            }
            for entry in block.entries.as_chunks::<2>().0 {
                let Some(relocation) = self.decode(block.page, u16::from_le_bytes(*entry))? else {
                    continue;
                };
                let field = u64::from(relocation.rva);
                if field + relocation.kind.width() as u64 > reach_start && field < reach_end {
                    fields.push(relocation);
                }
            }
        }
        // The loader applies each entry in place, so two entries over the same
        // bytes would compound. A table like that is malformed.
        fields.sort_unstable_by_key(|relocation| relocation.rva);
        for pair in fields.windows(2) {
            if u64::from(pair[0].rva) + pair[0].kind.width() as u64 > u64::from(pair[1].rva) {
                return Err(bad(format!(
                    "relocated fields at RVA 0x{:x} and 0x{:x} overlap",
                    pair[0].rva, pair[1].rva
                )));
            }
        }
        for relocation in fields {
            let width = relocation.kind.width();
            let field = u64::from(relocation.rva);
            if field + width as u64 <= start || field >= end {
                continue;
            }
            let current = self.read_rva(relocation.rva, width).map_err(|error| {
                bad(format!(
                    "relocated field at RVA 0x{:x}: {error}",
                    relocation.rva
                ))
            })?;
            let patched = apply(relocation.kind, current, delta);
            for (index, byte) in patched[..width].iter().enumerate() {
                let at = field + index as u64;
                if (start..end).contains(&at) {
                    bytes[(at - start) as usize] = *byte;
                }
            }
        }
        Ok(bytes)
    }

    /// The value the loader adds to each relocated field when it maps the image
    /// at `load_base`; zero at the preferred base.
    fn base_delta(&self, load_base: u64) -> Result<u64> {
        if load_base == self.image_base {
            return Ok(0);
        }
        if !self.is_64 && load_base > u64::from(u32::MAX) {
            return Err(PeError::CannotRelocate {
                load_base,
                reason: "a PE32 image needs a 32-bit base",
            });
        }
        if self.characteristics & RELOCS_STRIPPED != 0 {
            return Err(PeError::CannotRelocate {
                load_base,
                reason: "its base relocations were stripped",
            });
        }
        Ok(load_base.wrapping_sub(self.image_base))
    }

    /// The relocation table's bytes, when the image declares one.
    fn relocation_table(&self) -> Result<Option<&[u8]>> {
        let Some(directory) = self.base_relocation_directory() else {
            return Ok(None);
        };
        let size = usize::try_from(directory.size)
            .map_err(|_| bad(format!("table size {} does not fit", directory.size)))?;
        self.read_rva(directory.rva, size)
            .map(Some)
            .map_err(|error| bad(format!("table: {error}")))
    }

    /// Decodes one table entry of the block at `page`; padding is `None`.
    fn decode(&self, page: u32, entry: u16) -> Result<Option<BaseRelocation>> {
        let kind = entry >> 12;
        let rva = page
            .checked_add(u32::from(entry & 0x0fff))
            .ok_or_else(|| bad(format!("entry in the block at RVA 0x{page:x} overflows")))?;
        let kind = match kind {
            TYPE_ABSOLUTE => return Ok(None),
            TYPE_HIGHLOW => RelocationKind::HighLow,
            TYPE_DIR64 if self.is_64 => RelocationKind::Dir64,
            TYPE_DIR64 => {
                return Err(bad(format!(
                    "DIR64 relocation at RVA 0x{rva:x} in a PE32 image"
                )));
            }
            other => {
                return Err(bad(format!(
                    "unsupported relocation type {other} at RVA 0x{rva:x}"
                )));
            }
        };
        if u64::from(rva) + kind.width() as u64 > u64::from(self.size_of_image) {
            return Err(bad(format!(
                "relocated field at RVA 0x{rva:x} lies outside the image"
            )));
        }
        Ok(Some(BaseRelocation { rva, kind }))
    }
}

/// Returns the block at `*offset` and advances past it, or `None` at the end
/// of the table or at a block whose `SizeOfBlock` is zero.
fn next_block<'a>(table: &'a [u8], offset: &mut usize) -> Result<Option<Block<'a>>> {
    let at = *offset;
    if at >= table.len() {
        return Ok(None);
    }
    if table.len() - at < BLOCK_HEADER {
        return Err(bad(format!(
            "truncated block header at table offset 0x{at:x}"
        )));
    }
    let header = |field_offset: usize, field: &'static str| {
        read_u32(table, at + field_offset, field).map_err(|error| bad(error.to_string()))
    };
    let page = header(0, "BaseRelocation.VirtualAddress")?;
    let size = header(4, "BaseRelocation.SizeOfBlock")?;
    if size == 0 {
        *offset = table.len();
        return Ok(None);
    }
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size < BLOCK_HEADER || size % 2 != 0 || size > table.len() - at {
        return Err(bad(format!(
            "block at table offset 0x{at:x} declares size {size}, which is not an even size \
             between {BLOCK_HEADER} and the {} bytes left",
            table.len() - at
        )));
    }
    *offset = at + size;
    Ok(Some(Block {
        page,
        entries: &table[at + BLOCK_HEADER..at + size],
    }))
}

/// The field's bytes after the loader adds `delta`; only the first
/// `kind.width()` bytes are meaningful.
fn apply(kind: RelocationKind, current: &[u8], delta: u64) -> [u8; 8] {
    let mut patched = [0_u8; 8];
    match kind {
        RelocationKind::HighLow => {
            let mut field = [0_u8; 4];
            field.copy_from_slice(&current[..4]);
            let value = u32::from_le_bytes(field).wrapping_add(delta as u32);
            patched[..4].copy_from_slice(&value.to_le_bytes());
        }
        RelocationKind::Dir64 => {
            let mut field = [0_u8; 8];
            field.copy_from_slice(&current[..8]);
            patched = u64::from_le_bytes(field).wrapping_add(delta).to_le_bytes();
        }
    }
    patched
}

pub(crate) fn push_relocation(
    relocations: &mut Vec<BaseRelocation>,
    relocation: BaseRelocation,
) -> Result<()> {
    if relocations.len() >= MAX_DECODED_RELOCATIONS {
        return Err(bad(format!(
            "decoded relocation budget of {MAX_DECODED_RELOCATIONS} entries exceeded"
        )));
    }
    relocations.push(relocation);
    Ok(())
}

fn bad(reason: String) -> PeError {
    PeError::BadRelocations { reason }
}
