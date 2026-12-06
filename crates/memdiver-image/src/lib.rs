#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Bounds-checked parsing of PE32 and PE32+ images.
//!
//! PE metadata is needed in two situations:
//!
//! * offline, when tools and tests inspect a game executable on disk;
//! * at runtime, when the injected runtime reads the loaded module headers from
//!   guest memory to translate RVAs into virtual addresses.
//!
//! Header parsing is shared and performs no I/O. [`PeImage`] borrows the bytes
//! it parses, so it works for both a file mapping and a copied memory region.
//! Export, import and base relocation directories are decoded lazily and never
//! assume that the complete file is present.

use crate::profile::profile_scope;
use std::fmt;

use thiserror::Error;

mod profile;
mod relocations;

pub use relocations::{BaseRelocation, RelocationKind};

/// Maximum number of sections accepted by the PE/COFF specification.
pub const MAX_SECTIONS: usize = 96;

const MAX_DECODED_EXPORTS: usize = 1_000_000;
const MAX_DECODED_IMPORTS: usize = 65_536;
const MAX_DECODED_STRING_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_THUNKS_PER_DESCRIPTOR: usize = 65_536;

/// Errors returned while parsing an image.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeError {
    /// The input is too small to contain the requested header.
    #[error("image is too small: need at least {needed} bytes, have {available}")]
    TooSmall {
        /// Minimum required size.
        needed: usize,
        /// Actual size.
        available: usize,
    },
    /// The DOS magic (`MZ`) is missing.
    #[error("missing DOS `MZ` signature")]
    BadDosSignature,
    /// The PE signature is missing.
    #[error("missing `PE\\0\\0` signature")]
    BadPeSignature,
    /// The optional header magic is neither PE32 nor PE32+.
    #[error("unsupported optional-header magic 0x{magic:04x}")]
    BadOptionalMagic {
        /// Observed magic.
        magic: u16,
    },
    /// A structure points outside the available bytes.
    #[error("field `{field}` is out of bounds (offset 0x{offset:x}, size {size})")]
    OutOfBounds {
        /// Field description.
        field: &'static str,
        /// Offset that was being read.
        offset: usize,
        /// Number of bytes needed.
        size: usize,
    },
    /// The declared section count exceeds the format limit.
    #[error("invalid section count {count} (maximum {MAX_SECTIONS})")]
    InvalidSectionCount {
        /// Declared count.
        count: usize,
    },
    /// The optional header is smaller than its declared magic requires.
    #[error("optional header is {actual} bytes, but its format requires at least {minimum}")]
    InvalidOptionalHeaderSize {
        /// Declared size.
        actual: usize,
        /// Minimum size for the format.
        minimum: usize,
    },
    /// The export directory is malformed.
    #[error("malformed export directory: {reason}")]
    BadExports {
        /// Description of the problem.
        reason: String,
    },
    /// The import directory is malformed.
    #[error("malformed import directory: {reason}")]
    BadImports {
        /// Description of the problem.
        reason: String,
    },
    /// The base relocation directory is malformed or uses a relocation type
    /// this parser does not apply.
    #[error("malformed base relocation directory: {reason}")]
    BadRelocations {
        /// Description of the problem.
        reason: String,
    },
    /// The image cannot be mapped at the requested base.
    #[error("image cannot be mapped at 0x{load_base:x}: {reason}")]
    CannotRelocate {
        /// The requested load base.
        load_base: u64,
        /// Why the image cannot be mapped there.
        reason: &'static str,
    },
}

/// Result alias for PE parsing.
pub type Result<T> = std::result::Result<T, PeError>;

/// Byte layout used by a borrowed PE image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageLayout {
    /// On-disk bytes, where section data is addressed by `PointerToRawData`.
    File,
    /// Copied loaded-image bytes, where section data begins at its RVA.
    Loaded,
}

/// The machine type declared by the COFF header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Machine {
    /// 32-bit x86.
    I386,
    /// 64-bit x86-64.
    Amd64,
    /// Some other machine type.
    Other(u16),
}

impl Machine {
    /// The raw COFF machine value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        match self {
            Self::I386 => 0x014c,
            Self::Amd64 => 0x8664,
            Self::Other(value) => value,
        }
    }
}

impl fmt::Display for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I386 => f.write_str("i386"),
            Self::Amd64 => f.write_str("amd64"),
            Self::Other(value) => write!(f, "machine(0x{value:04x})"),
        }
    }
}

/// An RVA and size pair from the optional header data directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory {
    /// Relative virtual address.
    pub rva: u32,
    /// Size in bytes.
    pub size: u32,
}

impl DataDirectory {
    /// Returns `true` when the directory is absent.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.rva == 0 || self.size == 0
    }
}

/// A section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Raw eight-byte section name, including any NUL padding.
    pub raw_name: [u8; 8],
    /// Virtual size as declared by the section header.
    pub virtual_size: u32,
    /// Virtual address (RVA) of the section.
    pub virtual_address: u32,
    /// Size of the section on disk.
    pub size_of_raw_data: u32,
    /// File offset of the section data.
    pub pointer_to_raw_data: u32,
    /// Section characteristics flags.
    pub characteristics: u32,
}

impl Section {
    /// Returns the section name, lossily decoded.
    #[must_use]
    pub fn name(&self) -> std::borrow::Cow<'_, str> {
        let end = self
            .raw_name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.raw_name.len());
        String::from_utf8_lossy(&self.raw_name[..end])
    }

    /// The number of bytes the section occupies in memory, using the larger of
    /// virtual and raw size as Windows does.
    #[must_use]
    pub fn virtual_span(&self) -> u32 {
        self.virtual_size.max(self.size_of_raw_data)
    }

    /// The number of bytes the loader maps for this section.
    #[must_use]
    pub fn loaded_size(&self) -> u32 {
        self.virtual_span()
    }

    /// Number of loaded bytes useful for a file-backed content scan.
    ///
    /// A zero virtual size falls back to the raw size; otherwise the raw size is
    /// capped to the declared virtual size.
    #[must_use]
    pub fn scan_len(&self) -> u32 {
        if self.virtual_size == 0 {
            self.size_of_raw_data
        } else {
            self.size_of_raw_data.min(self.virtual_size)
        }
    }

    /// File-backed bytes of this section, clamped to the available file.
    ///
    /// Use [`PeImage::read_rva`] when a short range must be rejected instead.
    #[must_use]
    pub fn raw_bytes<'a>(&self, file: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.pointer_to_raw_data).ok()?;
        let len = usize::try_from(self.size_of_raw_data).ok()?;
        let end = start.checked_add(len)?.min(file.len());
        file.get(start..end)
    }

    /// Returns `true` for writable, non-executable data.
    #[must_use]
    pub const fn is_writable_data(&self) -> bool {
        self.is_writable() && !self.is_executable()
    }

    /// Returns `true` when the section declares `IMAGE_SCN_MEM_EXECUTE`.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    /// Returns `true` when the section declares `IMAGE_SCN_MEM_WRITE`.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    /// Returns `true` for `IMAGE_SCN_CNT_CODE`.
    #[must_use]
    pub const fn is_code(&self) -> bool {
        self.characteristics & 0x0000_0020 != 0
    }

    /// Returns `true` when `rva` lies inside this section.
    #[must_use]
    pub fn contains_rva(&self, rva: u32) -> bool {
        let start = u64::from(self.virtual_address);
        let end = start + u64::from(self.virtual_span());
        let value = u64::from(rva);
        value >= start && value < end
    }
}

/// A named or ordinal PE export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Export name, when the export is named.
    pub name: Option<String>,
    /// Export ordinal (already biased by the export base).
    pub ordinal: u32,
    /// RVA of the exported code or data.
    pub rva: u32,
    /// Forwarder string (`DLL.Function`) when the export forwards elsewhere.
    pub forwarder: Option<String>,
}

/// One imported function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// The importing DLL name.
    pub dll: String,
    /// Function name, when imported by name.
    pub name: Option<String>,
    /// Function ordinal, when imported by ordinal.
    pub ordinal: Option<u16>,
    /// RVA of the import address table slot that receives the resolved address.
    pub iat_rva: u32,
}

/// A parsed PE image.
#[derive(Debug, Clone)]
pub struct PeImage<'a> {
    data: &'a [u8],
    layout: ImageLayout,
    machine: Machine,
    is_64: bool,
    optional_magic: u16,
    image_base: u64,
    entry_point: u32,
    section_alignment: u32,
    file_alignment: u32,
    size_of_image: u32,
    size_of_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    characteristics: u16,
    timestamp: u32,
    sections: Vec<Section>,
    directories: Vec<DataDirectory>,
}

impl<'a> PeImage<'a> {
    /// Parses the headers of an on-disk PE image.
    ///
    /// Only headers are read here. Export/import decoding requires the relevant
    /// data to be present and reports a bounds error otherwise. Use
    /// [`PeImage::parse_with_layout`] for copied loaded-image bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`PeError`] when the image is not a structurally valid PE file.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Self::parse_with_layout(data, ImageLayout::File)
    }

    /// Parses PE headers using an explicit file or loaded-image byte layout.
    ///
    /// # Errors
    ///
    /// Returns a [`PeError`] when any required header is malformed, truncated,
    /// inconsistent with the machine type, or outside the borrowed bytes.
    pub fn parse_with_layout(data: &'a [u8], layout: ImageLayout) -> Result<Self> {
        profile_scope!("PeImage::parse_with_layout");
        if read_array::<2>(data, 0, "e_magic")? != *b"MZ" {
            return Err(PeError::BadDosSignature);
        }
        let e_lfanew = usize::try_from(read_u32(data, 0x3c, "e_lfanew")?).map_err(|_| {
            PeError::OutOfBounds {
                field: "e_lfanew",
                offset: 0x3c,
                size: 4,
            }
        })?;
        if read_array::<4>(data, e_lfanew, "PE signature")? != *b"PE\0\0" {
            return Err(PeError::BadPeSignature);
        }

        let coff = add_offset(e_lfanew, 4, "COFF header")?;
        let machine_raw = read_u16(data, coff, "Machine")?;
        let machine = match machine_raw {
            0x014c => Machine::I386,
            0x8664 => Machine::Amd64,
            other => Machine::Other(other),
        };
        let number_of_sections = usize::from(read_u16(
            data,
            add_offset(coff, 2, "NumberOfSections")?,
            "NumberOfSections",
        )?);
        if number_of_sections == 0 || number_of_sections > MAX_SECTIONS {
            return Err(PeError::InvalidSectionCount {
                count: number_of_sections,
            });
        }
        let timestamp = read_u32(data, add_offset(coff, 4, "TimeDateStamp")?, "TimeDateStamp")?;
        let size_of_optional_header = usize::from(read_u16(
            data,
            add_offset(coff, 16, "SizeOfOptionalHeader")?,
            "SizeOfOptionalHeader",
        )?);
        let characteristics = read_u16(
            data,
            add_offset(coff, 18, "Characteristics")?,
            "Characteristics",
        )?;

        let optional = add_offset(coff, 20, "optional header")?;
        let magic = read_u16(data, optional, "OptionalHeader.Magic")?;
        let (is_64, image_base_offset, directories_offset, directory_count_offset) = match magic {
            0x010b => (false, 28_usize, 96_usize, 92_usize),
            0x020b => (true, 24_usize, 112_usize, 108_usize),
            other => return Err(PeError::BadOptionalMagic { magic: other }),
        };
        if (is_64 && machine == Machine::I386) || (!is_64 && machine == Machine::Amd64) {
            return Err(PeError::BadOptionalMagic { magic });
        }

        let min_optional_size = directories_offset;
        if size_of_optional_header < min_optional_size {
            return Err(PeError::InvalidOptionalHeaderSize {
                actual: size_of_optional_header,
                minimum: min_optional_size,
            });
        }
        let optional_field =
            |offset: usize, field: &'static str| add_offset(optional, offset, field);

        let entry_point = read_u32(
            data,
            optional_field(16, "AddressOfEntryPoint")?,
            "AddressOfEntryPoint",
        )?;
        let image_base = if is_64 {
            read_u64(
                data,
                optional_field(image_base_offset, "ImageBase")?,
                "ImageBase",
            )?
        } else {
            u64::from(read_u32(
                data,
                optional_field(image_base_offset, "ImageBase")?,
                "ImageBase",
            )?)
        };
        let section_alignment = read_u32(
            data,
            optional_field(32, "SectionAlignment")?,
            "SectionAlignment",
        )?;
        let file_alignment = read_u32(data, optional_field(36, "FileAlignment")?, "FileAlignment")?;
        let size_of_image = read_u32(data, optional_field(56, "SizeOfImage")?, "SizeOfImage")?;
        let size_of_headers =
            read_u32(data, optional_field(60, "SizeOfHeaders")?, "SizeOfHeaders")?;
        let checksum = read_u32(data, optional_field(64, "CheckSum")?, "CheckSum")?;
        let subsystem = read_u16(data, optional_field(68, "Subsystem")?, "Subsystem")?;
        let dll_characteristics = read_u16(
            data,
            optional_field(70, "DllCharacteristics")?,
            "DllCharacteristics",
        )?;

        let declared_directories = usize::try_from(read_u32(
            data,
            optional_field(directory_count_offset, "NumberOfRvaAndSizes")?,
            "NumberOfRvaAndSizes",
        )?)
        .unwrap_or(usize::MAX);
        let directory_room = size_of_optional_header.saturating_sub(directories_offset) / 8;
        let directory_count = declared_directories.min(16).min(directory_room);
        let mut directories = Vec::with_capacity(directory_count);
        for index in 0..directory_count {
            let relative = directories_offset + index * 8;
            let offset = optional_field(relative, "DataDirectory.RVA")?;
            let rva = read_u32(data, offset, "DataDirectory.RVA")?;
            let size = read_u32(
                data,
                add_offset(offset, 4, "DataDirectory.Size")?,
                "DataDirectory.Size",
            )?;
            directories.push(DataDirectory { rva, size });
        }

        let section_table = add_offset(optional, size_of_optional_header, "section table")?;
        let mut sections = Vec::with_capacity(number_of_sections);
        for index in 0..number_of_sections {
            let offset = add_offset(section_table, index * 40, "Section.Name")?;
            let raw_name = read_array::<8>(data, offset, "Section.Name")?;
            let field = |relative: usize, name: &'static str| {
                read_u32(data, add_offset(offset, relative, name)?, name)
            };
            sections.push(Section {
                raw_name,
                virtual_size: field(8, "Section.VirtualSize")?,
                virtual_address: field(12, "Section.VirtualAddress")?,
                size_of_raw_data: field(16, "Section.SizeOfRawData")?,
                pointer_to_raw_data: field(20, "Section.PointerToRawData")?,
                characteristics: field(36, "Section.Characteristics")?,
            });
        }

        Ok(Self {
            data,
            layout,
            machine,
            is_64,
            optional_magic: magic,
            image_base,
            entry_point,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            checksum,
            subsystem,
            dll_characteristics,
            characteristics,
            timestamp,
            sections,
            directories,
        })
    }

    /// The raw bytes the image was parsed from.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Byte layout used for RVA translation.
    #[must_use]
    pub fn layout(&self) -> ImageLayout {
        self.layout
    }

    /// Optional-header magic (`0x10b` for PE32 or `0x20b` for PE32+).
    #[must_use]
    pub fn optional_magic(&self) -> u16 {
        self.optional_magic
    }

    /// The COFF machine type.
    #[must_use]
    pub fn machine(&self) -> Machine {
        self.machine
    }

    /// Returns `true` for PE32+ images.
    #[must_use]
    pub fn is_64_bit(&self) -> bool {
        self.is_64
    }

    /// The preferred image base.
    #[must_use]
    pub fn image_base(&self) -> u64 {
        self.image_base
    }

    /// The entry-point RVA.
    #[must_use]
    pub fn entry_point(&self) -> u32 {
        self.entry_point
    }

    /// The section alignment.
    #[must_use]
    pub fn section_alignment(&self) -> u32 {
        self.section_alignment
    }

    /// The file alignment.
    #[must_use]
    pub fn file_alignment(&self) -> u32 {
        self.file_alignment
    }

    /// The size of the image once mapped.
    #[must_use]
    pub fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    /// Size of all headers, including the section table.
    #[must_use]
    pub fn size_of_headers(&self) -> u32 {
        self.size_of_headers
    }

    /// The PE checksum field (not recomputed).
    #[must_use]
    pub fn checksum(&self) -> u32 {
        self.checksum
    }

    /// The Windows subsystem value.
    #[must_use]
    pub fn subsystem(&self) -> u16 {
        self.subsystem
    }

    /// The DLL characteristics flags.
    #[must_use]
    pub fn dll_characteristics(&self) -> u16 {
        self.dll_characteristics
    }

    /// The COFF characteristics flags.
    #[must_use]
    pub fn characteristics(&self) -> u16 {
        self.characteristics
    }

    /// The COFF timestamp.
    #[must_use]
    pub fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Returns `true` when the image is a DLL.
    #[must_use]
    pub fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
    }

    /// The section headers.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// A data directory by index, if declared.
    #[must_use]
    pub fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.directories.get(index).copied()
    }

    /// The export directory.
    #[must_use]
    pub fn export_directory(&self) -> Option<DataDirectory> {
        self.directory(0).filter(|directory| !directory.is_empty())
    }

    /// The import directory.
    #[must_use]
    pub fn import_directory(&self) -> Option<DataDirectory> {
        self.directory(1).filter(|directory| !directory.is_empty())
    }

    /// Returns the section containing `rva`.
    #[must_use]
    pub fn section_for_rva(&self, rva: u32) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains_rva(rva))
    }

    /// Translates an RVA to an offset in the borrowed file or loaded image.
    ///
    /// Returns `None` for uninitialised file-section tail data or RVAs outside
    /// the image. The returned offset may still be beyond a truncated input;
    /// [`PeImage::read_rva`] validates the borrowed range as well.
    #[must_use]
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.rva_range_to_offset(rva, 1).ok()
    }

    /// Reads a range of RVA-addressed bytes from the backing data.
    ///
    /// The complete range must belong to the headers or to one section. In file
    /// layout it must be file-backed; in loaded layout it must fit the section's
    /// mapped extent. Ranges never span adjacent sections.
    ///
    /// # Errors
    ///
    /// Returns [`PeError::OutOfBounds`] when the mapping or borrowed range is
    /// incomplete, truncated, or overflows.
    pub fn read_rva(&self, rva: u32, length: usize) -> Result<&'a [u8]> {
        let offset = self.rva_range_to_offset(rva, length)?;
        let end = offset.checked_add(length).ok_or(PeError::OutOfBounds {
            field: "rva range",
            offset,
            size: length,
        })?;
        self.data.get(offset..end).ok_or(PeError::OutOfBounds {
            field: "rva range",
            offset,
            size: length,
        })
    }

    fn rva_range_to_offset(&self, rva: u32, length: usize) -> Result<usize> {
        let rva_usize = usize::try_from(rva).map_err(|_| PeError::OutOfBounds {
            field: "rva mapping",
            offset: usize::MAX,
            size: length,
        })?;
        let header_size = usize::try_from(self.size_of_headers).unwrap_or(usize::MAX);
        if rva_usize < header_size {
            if length > header_size - rva_usize {
                return Err(PeError::OutOfBounds {
                    field: "header RVA range",
                    offset: rva_usize,
                    size: length,
                });
            }
            return Ok(rva_usize);
        }
        let section = self.section_for_rva(rva).ok_or(PeError::OutOfBounds {
            field: "rva mapping",
            offset: rva_usize,
            size: length,
        })?;
        let delta = rva
            .checked_sub(section.virtual_address)
            .ok_or(PeError::OutOfBounds {
                field: "section RVA",
                offset: rva_usize,
                size: length,
            })?;
        let delta = usize::try_from(delta).map_err(|_| PeError::OutOfBounds {
            field: "section RVA",
            offset: rva_usize,
            size: length,
        })?;
        let available = match self.layout {
            ImageLayout::File => section.size_of_raw_data,
            ImageLayout::Loaded => section.virtual_span(),
        };
        let available = usize::try_from(available).unwrap_or(usize::MAX);
        if delta > available || length > available - delta {
            return Err(PeError::OutOfBounds {
                field: "section RVA range",
                offset: rva_usize,
                size: length,
            });
        }
        match self.layout {
            ImageLayout::File => {
                let base = usize::try_from(section.pointer_to_raw_data).map_err(|_| {
                    PeError::OutOfBounds {
                        field: "section raw offset",
                        offset: rva_usize,
                        size: length,
                    }
                })?;
                base.checked_add(delta).ok_or(PeError::OutOfBounds {
                    field: "section raw range",
                    offset: base,
                    size: length,
                })
            }
            ImageLayout::Loaded => Ok(rva_usize),
        }
    }

    /// Decodes the export directory.
    ///
    /// # Errors
    ///
    /// Returns [`PeError::BadExports`] when the directory is malformed or not
    /// fully present, or when decoded item/string/allocation budgets are
    /// exceeded.
    pub fn exports(&self) -> Result<Vec<Export>> {
        profile_scope!("PeImage::exports");
        let Some(directory) = self.export_directory() else {
            return Ok(Vec::new());
        };
        let directory_bytes =
            self.read_rva(directory.rva, 40)
                .map_err(|error| PeError::BadExports {
                    reason: error.to_string(),
                })?;
        let base =
            read_u32(directory_bytes, 16, "Export.Base").map_err(|error| PeError::BadExports {
                reason: error.to_string(),
            })?;
        let number_of_functions = read_u32(directory_bytes, 20, "Export.NumberOfFunctions")
            .map_err(|error| PeError::BadExports {
                reason: error.to_string(),
            })?;
        let number_of_names =
            read_u32(directory_bytes, 24, "Export.NumberOfNames").map_err(|error| {
                PeError::BadExports {
                    reason: error.to_string(),
                }
            })?;
        let functions_rva =
            read_u32(directory_bytes, 28, "Export.AddressOfFunctions").map_err(|error| {
                PeError::BadExports {
                    reason: error.to_string(),
                }
            })?;
        let names_rva =
            read_u32(directory_bytes, 32, "Export.AddressOfNames").map_err(|error| {
                PeError::BadExports {
                    reason: error.to_string(),
                }
            })?;
        let ordinals_rva =
            read_u32(directory_bytes, 36, "Export.AddressOfNameOrdinals").map_err(|error| {
                PeError::BadExports {
                    reason: error.to_string(),
                }
            })?;

        if usize::try_from(number_of_functions).unwrap_or(usize::MAX) > MAX_DECODED_EXPORTS
            || number_of_names > number_of_functions
        {
            return Err(PeError::BadExports {
                reason: format!(
                    "implausible export counts: {number_of_names} names, {number_of_functions} functions"
                ),
            });
        }
        let array_len = |count: u32, width: usize| {
            usize::try_from(count)
                .ok()
                .and_then(|count| count.checked_mul(width))
                .ok_or_else(|| PeError::BadExports {
                    reason: "export array length overflow".to_string(),
                })
        };
        let functions = self
            .read_rva(functions_rva, array_len(number_of_functions, 4)?)
            .map_err(|error| PeError::BadExports {
                reason: error.to_string(),
            })?;
        let names = self
            .read_rva(names_rva, array_len(number_of_names, 4)?)
            .map_err(|error| PeError::BadExports {
                reason: error.to_string(),
            })?;
        let ordinals = self
            .read_rva(ordinals_rva, array_len(number_of_names, 2)?)
            .map_err(|error| PeError::BadExports {
                reason: error.to_string(),
            })?;

        let function_count =
            usize::try_from(number_of_functions).map_err(|_| PeError::BadExports {
                reason: "function count does not fit this host".to_string(),
            })?;
        let mut named = Vec::new();
        named
            .try_reserve_exact(function_count)
            .map_err(|error| PeError::BadExports {
                reason: format!("cannot allocate export name map: {error}"),
            })?;
        named.resize(function_count, false);
        let mut exports = Vec::new();
        let mut decoded_string_bytes = 0usize;
        let export_end = u64::from(directory.rva) + u64::from(directory.size);
        let ordinal_for = |index: usize| -> Result<u32> {
            let index = u32::try_from(index).map_err(|_| PeError::BadExports {
                reason: "export ordinal index exceeds 32 bits".to_string(),
            })?;
            base.checked_add(index).ok_or_else(|| PeError::BadExports {
                reason: "export ordinal overflow".to_string(),
            })
        };
        let forwarder_for = |function_rva: u32| -> Result<Option<String>> {
            if u64::from(function_rva) >= u64::from(directory.rva)
                && u64::from(function_rva) < export_end
            {
                Ok(Some(self.read_c_string(function_rva).map_err(|error| {
                    PeError::BadExports {
                        reason: error.to_string(),
                    }
                })?))
            } else {
                Ok(None)
            }
        };
        for index in 0..number_of_names as usize {
            let name_rva = u32::from_le_bytes(
                names
                    .get(index * 4..index * 4 + 4)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| PeError::BadExports {
                        reason: "truncated name array".to_string(),
                    })?,
            );
            let ordinal_index = u16::from_le_bytes(
                ordinals
                    .get(index * 2..index * 2 + 2)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| PeError::BadExports {
                        reason: "truncated ordinal array".to_string(),
                    })?,
            ) as usize;
            if ordinal_index >= number_of_functions as usize {
                return Err(PeError::BadExports {
                    reason: format!("name {index} references ordinal {ordinal_index} out of range"),
                });
            }
            let function_rva = u32::from_le_bytes(
                functions
                    .get(ordinal_index * 4..ordinal_index * 4 + 4)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| PeError::BadExports {
                        reason: "truncated function array".to_string(),
                    })?,
            );
            let name = self
                .read_c_string(name_rva)
                .map_err(|error| PeError::BadExports {
                    reason: error.to_string(),
                })?;
            let forwarder = forwarder_for(function_rva)?;
            named[ordinal_index] = true;
            push_export(
                &mut exports,
                &mut decoded_string_bytes,
                Export {
                    name: Some(name),
                    ordinal: ordinal_for(ordinal_index)?,
                    rva: function_rva,
                    forwarder,
                },
            )?;
        }

        // Include ordinal-only exports (functions whose ordinal has no name).
        for (ordinal_index, was_named) in named.iter().enumerate() {
            if *was_named {
                continue;
            }
            let function_rva = u32::from_le_bytes(
                functions
                    .get(ordinal_index * 4..ordinal_index * 4 + 4)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| PeError::BadExports {
                        reason: "truncated function array".to_string(),
                    })?,
            );
            if function_rva == 0 {
                continue;
            }
            push_export(
                &mut exports,
                &mut decoded_string_bytes,
                Export {
                    name: None,
                    ordinal: ordinal_for(ordinal_index)?,
                    rva: function_rva,
                    forwarder: forwarder_for(function_rva)?,
                },
            )?;
        }

        Ok(exports)
    }

    /// Decodes the import directory (not delay-load imports).
    ///
    /// # Errors
    ///
    /// Returns [`PeError::BadImports`] when a descriptor or thunk array extends
    /// outside the backing bytes, a required terminator is missing, or decoded
    /// item/string/allocation budgets are exceeded.
    pub fn imports(&self) -> Result<Vec<Import>> {
        profile_scope!("PeImage::imports");
        let Some(directory) = self.import_directory() else {
            return Ok(Vec::new());
        };
        let mut imports = Vec::new();
        let mut decoded_string_bytes = 0usize;
        let descriptor_size = 20_usize;
        let max_descriptors = usize::try_from(directory.size / descriptor_size as u32)
            .unwrap_or(0)
            .min(MAX_IMPORT_DESCRIPTORS);
        let mut descriptors_terminated = false;
        for index in 0..max_descriptors {
            let descriptor_offset =
                u32::try_from(index * descriptor_size).map_err(|_| PeError::BadImports {
                    reason: "descriptor index overflow".to_string(),
                })?;
            let descriptor_rva = directory
                .rva
                .checked_add(descriptor_offset)
                .ok_or_else(|| PeError::BadImports {
                    reason: "descriptor RVA overflow".to_string(),
                })?;
            let descriptor = self
                .read_rva(descriptor_rva, descriptor_size)
                .map_err(|error| PeError::BadImports {
                    reason: error.to_string(),
                })?;
            let original_first_thunk = read_u32(descriptor, 0, "Import.OriginalFirstThunk")
                .map_err(|error| PeError::BadImports {
                    reason: error.to_string(),
                })?;
            let name_rva =
                read_u32(descriptor, 12, "Import.Name").map_err(|error| PeError::BadImports {
                    reason: error.to_string(),
                })?;
            let first_thunk = read_u32(descriptor, 16, "Import.FirstThunk").map_err(|error| {
                PeError::BadImports {
                    reason: error.to_string(),
                }
            })?;
            if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                descriptors_terminated = true;
                break;
            }
            let dll = self
                .read_c_string(name_rva)
                .map_err(|error| PeError::BadImports {
                    reason: error.to_string(),
                })?;
            let thunk_rva = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            let width = if self.is_64 { 8 } else { 4 };
            let ordinal_flag: u64 = if self.is_64 { 1 << 63 } else { 1 << 31 };
            let mut terminated = false;
            for thunk_index in 0..MAX_THUNKS_PER_DESCRIPTOR {
                let thunk_offset =
                    u32::try_from(thunk_index * width).map_err(|_| PeError::BadImports {
                        reason: "thunk index overflow".to_string(),
                    })?;
                let entry_rva =
                    thunk_rva
                        .checked_add(thunk_offset)
                        .ok_or_else(|| PeError::BadImports {
                            reason: "thunk RVA overflow".to_string(),
                        })?;
                let entry =
                    self.read_rva(entry_rva, width)
                        .map_err(|error| PeError::BadImports {
                            reason: error.to_string(),
                        })?;
                let value = if self.is_64 {
                    u64::from_le_bytes(entry.try_into().map_err(|_| PeError::BadImports {
                        reason: "truncated thunk".to_string(),
                    })?)
                } else {
                    u64::from(u32::from_le_bytes(entry.try_into().map_err(|_| {
                        PeError::BadImports {
                            reason: "truncated thunk".to_string(),
                        }
                    })?))
                };
                if value == 0 {
                    terminated = true;
                    break;
                }
                let iat_rva =
                    first_thunk
                        .checked_add(thunk_offset)
                        .ok_or_else(|| PeError::BadImports {
                            reason: "IAT RVA overflow".to_string(),
                        })?;
                if value & ordinal_flag != 0 {
                    let ordinal = (value & 0xffff) as u16;
                    push_import(
                        &mut imports,
                        &mut decoded_string_bytes,
                        Import {
                            dll: dll.clone(),
                            name: None,
                            ordinal: Some(ordinal),
                            iat_rva,
                        },
                    )?;
                } else {
                    let hint_name_rva =
                        u32::try_from(value & 0x7fff_ffff).map_err(|_| PeError::BadImports {
                            reason: "hint/name RVA exceeds 32 bits".to_string(),
                        })?;
                    // The first two bytes are the hint; the name follows.
                    let name_rva =
                        hint_name_rva
                            .checked_add(2)
                            .ok_or_else(|| PeError::BadImports {
                                reason: "hint/name string RVA overflow".to_string(),
                            })?;
                    let name =
                        self.read_c_string(name_rva)
                            .map_err(|error| PeError::BadImports {
                                reason: error.to_string(),
                            })?;
                    push_import(
                        &mut imports,
                        &mut decoded_string_bytes,
                        Import {
                            dll: dll.clone(),
                            name: Some(name),
                            ordinal: None,
                            iat_rva,
                        },
                    )?;
                }
            }
            if !terminated {
                return Err(PeError::BadImports {
                    reason: "thunk array is not terminated within 65536 entries".to_string(),
                });
            }
        }
        if !descriptors_terminated {
            return Err(PeError::BadImports {
                reason: "import descriptors are not terminated within the declared directory or 4096 entries"
                    .to_string(),
            });
        }
        Ok(imports)
    }

    fn read_c_string(&self, rva: u32) -> Result<String> {
        const MAX_STRING: usize = 4096;
        let offset = self.rva_range_to_offset(rva, 1)?;
        let tail = self.data.get(offset..).ok_or(PeError::OutOfBounds {
            field: "string RVA",
            offset,
            size: 1,
        })?;
        let tail = &tail[..tail.len().min(MAX_STRING + 1)];
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(PeError::OutOfBounds {
                field: "unterminated or overlong string",
                offset,
                size: MAX_STRING + 1,
            })?;
        // Validate that the terminator and every preceding byte belong to the
        // same header/section range rather than a following section.
        self.read_rva(rva, end + 1)?;
        Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
    }
}

fn push_export(exports: &mut Vec<Export>, string_bytes: &mut usize, export: Export) -> Result<()> {
    if exports.len() >= MAX_DECODED_EXPORTS {
        return Err(PeError::BadExports {
            reason: format!("decoded export budget of {MAX_DECODED_EXPORTS} entries exceeded"),
        });
    }
    let additional = export.name.as_ref().map_or(0, String::len)
        + export.forwarder.as_ref().map_or(0, String::len);
    let total = string_bytes
        .checked_add(additional)
        .ok_or_else(|| PeError::BadExports {
            reason: "decoded export string budget overflow".to_string(),
        })?;
    if total > MAX_DECODED_STRING_BYTES {
        return Err(PeError::BadExports {
            reason: format!(
                "decoded export string budget of {MAX_DECODED_STRING_BYTES} bytes exceeded"
            ),
        });
    }
    exports
        .try_reserve(1)
        .map_err(|error| PeError::BadExports {
            reason: format!("cannot grow export list: {error}"),
        })?;
    exports.push(export);
    *string_bytes = total;
    Ok(())
}

fn push_import(imports: &mut Vec<Import>, string_bytes: &mut usize, import: Import) -> Result<()> {
    if imports.len() >= MAX_DECODED_IMPORTS {
        return Err(PeError::BadImports {
            reason: format!("decoded import budget of {MAX_DECODED_IMPORTS} entries exceeded"),
        });
    }
    let additional = import.dll.len() + import.name.as_ref().map_or(0, String::len);
    let total = string_bytes
        .checked_add(additional)
        .ok_or_else(|| PeError::BadImports {
            reason: "decoded import string budget overflow".to_string(),
        })?;
    if total > MAX_DECODED_STRING_BYTES {
        return Err(PeError::BadImports {
            reason: format!(
                "decoded import string budget of {MAX_DECODED_STRING_BYTES} bytes exceeded"
            ),
        });
    }
    imports
        .try_reserve(1)
        .map_err(|error| PeError::BadImports {
            reason: format!("cannot grow import list: {error}"),
        })?;
    imports.push(import);
    *string_bytes = total;
    Ok(())
}

fn add_offset(base: usize, delta: usize, field: &'static str) -> Result<usize> {
    base.checked_add(delta).ok_or(PeError::OutOfBounds {
        field,
        offset: base,
        size: delta,
    })
}

fn read_array<const N: usize>(data: &[u8], offset: usize, field: &'static str) -> Result<[u8; N]> {
    let end = offset.checked_add(N).ok_or(PeError::OutOfBounds {
        field,
        offset,
        size: N,
    })?;
    let bytes = data.get(offset..end).ok_or(PeError::OutOfBounds {
        field,
        offset,
        size: N,
    })?;
    bytes.try_into().map_err(|_| PeError::OutOfBounds {
        field,
        offset,
        size: N,
    })
}

fn read_u16(data: &[u8], offset: usize, field: &'static str) -> Result<u16> {
    Ok(u16::from_le_bytes(read_array::<2>(data, offset, field)?))
}

fn read_u32(data: &[u8], offset: usize, field: &'static str) -> Result<u32> {
    Ok(u32::from_le_bytes(read_array::<4>(data, offset, field)?))
}

fn read_u64(data: &[u8], offset: usize, field: &'static str) -> Result<u64> {
    Ok(u64::from_le_bytes(read_array::<8>(data, offset, field)?))
}

#[cfg(test)]
mod tests;
