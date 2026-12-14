//! Tests for PE parsing, using a deterministic synthetic image and optional
//! real game executables when they are available on the host.

use super::*;

const HEADERS_SIZE: usize = 0x400;
const TEXT_RAW: usize = 0x400;
const RDATA_RAW: usize = 0x600;
const RDATA_RVA: usize = 0x2000;
const FILE_SIZE: usize = 0xA00;

fn write_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_str(data: &mut [u8], offset: usize, value: &str) {
    data[offset..offset + value.len()].copy_from_slice(value.as_bytes());
}

/// File offset of an RVA inside `.rdata`.
fn rdata_file(rva: usize) -> usize {
    RDATA_RAW + (rva - RDATA_RVA)
}

/// Builds a minimal but complete PE32 or PE32+ image with exports and imports.
fn fixture(is_64: bool) -> Vec<u8> {
    let mut data = vec![0_u8; FILE_SIZE];
    data[0..2].copy_from_slice(b"MZ");
    write_u32(&mut data, 0x3c, 0x80);
    data[0x80..0x84].copy_from_slice(b"PE\0\0");

    let coff = 0x84;
    write_u16(&mut data, coff, if is_64 { 0x8664 } else { 0x014c });
    write_u16(&mut data, coff + 2, 2); // two sections
    write_u32(&mut data, coff + 4, 0x5f00_0000);
    write_u16(&mut data, coff + 16, if is_64 { 0xF0 } else { 0xE0 });
    write_u16(&mut data, coff + 18, 0x22); // executable image, large address aware

    let optional = coff + 20;
    write_u16(&mut data, optional, if is_64 { 0x020b } else { 0x010b });
    write_u32(&mut data, optional + 16, 0x1000); // entry point
    if is_64 {
        write_u64(&mut data, optional + 24, 0x1_4000_0000);
    } else {
        write_u32(&mut data, optional + 28, 0x0040_0000);
    }
    write_u32(&mut data, optional + 32, 0x1000);
    write_u32(&mut data, optional + 36, 0x200);
    write_u32(&mut data, optional + 56, 0x3000);
    write_u32(&mut data, optional + 60, HEADERS_SIZE as u32);
    write_u16(&mut data, optional + 68, 2); // GUI subsystem
    let (count_offset, directory_offset) = if is_64 { (108, 112) } else { (92, 96) };
    write_u32(&mut data, optional + count_offset, 16);
    write_u32(&mut data, optional + directory_offset, 0x2000); // exports
    write_u32(&mut data, optional + directory_offset + 4, 0x100);
    write_u32(&mut data, optional + directory_offset + 8, 0x2200); // imports
    write_u32(&mut data, optional + directory_offset + 12, 0x28);

    let sections = optional + if is_64 { 0xF0 } else { 0xE0 };
    data[sections..sections + 8].copy_from_slice(b".text\0\0\0");
    write_u32(&mut data, sections + 8, 0x200);
    write_u32(&mut data, sections + 12, 0x1000);
    write_u32(&mut data, sections + 16, 0x200);
    write_u32(&mut data, sections + 20, TEXT_RAW as u32);
    write_u32(&mut data, sections + 36, 0x6000_0020);

    data[sections + 40..sections + 48].copy_from_slice(b".rdata\0\0");
    write_u32(&mut data, sections + 40 + 8, 0x400);
    write_u32(&mut data, sections + 40 + 12, 0x2000);
    write_u32(&mut data, sections + 40 + 16, 0x400);
    write_u32(&mut data, sections + 40 + 20, RDATA_RAW as u32);
    write_u32(&mut data, sections + 40 + 36, 0x4000_0040);

    // Export directory at RVA 0x2000.
    let export_dir = rdata_file(0x2000);
    write_u32(&mut data, export_dir + 12, 0x2060); // DLL name
    write_u32(&mut data, export_dir + 16, 1); // ordinal base
    write_u32(&mut data, export_dir + 20, 3); // number of functions
    write_u32(&mut data, export_dir + 24, 1); // number of names
    write_u32(&mut data, export_dir + 28, 0x2030); // functions
    write_u32(&mut data, export_dir + 32, 0x2040); // names
    write_u32(&mut data, export_dir + 36, 0x2048); // ordinals
    write_u32(&mut data, rdata_file(0x2030), 0x1000);
    write_u32(&mut data, rdata_file(0x2034), 0x1010);
    write_u32(&mut data, rdata_file(0x2038), 0x20A0); // forwarded
    write_u32(&mut data, rdata_file(0x2040), 0x2080); // name RVA
    write_u16(&mut data, rdata_file(0x2048), 0); // name ordinal index
    write_str(&mut data, rdata_file(0x2060), "senloom-fixture.dll\0");
    write_str(&mut data, rdata_file(0x2080), "DirectInput8Create\0");
    write_str(&mut data, rdata_file(0x20A0), "DINPUT8.Forwarded\0");

    // Import directory at RVA 0x2200 (descriptor plus null terminator).
    let imports = rdata_file(0x2200);
    write_u32(&mut data, imports, 0x2260); // OriginalFirstThunk
    write_u32(&mut data, imports + 12, 0x2240); // DLL name
    write_u32(&mut data, imports + 16, 0x2270); // FirstThunk (IAT)
    write_str(&mut data, rdata_file(0x2240), "dinput8.dll\0");
    if is_64 {
        write_u64(&mut data, rdata_file(0x2260), 0x22C0);
    } else {
        write_u32(&mut data, rdata_file(0x2260), 0x22C0);
    }
    write_u16(&mut data, rdata_file(0x22C0), 0); // hint
    write_str(&mut data, rdata_file(0x22C2), "DirectInput8Create\0");

    data
}

#[test]
fn pe_string_terminator_must_be_in_the_same_section() {
    let mut data = fixture(true);
    data[TEXT_RAW..RDATA_RAW].fill(b'x');
    data[RDATA_RAW] = 0;
    let image = PeImage::parse(&data).unwrap();
    assert!(matches!(
        image.read_c_string(0x1000),
        Err(PeError::OutOfBounds { .. })
    ));
    data[RDATA_RAW - 1] = 0;
    let image = PeImage::parse(&data).unwrap();
    assert_eq!(image.read_c_string(0x1000).unwrap(), "x".repeat(511));
}

#[test]
fn parses_pe32_and_pe32_plus_headers() {
    for is_64 in [false, true] {
        let data = fixture(is_64);
        let image = PeImage::parse(&data).unwrap();
        assert_eq!(image.is_64_bit(), is_64);
        assert_eq!(
            image.machine(),
            if is_64 { Machine::Amd64 } else { Machine::I386 }
        );
        assert_eq!(
            image.image_base(),
            if is_64 { 0x1_4000_0000 } else { 0x0040_0000 }
        );
        assert_eq!(image.entry_point(), 0x1000);
        assert_eq!(image.size_of_image(), 0x3000);
        assert_eq!(image.size_of_headers(), 0x400);
        assert_eq!(image.sections().len(), 2);
        assert_eq!(image.sections()[0].name(), ".text");
        assert!(image.sections()[0].is_executable());
        assert!(!image.sections()[1].is_executable());
        assert!(!image.is_dll());
        assert_eq!(image.subsystem(), 2);
    }
}

#[test]
fn translates_rvas_and_sections() {
    let data = fixture(true);
    let image = PeImage::parse(&data).unwrap();
    assert_eq!(image.rva_to_offset(0), Some(0));
    assert_eq!(image.rva_to_offset(0x1000), Some(TEXT_RAW));
    assert_eq!(image.rva_to_offset(0x1010), Some(TEXT_RAW + 0x10));
    assert_eq!(image.rva_to_offset(0x2000), Some(RDATA_RAW));
    assert_eq!(image.rva_to_offset(0x1500), None);
    assert_eq!(image.rva_to_offset(0x9000), None);
    assert_eq!(
        image.section_for_rva(0x2050).map(Section::name),
        Some(".rdata".into())
    );
    assert!(image.read_rva(0x2010, 4).is_ok());
    assert!(image.read_rva(0x2FFC, 8).is_err());
}

#[test]
fn decodes_named_ordinal_and_forwarded_exports() {
    let data = fixture(false);
    let image = PeImage::parse(&data).unwrap();
    let exports = image.exports().unwrap();
    assert_eq!(exports.len(), 3);

    assert_eq!(exports[0].name.as_deref(), Some("DirectInput8Create"));
    assert_eq!(exports[0].ordinal, 1);
    assert_eq!(exports[0].rva, 0x1000);
    assert!(exports[0].forwarder.is_none());

    assert_eq!(exports[1].name, None);
    assert_eq!(exports[1].ordinal, 2);
    assert_eq!(exports[1].rva, 0x1010);

    assert_eq!(exports[2].name, None);
    assert_eq!(exports[2].ordinal, 3);
    assert_eq!(exports[2].forwarder.as_deref(), Some("DINPUT8.Forwarded"));
}

#[test]
fn decodes_imports_for_both_widths() {
    for is_64 in [false, true] {
        let data = fixture(is_64);
        let image = PeImage::parse(&data).unwrap();
        let imports = image.imports().unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].dll, "dinput8.dll");
        assert_eq!(imports[0].name.as_deref(), Some("DirectInput8Create"));
        assert_eq!(imports[0].ordinal, None);
        assert_eq!(imports[0].iat_rva, 0x2270);
    }
}

#[test]
fn rejects_corrupt_headers() {
    let mut data = fixture(true);
    data[0] = b'X';
    assert_eq!(PeImage::parse(&data).unwrap_err(), PeError::BadDosSignature);

    let mut data = fixture(true);
    data[0x80] = b'X';
    assert_eq!(PeImage::parse(&data).unwrap_err(), PeError::BadPeSignature);

    let mut data = fixture(true);
    write_u16(&mut data, 0x84 + 20, 0x9999);
    assert!(matches!(
        PeImage::parse(&data),
        Err(PeError::BadOptionalMagic { magic: 0x9999 })
    ));

    let mut data = fixture(true);
    write_u16(&mut data, 0x84 + 2, 1000);
    assert!(matches!(
        PeImage::parse(&data),
        Err(PeError::InvalidSectionCount { .. })
    ));

    let mut data = fixture(true);
    write_u16(&mut data, 0x84 + 16, 8);
    assert!(matches!(
        PeImage::parse(&data),
        Err(PeError::InvalidOptionalHeaderSize { .. })
    ));
}

#[test]
fn never_panics_on_truncated_input() {
    for is_64 in [false, true] {
        let data = fixture(is_64);
        for length in 0..data.len() {
            let _ = PeImage::parse(&data[..length]);
        }
    }
}

#[test]
fn rejects_bad_export_tables_without_panicking() {
    let mut data = fixture(true);
    // Point the function array outside the image.
    write_u32(&mut data, rdata_file(0x2000) + 28, 0xF000);
    let image = PeImage::parse(&data).unwrap();
    assert!(matches!(image.exports(), Err(PeError::BadExports { .. })));

    let mut data = fixture(true);
    write_u32(&mut data, rdata_file(0x2000) + 24, 0xFFFF_FFFF);
    let image = PeImage::parse(&data).unwrap();
    assert!(image.exports().is_err());
}

/// Reads a real PE executable when the developer provides one, so the parser
/// is exercised against production binaries in addition to the fixture.
#[test]
fn parses_real_pe_executable_when_available() {
    let Ok(path) = std::env::var("MEMDIVER_TEST_PE") else {
        return;
    };
    let data = std::fs::read(&path).unwrap();
    let image = PeImage::parse(&data).unwrap();
    assert!(image.size_of_image() > 0);
    assert!(!image.sections().is_empty());
    let imports = image.imports().unwrap();
    assert!(!imports.is_empty());
    for export in image.exports().unwrap() {
        assert!(!export.name.as_deref().unwrap_or_default().is_empty() || export.ordinal > 0);
    }
    for relocation in image.base_relocations().unwrap() {
        assert!(
            relocation.rva as usize + relocation.kind.width() <= image.size_of_image() as usize
        );
    }
}

fn loaded_fixture(is_64: bool) -> Vec<u8> {
    let file = fixture(is_64);
    let image = PeImage::parse(&file).expect("file fixture");
    let mut loaded = vec![0; image.size_of_image() as usize];
    let headers = image.size_of_headers() as usize;
    loaded[..headers].copy_from_slice(&file[..headers]);
    for section in image.sections() {
        let raw = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        let rva = section.virtual_address as usize;
        loaded[rva..rva + size].copy_from_slice(&file[raw..raw + size]);
    }
    loaded
}

#[test]
fn loaded_layout_translates_and_decodes_rvas() {
    for is_64 in [false, true] {
        let loaded = loaded_fixture(is_64);
        let image = PeImage::parse_with_layout(&loaded, ImageLayout::Loaded).expect("loaded image");
        assert_eq!(image.layout(), ImageLayout::Loaded);
        assert_eq!(image.optional_magic(), if is_64 { 0x20b } else { 0x10b });
        assert_eq!(image.rva_to_offset(0x2000), Some(0x2000));
        assert_eq!(image.read_rva(0x2010, 4).expect("loaded bytes").len(), 4);
        assert_eq!(image.exports().expect("loaded exports").len(), 3);
        let imports = image.imports().expect("loaded imports");
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].iat_rva, 0x2270);
    }
}

#[test]
fn decodes_imports_by_ordinal() {
    let mut data = fixture(false);
    write_u32(&mut data, rdata_file(0x2260), 0x8000_0007);
    let image = PeImage::parse(&data).expect("image");
    let imports = image.imports().expect("ordinal import");
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].name, None);
    assert_eq!(imports[0].ordinal, Some(7));
    assert_eq!(imports[0].iat_rva, 0x2270);
}

#[test]
fn section_raw_loaded_and_scan_helpers_match_consumers() {
    let data = fixture(false);
    let image = PeImage::parse(&data).expect("image");
    let text = &image.sections()[0];
    assert_eq!(text.loaded_size(), 0x200);
    assert_eq!(text.scan_len(), 0x200);
    assert_eq!(text.raw_bytes(&data).expect("raw text").len(), 0x200);
    assert!(text.is_executable());
    assert!(!text.is_writable_data());

    let mut data_section = text.clone();
    data_section.virtual_size = 0x100;
    data_section.size_of_raw_data = 0x180;
    data_section.characteristics = 0xC000_0040;
    assert_eq!(data_section.loaded_size(), 0x180);
    assert_eq!(data_section.scan_len(), 0x100);
    assert!(data_section.is_writable_data());
    data_section.virtual_size = 0;
    assert_eq!(data_section.scan_len(), 0x180);
    assert_eq!(
        data_section
            .raw_bytes(&data[..0x410])
            .expect("clamped")
            .len(),
        0x10
    );
}

#[test]
fn ranges_cannot_cross_section_or_raw_data_boundaries() {
    for layout in [ImageLayout::File, ImageLayout::Loaded] {
        let bytes = match layout {
            ImageLayout::File => fixture(false),
            ImageLayout::Loaded => loaded_fixture(false),
        };
        let image = PeImage::parse_with_layout(&bytes, layout).expect("image");
        assert!(image.read_rva(0x11F8, 16).is_err());
        assert!(image.read_rva(0x23F8, 16).is_err());
        assert!(image.read_rva(0x3FFC, 8).is_err());
    }
}

#[test]
fn directories_are_bounded_by_the_optional_header() {
    let mut data = fixture(true);
    let optional = 0x98;
    let old_table = optional + 0xF0;
    let new_table = optional + 112;
    write_u16(&mut data, 0x84 + 16, 112);
    let (left, right) = data.split_at_mut(old_table);
    right[..80].copy_from_slice(&left[new_table..new_table + 80]);
    let image = PeImage::parse(&data).expect("short optional header");
    assert_eq!(image.sections().len(), 2);
    assert_eq!(image.directory(0), None);
}

#[test]
fn rejects_zero_sections_and_hostile_rvas() {
    let mut data = fixture(false);
    write_u16(&mut data, 0x84 + 2, 0);
    assert!(matches!(
        PeImage::parse(&data),
        Err(PeError::InvalidSectionCount { count: 0 })
    ));

    let mut data = fixture(false);
    write_u32(&mut data, 0x3c, u32::MAX);
    assert!(PeImage::parse(&data).is_err());

    let mut data = fixture(false);
    write_u32(&mut data, rdata_file(0x2200), u32::MAX - 8);
    let image = PeImage::parse(&data).expect("headers");
    assert!(image.imports().is_err());

    let mut data = fixture(false);
    write_u32(&mut data, rdata_file(0x2000) + 16, u32::MAX);
    let image = PeImage::parse(&data).expect("headers");
    assert!(image.exports().is_err());
}

#[test]
fn deterministic_hostile_mutations_never_panic() {
    let mut state = 0xC001_D00Du32;
    for case in 0..128 {
        let mut data = fixture(case % 2 == 0);
        for _ in 0..12 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let index = state as usize % data.len();
            data[index] = (state >> 24) as u8;
        }
        if let Ok(image) = PeImage::parse(&data) {
            let _ = image.exports();
            let _ = image.imports();
        }
    }
}

#[test]
fn exposes_all_header_metadata_and_directory_state() {
    let data = fixture(true);
    let image = PeImage::parse(&data).expect("image");
    assert_eq!(image.bytes(), data);
    assert_eq!(image.machine().raw(), 0x8664);
    assert_eq!(image.machine().to_string(), "amd64");
    assert_eq!(Machine::Other(0xAA64).raw(), 0xAA64);
    assert_eq!(Machine::Other(0xAA64).to_string(), "machine(0xaa64)");
    assert_eq!(image.timestamp(), 0x5F00_0000);
    assert_eq!(image.characteristics(), 0x22);
    assert_eq!(image.section_alignment(), 0x1000);
    assert_eq!(image.file_alignment(), 0x200);
    assert_eq!(image.checksum(), 0);
    assert_eq!(image.dll_characteristics(), 0);
    assert!(!image.is_dll());
    assert_eq!(image.export_directory().expect("exports").rva, 0x2000);
    assert_eq!(image.import_directory().expect("imports").rva, 0x2200);
    assert!(
        image
            .export_directory()
            .is_some_and(|directory| !directory.is_empty())
    );
    assert!(DataDirectory { rva: 0, size: 4 }.is_empty());
    assert_eq!(image.directory(15), Some(DataDirectory { rva: 0, size: 0 }));
    assert_eq!(image.directory(16), None);
}

#[test]
fn unterminated_import_descriptors_are_an_error() {
    let mut data = fixture(false);
    let optional = 0x98;
    write_u32(&mut data, optional + 96 + 12, 20);
    let image = PeImage::parse(&data).expect("headers");
    assert!(matches!(image.imports(), Err(PeError::BadImports { .. })));
}

#[test]
fn excessive_repeated_import_descriptors_are_fail_closed() {
    let mut data = fixture(false);
    let optional = 0x98;
    let sections = optional + 0xE0 + 40;
    let raw_size = 0x17000usize;
    data.resize(RDATA_RAW + raw_size, 0);
    write_u32(&mut data, sections + 8, raw_size as u32);
    write_u32(&mut data, sections + 16, raw_size as u32);
    write_u32(
        &mut data,
        optional + 96 + 12,
        ((MAX_IMPORT_DESCRIPTORS + 1) * 20) as u32,
    );
    write_str(&mut data, rdata_file(0x18000), "budget.dll\0");
    for index in 0..=MAX_IMPORT_DESCRIPTORS {
        let descriptor = rdata_file(0x2200 + index * 20);
        write_u32(&mut data, descriptor, 0x18020);
        write_u32(&mut data, descriptor + 12, 0x18000);
        write_u32(&mut data, descriptor + 16, 0x18020);
    }
    let image = PeImage::parse(&data).expect("headers");
    assert!(matches!(image.imports(), Err(PeError::BadImports { .. })));
}

#[test]
fn decoded_export_string_budget_rejects_repeated_names() {
    let mut exports = Vec::new();
    let mut string_bytes = 0;
    let export = Export {
        name: Some("x".repeat(4096)),
        ordinal: 1,
        rva: 0x1000,
        forwarder: None,
    };
    let mut error = None;
    for _ in 0..=(MAX_DECODED_STRING_BYTES / 4096) {
        if let Err(source) = push_export(&mut exports, &mut string_bytes, export.clone()) {
            error = Some(source);
            break;
        }
    }
    assert!(matches!(error, Some(PeError::BadExports { .. })));
    assert!(exports.len() <= MAX_DECODED_STRING_BYTES / 4096);
    assert!(string_bytes <= MAX_DECODED_STRING_BYTES);
}

#[test]
fn decoded_import_item_budget_rejects_repeated_thunks() {
    let mut imports = Vec::new();
    let mut string_bytes = 0;
    let import = Import {
        dll: String::new(),
        name: None,
        ordinal: Some(7),
        iat_rva: 0x2000,
    };
    for _ in 0..MAX_DECODED_IMPORTS {
        push_import(&mut imports, &mut string_bytes, import.clone()).expect("within budget");
    }
    assert!(matches!(
        push_import(&mut imports, &mut string_bytes, import),
        Err(PeError::BadImports { .. })
    ));
    assert_eq!(imports.len(), MAX_DECODED_IMPORTS);
}

/// Offset of the optional header in [`fixture`].
const OPTIONAL: usize = 0x98;
const RELOC_RAW: usize = 0xA00;
const RELOC_RVA: u32 = 0x3000;
const HIGHLOW: u16 = 3 << 12;
const DIR64: u16 = 10 << 12;
/// Absolute addresses written into the relocated fixture, as (RVA, offset of
/// the target from the preferred base).
const RELOCATED_FIELDS: [(usize, u64); 3] = [(0x1004, 0x2010), (0x10F0, 0x1000), (0x2100, 0x2080)];

fn preferred_base(is_64: bool) -> u64 {
    if is_64 { 0x1_4000_0000 } else { 0x0040_0000 }
}

fn file_offset(rva: usize) -> usize {
    if rva < RDATA_RVA {
        TEXT_RAW + (rva - 0x1000)
    } else {
        rdata_file(rva)
    }
}

/// The relocation blocks of [`relocated_fixture`]: one per section, the second
/// padded with an `ABSOLUTE` entry.
fn fixture_blocks(is_64: bool) -> Vec<(u32, Vec<u16>)> {
    let kind = if is_64 { DIR64 } else { HIGHLOW };
    vec![
        (0x1000, vec![kind | 0x004, kind | 0x0F0]),
        (0x2000, vec![kind | 0x100, 0]),
    ]
}

/// [`fixture`] plus a `.reloc` section at RVA 0x3000 holding `blocks`, and an
/// absolute address in each of [`RELOCATED_FIELDS`].
fn relocated_fixture(is_64: bool, blocks: &[(u32, Vec<u16>)]) -> Vec<u8> {
    let mut data = fixture(is_64);
    data.resize(RELOC_RAW + 0x200, 0);
    let sections = OPTIONAL + if is_64 { 0xF0 } else { 0xE0 };
    let reloc = sections + 80;
    data[reloc..reloc + 8].copy_from_slice(b".reloc\0\0");
    write_u32(&mut data, reloc + 8, 0x200);
    write_u32(&mut data, reloc + 12, RELOC_RVA);
    write_u32(&mut data, reloc + 16, 0x200);
    write_u32(&mut data, reloc + 20, RELOC_RAW as u32);
    write_u32(&mut data, reloc + 36, 0x4200_0040);
    write_u16(&mut data, 0x84 + 2, 3);
    write_u32(&mut data, OPTIONAL + 56, 0x4000);
    let mut table = RELOC_RAW;
    for (page, entries) in blocks {
        write_u32(&mut data, table, *page);
        write_u32(&mut data, table + 4, (8 + entries.len() * 2) as u32);
        for (index, entry) in entries.iter().enumerate() {
            write_u16(&mut data, table + 8 + index * 2, *entry);
        }
        table += 8 + entries.len() * 2;
    }
    set_relocation_directory(&mut data, is_64, RELOC_RVA, (table - RELOC_RAW) as u32);
    for (rva, target) in RELOCATED_FIELDS {
        let address = preferred_base(is_64) + target;
        if is_64 {
            write_u64(&mut data, file_offset(rva), address);
        } else {
            write_u32(&mut data, file_offset(rva), address as u32);
        }
    }
    data
}

fn set_relocation_directory(data: &mut [u8], is_64: bool, rva: u32, size: u32) {
    let directories = OPTIONAL + if is_64 { 112 } else { 96 };
    write_u32(data, directories + 5 * 8, rva);
    write_u32(data, directories + 5 * 8 + 4, size);
}

/// A loaded-layout copy of an image built by this module.
fn loaded_copy(file: &[u8]) -> Vec<u8> {
    let image = PeImage::parse(file).expect("file image");
    let mut loaded = vec![0; image.size_of_image() as usize];
    let headers = image.size_of_headers() as usize;
    loaded[..headers].copy_from_slice(&file[..headers]);
    for section in image.sections() {
        let raw = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        let rva = section.virtual_address as usize;
        loaded[rva..rva + size].copy_from_slice(&file[raw..raw + size]);
    }
    loaded
}

fn relocation_error(result: Result<Vec<u8>>) -> String {
    match result {
        Err(PeError::BadRelocations { reason }) => reason,
        other => panic!("expected a relocation error, got {other:?}"),
    }
}

#[test]
fn decodes_base_relocations_for_both_widths() {
    for is_64 in [false, true] {
        let data = relocated_fixture(is_64, &fixture_blocks(is_64));
        let image = PeImage::parse(&data).expect("image");
        let directory = image.base_relocation_directory().expect("directory");
        assert_eq!((directory.rva, directory.size), (RELOC_RVA, 24));
        let kind = if is_64 {
            RelocationKind::Dir64
        } else {
            RelocationKind::HighLow
        };
        let expected: Vec<BaseRelocation> = RELOCATED_FIELDS
            .iter()
            .map(|&(rva, _)| BaseRelocation {
                rva: rva as u32,
                kind,
            })
            .collect();
        assert_eq!(image.base_relocations().expect("relocations"), expected);
        assert_eq!(kind.width(), if is_64 { 8 } else { 4 });
    }
}

#[test]
fn relocated_reads_reproduce_the_loader_at_any_base() {
    for is_64 in [false, true] {
        let file = relocated_fixture(is_64, &fixture_blocks(is_64));
        let loaded = loaded_copy(&file);
        let width = if is_64 { 8 } else { 4 };
        let preferred = preferred_base(is_64);
        for (bytes, layout) in [(&file, ImageLayout::File), (&loaded, ImageLayout::Loaded)] {
            let image = PeImage::parse_with_layout(bytes, layout).expect("image");
            let mut bases = vec![preferred + 0x0010_0000, preferred - 0x0001_0000];
            if is_64 {
                // A difference that changes the high 32 bits of a DIR64 field.
                bases.push(0x7ff7_8b3e_0000);
            }
            for load_base in bases {
                for (start, length) in [(0x1000_u32, 0x200_usize), (0x2000, 0x400)] {
                    let original = image.read_rva(start, length).expect("original");
                    let relocated = image
                        .read_rva_relocated(start, length, load_base)
                        .expect("relocated");
                    let mut expected = original.to_vec();
                    for (rva, target) in RELOCATED_FIELDS {
                        let Some(at) = rva.checked_sub(start as usize).filter(|at| *at < length)
                        else {
                            continue;
                        };
                        let address = (load_base + target).to_le_bytes();
                        expected[at..at + width].copy_from_slice(&address[..width]);
                    }
                    assert_eq!(
                        relocated, expected,
                        "{layout:?} 0x{start:x} at 0x{load_base:x}"
                    );
                    assert_ne!(relocated, original);
                }
            }
            // At the preferred base nothing changes.
            assert_eq!(
                image
                    .read_rva_relocated(0x1000, 0x200, preferred)
                    .expect("preferred"),
                image.read_rva(0x1000, 0x200).expect("original")
            );
        }
    }
}

#[test]
fn a_range_receives_only_its_share_of_a_straddling_field() {
    let file = relocated_fixture(false, &fixture_blocks(false));
    let image = PeImage::parse(&file).expect("image");
    let patched = (0x0050_0000_u32 + 0x2010).to_le_bytes();
    // The field at 0x1004 covers 0x1004..0x1008.
    let tail = image
        .read_rva_relocated(0x1006, 4, 0x0050_0000)
        .expect("tail");
    assert_eq!(tail[..2], patched[2..]);
    assert_eq!(tail[2..], *image.read_rva(0x1008, 2).expect("after"));
    assert_ne!(tail, *image.read_rva(0x1006, 4).expect("file"));
    // Five bytes reach 0x1006, the first byte the base difference changes.
    let head = image
        .read_rva_relocated(0x1002, 5, 0x0050_0000)
        .expect("head");
    assert_eq!(head[..2], *image.read_rva(0x1002, 2).expect("before"));
    assert_eq!(head[2..], patched[..3]);
    assert_ne!(head, *image.read_rva(0x1002, 5).expect("file"));
    // A range that ends where a field starts, or starts where one ends, is unchanged.
    assert_eq!(
        image
            .read_rva_relocated(0x1000, 4, 0x0050_0000)
            .expect("before"),
        image.read_rva(0x1000, 4).expect("original")
    );
    assert_eq!(
        image
            .read_rva_relocated(0x1008, 4, 0x0050_0000)
            .expect("after"),
        image.read_rva(0x1008, 4).expect("original")
    );
    assert!(
        image
            .read_rva_relocated(0x1008, 0, 0x0050_0000)
            .expect("empty")
            .is_empty()
    );
}

#[test]
fn images_without_relocations_move_only_when_not_stripped() {
    let data = fixture(false);
    let image = PeImage::parse(&data).expect("image");
    assert_eq!(image.base_relocation_directory(), None);
    assert!(image.base_relocations().expect("none").is_empty());
    assert_eq!(
        image
            .read_rva_relocated(0x2000, 16, 0x0050_0000)
            .expect("unchanged"),
        image.read_rva(0x2000, 16).expect("original")
    );

    for is_64 in [false, true] {
        let mut data = relocated_fixture(is_64, &fixture_blocks(is_64));
        write_u16(&mut data, 0x84 + 18, 0x23); // IMAGE_FILE_RELOCS_STRIPPED
        let image = PeImage::parse(&data).expect("image");
        let preferred = preferred_base(is_64);
        assert!(matches!(
            image.read_rva_relocated(0x1000, 16, preferred + 0x10_0000),
            Err(PeError::CannotRelocate { load_base, .. }) if load_base == preferred + 0x10_0000
        ));
        assert_eq!(
            image
                .read_rva_relocated(0x1000, 16, preferred)
                .expect("preferred"),
            image.read_rva(0x1000, 16).expect("original")
        );
    }

    let data = relocated_fixture(false, &fixture_blocks(false));
    let image = PeImage::parse(&data).expect("image");
    let error = image
        .read_rva_relocated(0x1000, 16, 0x1_0000_0000)
        .expect_err("PE32 base above 4 GiB");
    assert!(matches!(
        error,
        PeError::CannotRelocate {
            load_base: 0x1_0000_0000,
            ..
        }
    ));
    assert!(error.to_string().contains("0x100000000"), "{error}");
}

#[test]
fn malformed_relocation_tables_fail_closed() {
    let base = 0x0050_0000;
    let read = |data: &[u8]| {
        let image = PeImage::parse(data).expect("headers");
        let listed = image.base_relocations();
        let read = image.read_rva_relocated(0x1000, 0x10, base);
        (listed, read)
    };
    let both_fail = |data: &[u8], needle: &str| {
        let (listed, ranged) = read(data);
        for (what, reason) in [
            (
                "list",
                match listed {
                    Err(PeError::BadRelocations { reason }) => reason,
                    other => panic!("list: expected a relocation error, got {other:?}"),
                },
            ),
            ("range", relocation_error(ranged)),
        ] {
            assert!(
                reason.contains(needle),
                "{what}: {reason:?} lacks {needle:?}"
            );
        }
    };

    // Block sizes: odd, below the header, past the table.
    for (size, needle) in [
        (13_u32, "declares size 13"),
        (4, "declares size 4"),
        (40, "declares size 40"),
    ] {
        let mut data = relocated_fixture(false, &fixture_blocks(false));
        write_u32(&mut data, RELOC_RAW + 4, size);
        both_fail(&data, needle);
    }
    // A table that ends inside a block header.
    let mut data = relocated_fixture(false, &fixture_blocks(false));
    set_relocation_directory(&mut data, false, RELOC_RVA, 28);
    write_u32(&mut data, RELOC_RAW + 24, 0x5000);
    both_fail(&data, "truncated block header");
    // A table that is not file-backed.
    let mut data = relocated_fixture(false, &fixture_blocks(false));
    set_relocation_directory(&mut data, false, RELOC_RVA + 0x1F0, 0x20);
    both_fail(&data, "table:");
    // Types this parser does not apply.
    both_fail(
        &relocated_fixture(false, &[(0x1000, vec![(5 << 12) | 0x004, 0])]),
        "unsupported relocation type 5 at RVA 0x1004",
    );
    both_fail(
        &relocated_fixture(false, &[(0x1000, vec![DIR64 | 0x004, 0])]),
        "DIR64 relocation at RVA 0x1004 in a PE32 image",
    );
    // A field past the image's end.
    let data = relocated_fixture(
        false,
        &[
            (0x1000, vec![HIGHLOW | 0x004, 0]),
            (0x3000, vec![HIGHLOW | 0xFFE, 0]),
        ],
    );
    let image = PeImage::parse(&data).expect("headers");
    assert!(
        matches!(image.base_relocations(), Err(PeError::BadRelocations { reason }) if reason.contains("0x3ffe lies outside the image"))
    );

    // Fields that overlap or repeat compound in the loader; both are refused
    // where they meet the range.
    for entries in [
        vec![HIGHLOW | 0x004, HIGHLOW | 0x006],
        vec![HIGHLOW | 0x004, HIGHLOW | 0x004],
    ] {
        let data = relocated_fixture(false, &[(0x1000, entries)]);
        let image = PeImage::parse(&data).expect("headers");
        assert_eq!(image.base_relocations().expect("listed").len(), 2);
        assert!(relocation_error(image.read_rva_relocated(0x1000, 0x10, base)).contains("overlap"));
        // A range that does not reach them is unaffected.
        assert!(image.read_rva_relocated(0x1100, 0x10, base).is_ok());
    }

    // A field outside the range that overlaps one reaching into it changes
    // that field's bytes in the loader, so it is refused too.
    let data = relocated_fixture(false, &[(0x1000, vec![HIGHLOW | 0x001, HIGHLOW | 0x004])]);
    let image = PeImage::parse(&data).expect("headers");
    assert!(relocation_error(image.read_rva_relocated(0x1006, 4, base)).contains("overlap"));
    assert!(relocation_error(image.read_rva_relocated(0x1000, 2, base)).contains("overlap"));
    assert!(image.read_rva_relocated(0x100F, 4, base).is_ok());

    // A relocated field that straddles the end of its section's file data.
    let mut data = relocated_fixture(false, &[(0x1000, vec![HIGHLOW | 0x1FE, 0])]);
    let text = OPTIONAL + 0xE0;
    write_u32(&mut data, text + 8, 0x300);
    let image = PeImage::parse(&data).expect("headers");
    assert!(
        relocation_error(image.read_rva_relocated(0x11FC, 4, base))
            .contains("relocated field at RVA 0x11fe")
    );
}

#[test]
fn a_zero_sized_block_ends_the_table() {
    for is_64 in [false, true] {
        let mut data = relocated_fixture(is_64, &fixture_blocks(is_64));
        // Zero the second block's size: it and everything after it are padding.
        write_u32(&mut data, RELOC_RAW + 12 + 4, 0);
        write_u16(&mut data, RELOC_RAW + 12 + 8, 0xFFFF);
        let image = PeImage::parse(&data).expect("image");
        let listed = image.base_relocations().expect("relocations");
        assert_eq!(
            listed
                .iter()
                .map(|relocation| relocation.rva)
                .collect::<Vec<_>>(),
            [0x1004, 0x10F0]
        );
        let preferred = preferred_base(is_64);
        assert_eq!(
            image
                .read_rva_relocated(0x2100, 4, preferred + 0x10_0000)
                .expect("unrelocated"),
            image.read_rva(0x2100, 4).expect("original")
        );
    }
}

#[test]
fn decoded_relocation_budget_is_enforced() {
    let mut relocations = Vec::new();
    let relocation = BaseRelocation {
        rva: 0x1000,
        kind: RelocationKind::HighLow,
    };
    for _ in 0..relocations::MAX_DECODED_RELOCATIONS {
        relocations::push_relocation(&mut relocations, relocation).expect("within budget");
    }
    assert!(matches!(
        relocations::push_relocation(&mut relocations, relocation),
        Err(PeError::BadRelocations { .. })
    ));
    assert_eq!(relocations.len(), relocations::MAX_DECODED_RELOCATIONS);
}

#[test]
fn hostile_relocation_tables_never_panic() {
    let mut state = 0x5EED_1234u32;
    for case in 0..256 {
        let is_64 = case % 2 == 0;
        let mut data = relocated_fixture(is_64, &fixture_blocks(is_64));
        for _ in 0..6 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            // Mutate the table, the directory entry or the relocated fields.
            let index = match state % 3 {
                0 => RELOC_RAW + (state >> 8) as usize % 32,
                1 => OPTIONAL + if is_64 { 112 } else { 96 } + 40 + (state >> 8) as usize % 8,
                _ => TEXT_RAW + (state >> 8) as usize % 0x200,
            };
            data[index] = (state >> 24) as u8;
        }
        if let Ok(image) = PeImage::parse(&data) {
            let _ = image.base_relocations();
            for (start, length) in [(0x1000, 0x200), (0x2000, 0x400), (0x3000, 0x20)] {
                let _ = image.read_rva_relocated(start, length, 0x0123_0000);
                let _ = image.read_rva_relocated(start, length, u64::MAX);
            }
        }
    }
}
