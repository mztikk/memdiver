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
