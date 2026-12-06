//! End-to-end check that relocated reads of a module file reproduce the bytes
//! the Windows loader mapped.
#![allow(missing_docs, unreachable_pub)]

mod common;

#[cfg(windows)]
use common::Fixture;

/// `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_DISCARDABLE`: sections the
/// program may change after loading, or that need not stay mapped.
#[cfg(windows)]
const UNSTABLE: u32 = 0x8000_0000 | 0x0200_0000;

/// The fixture's own module file, read at its live base, equals its mapped
/// read-only sections: every relocated field, and a window around the first.
#[cfg(windows)]
#[test]
fn relocated_file_reads_match_the_live_module() {
    use memdiver::image::PeImage;

    let fixture = Fixture::spawn();
    let module = fixture
        .process
        .module(&fixture.name())
        .expect("module lookup")
        .expect("fixture module");
    let file = std::fs::read(module.path()).expect("read fixture image");
    let image = PeImage::parse(&file).expect("parse fixture PE");
    let base = module.base();
    // x86 code carries absolute addresses; x86-64 code is RIP-relative, so its
    // relocated fields are in read-only data.
    let code: Vec<_> = image
        .base_relocations()
        .expect("fixture relocations")
        .into_iter()
        .filter(|relocation| {
            image
                .section_for_rva(relocation.rva)
                .is_some_and(|section| section.characteristics & UNSTABLE == 0)
        })
        .collect();
    assert!(
        !code.is_empty(),
        "the fixture's read-only sections carry no base relocations"
    );
    let moved = base.get() != image.image_base();
    let mut changed = 0;
    for relocation in &code {
        let width = relocation.kind.width();
        let expected = image
            .read_rva_relocated(relocation.rva, width, base.get())
            .expect("relocated field");
        let live = fixture
            .process
            .read_bytes(
                base.checked_add(u64::from(relocation.rva))
                    .expect("field address"),
                width,
            )
            .expect("live field");
        assert_eq!(
            live, expected,
            "field at RVA 0x{:x} with the module at {base}",
            relocation.rva
        );
        if expected != image.read_rva(relocation.rva, width).expect("file field") {
            changed += 1;
        }
    }
    // A moved module must show the relocation applied; one at its preferred
    // base must show the file bytes unchanged.
    assert_eq!(
        changed > 0,
        moved,
        "{changed} of {} fields changed with the module at {base} (preferred 0x{:x})",
        code.len(),
        image.image_base()
    );
    eprintln!(
        "module at {base}, preferred 0x{:x}: {} relocated fields checked, {changed} changed",
        image.image_base(),
        code.len()
    );
    // A 256-byte window of the same section around the first relocated field,
    // including bytes no relocation touches.
    let section = image.section_for_rva(code[0].rva).expect("code section");
    let section_end = section.virtual_address + section.size_of_raw_data.min(section.virtual_size);
    let start = code[0].rva.saturating_sub(128).max(section.virtual_address);
    let length = (section_end - start).min(256) as usize;
    let expected = image
        .read_rva_relocated(start, length, base.get())
        .expect("relocated window");
    let live = fixture
        .process
        .read_bytes(
            base.checked_add(u64::from(start)).expect("window address"),
            length,
        )
        .expect("live window");
    assert_eq!(live, expected, "window at RVA 0x{start:x}");
}
