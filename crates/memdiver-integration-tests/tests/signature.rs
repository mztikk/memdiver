//! End-to-end tests for signature scanning and resolution.
#![allow(missing_docs, unreachable_pub)]

mod common;

use common::Fixture;
#[cfg(windows)]
use common::{MODULE_SIGNATURE, module_signature_text};
use memdiver::{Pattern, Resolve, SectionFilter, Signature, SignatureError};
#[cfg(windows)]
use memdiver::{SignatureMatch, scan_image};

#[test]
fn public_signature_builders_and_scans_work_without_a_process() {
    let mut data = [0_u8; 8];
    data[1..4].copy_from_slice(&[0xAA, 0xBB, 0xCC]);
    let signature = Signature::parse("unique", "AA BB CC")
        .expect("signature")
        .with_sections(SectionFilter::Data)
        .with_resolve(Resolve::Match)
        .with_expected_rva(0x1234);
    assert_eq!(signature.name(), "unique");
    assert_eq!(signature.expected_rva(), Some(0x1234));
    assert_eq!(signature.sections(), SectionFilter::Data);
    assert_eq!(signature.resolve_rule(), Resolve::Match);
    assert_eq!(signature.pattern().len(), 3);
    assert!(matches!(
        Signature::parse("bad", "GG").expect_err("invalid pattern"),
        SignatureError::InvalidPattern { name, .. } if name == "bad"
    ));

    let built = Signature::new("built", Pattern::exact(&[0xAA, 0xBB, 0xCC]));
    assert_eq!(built.name(), "built");
}

#[cfg(windows)]
#[test]
fn live_module_resolution_matches_offline_file_evidence() {
    let mut fixture = Fixture::spawn();
    let module = fixture
        .process
        .module(&fixture.name())
        .expect("module lookup")
        .expect("fixture module");
    let file = std::fs::read(module.path()).expect("read fixture image");
    let image = memdiver::image::PeImage::parse(&file).expect("parse fixture PE");
    let pattern = Pattern::exact(&MODULE_SIGNATURE);
    let matches = scan_image(&image, &pattern, SectionFilter::Any).expect("offline scan");
    let expected = match matches.as_slice() {
        [
            SignatureMatch {
                rva, file_offset, ..
            },
        ] => {
            assert_ne!(*file_offset, 0);
            *rva
        }
        other => panic!("fixture signature must be unique in its image: {other:?}"),
    };

    let signature = Signature::parse("fixture", &module_signature_text())
        .expect("signature")
        .with_expected_rva(expected);
    let resolved = fixture
        .process
        .resolve_signature_in_module_of(&module, &signature)
        .expect("live resolution");
    assert_eq!(resolved.matched.rva, expected);
    assert_eq!(
        resolved.address,
        module
            .base()
            .checked_add(u64::from(expected))
            .expect("address")
    );
    assert_eq!(resolved.resolved_rva, Some(expected));

    let named = fixture
        .process
        .resolve_signature_in_module(&fixture.name(), &signature)
        .expect("named live resolution");
    assert_eq!(named, resolved);

    let snapshot: memdiver::SignatureSnapshot = fixture
        .process
        .signature_snapshot_of(&module)
        .expect("capture");
    let by_name = fixture
        .process
        .signature_snapshot(&fixture.name())
        .expect("named capture");
    fixture.kill();
    assert_eq!(snapshot.resolve(&signature).unwrap(), resolved);
    assert_eq!(by_name.resolve(&signature).unwrap(), resolved);
    let wrong = signature.clone().with_expected_rva(expected ^ 1);
    assert!(
        matches!(snapshot.resolve(&wrong), Err(memdiver::Error::Signature { source, .. })
        if matches!(source.downcast_ref::<SignatureError>(), Some(SignatureError::UnexpectedRva { .. })))
    );
    assert!(fixture.process.signature_snapshot_of(&module).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn elf_snapshot_preserves_pe_parser_failure() {
    let fixture = Fixture::spawn();
    let module = fixture.process.module(&fixture.name()).unwrap().unwrap();
    let error = fixture
        .process
        .signature_snapshot(&fixture.name())
        .unwrap_err();
    assert!(
        matches!(error, memdiver::Error::SignatureSnapshot { pid, module: name, source }
        if pid == fixture.process.pid() && name == module.name()
        && matches!(source.downcast_ref::<memdiver::image::PeError>(),
            Some(memdiver::image::PeError::BadDosSignature)))
    );
}
