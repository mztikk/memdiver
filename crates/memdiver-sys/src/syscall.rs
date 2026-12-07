//! Pure parsing helpers shared by the Windows direct-syscall backend and host tests.

/// Extracts the service number from a standard Windows x64 `Nt*` stub.
///
/// Both native Windows and Wine start with `mov r10, rcx; mov eax, imm32`.
/// Later instructions can select between `syscall` and `int 0x2e`, so only the
/// SSN-bearing prefix is relevant here. A hooked or unrecognized prefix is
/// rejected instead of guessing a service number.
#[cfg(any(test, target_arch = "x86_64"))]
pub(crate) fn parse_x64_ssn(stub: &[u8]) -> Option<u32> {
    if stub.get(..4)? != [0x4c, 0x8b, 0xd1, 0xb8] {
        return None;
    }
    Some(u32::from_le_bytes(stub.get(4..8)?.try_into().ok()?))
}

/// Extracts the service number from a 32-bit `Nt*` stub.
///
/// Native x86 and Wine i386 stubs begin with `mov eax, imm32`. Their following
/// userland dispatch instructions differ, but the SSN table is shared with the
/// x64 Wine backend used by the transition.
#[cfg(any(test, target_arch = "x86"))]
pub(crate) fn parse_x86_ssn(stub: &[u8]) -> Option<u32> {
    if stub.first() != Some(&0xb8) {
        return None;
    }
    Some(u32::from_le_bytes(stub.get(1..5)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{parse_x64_ssn, parse_x86_ssn};

    #[test]
    fn parses_native_and_wine_shaped_stubs() {
        let stub = [
            0x4c, 0x8b, 0xd1, 0xb8, 0x3f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3,
        ];
        assert_eq!(parse_x64_ssn(&stub), Some(0x3f));
        assert_eq!(parse_x64_ssn(&stub), Some(63));
    }

    #[test]
    fn rejects_truncated_and_hooked_prefixes() {
        let valid = [
            0x4c, 0x8b, 0xd1, 0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3,
        ];
        for end in 0..8 {
            assert_eq!(parse_x64_ssn(&valid[..end]), None, "length {end}");
        }

        let mut hooked = valid;
        hooked[0] = 0xe9;
        assert_eq!(parse_x64_ssn(&hooked), None);
    }

    #[test]
    fn parses_i386_mov_eax_stubs() {
        assert_eq!(
            parse_x86_ssn(&[0xb8, 0x3f, 0, 0, 0, 0xba, 0x00, 0x10, 0x00, 0x00]),
            Some(0x3f)
        );
        assert_eq!(
            parse_x86_ssn(&[0xb8, 0x5a, 0, 0, 0, 0x64, 0xff, 0x15, 0xc0, 0, 0, 0]),
            Some(0x5a)
        );
        for end in 0..5 {
            assert_eq!(parse_x86_ssn(&[0xb8, 0x3f, 0, 0, 0][..end]), None);
        }
        assert_eq!(parse_x86_ssn(&[0xe9, 0x3f, 0, 0, 0]), None);
    }

    #[test]
    fn accepts_native_alternate_syscall_dispatch_suffixes() {
        let suffixes = [[0x0f, 0x05, 0xc3], [0xf6, 0x04, 0x25], [0xcd, 0x2e, 0xc3]];
        for suffix in suffixes {
            let mut stub = [0x4c, 0x8b, 0xd1, 0xb8, 0x5a, 0, 0, 0, 0, 0, 0];
            stub[8..].copy_from_slice(&suffix);
            assert_eq!(parse_x64_ssn(&stub), Some(0x5a));
        }
    }
}
