//! Pointer-width detection and pointer-chain resolution.

use crate::profile::profile_scope;
use memdiver_sys::PointerWidth;

use crate::{Address, Error, Process, Result};

impl Process {
    /// Returns the pointer width of the target process.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Query`] when the platform cannot determine the target's
    /// bitness.
    pub fn pointer_width(&self) -> Result<PointerWidth> {
        self.inner.pointer_width().map_err(|source| Error::Query {
            pid: self.pid,
            what: "pointer width",
            source,
        })
    }

    /// Reads a pointer of the given width from `address`.
    ///
    /// # Errors
    ///
    /// Returns the same read errors as [`Process::read_value`].
    pub fn read_pointer(&self, address: Address, width: PointerWidth) -> Result<Address> {
        match width {
            PointerWidth::Bits32 => {
                let value: u32 = self.read_value(address)?;
                Ok(Address::new(u64::from(value)))
            }
            PointerWidth::Bits64 => self.read_value::<u64>(address).map(Address::new),
        }
    }

    /// Resolves a pointer chain.
    ///
    /// `base` is the address of the first pointer slot. For each offset, the
    /// pointer at the current address is read and the offset is added; the last
    /// offset is therefore the final displacement, not another dereference.
    /// An empty slice returns `base` unchanged.
    ///
    /// For example, with `base = module + 0x100` and offsets `[0x10, 0x20]`, the
    /// result is `read_pointer(read_pointer(base) + 0x10) + 0x20`.
    ///
    /// # Errors
    ///
    /// Returns read errors for unreadable slots, [`Error::PointerChainNull`]
    /// when a slot contains a null pointer, and
    /// [`Error::PointerChainOverflow`] when an addition exceeds the target's
    /// pointer width.
    pub fn resolve_pointer_chain(
        &self,
        base: Address,
        offsets: &[u64],
        width: PointerWidth,
    ) -> Result<Address> {
        profile_scope!("Process::resolve_pointer_chain");
        let mut current = base;
        for offset in offsets {
            let pointer = self.read_pointer(current, width)?;
            if pointer.is_null() {
                return Err(Error::PointerChainNull {
                    pid: self.pid,
                    address: current,
                });
            }
            current = checked_pointer_add(width, pointer, *offset).ok_or(
                Error::PointerChainOverflow {
                    pid: self.pid,
                    address: pointer,
                    offset: *offset,
                },
            )?;
        }
        Ok(current)
    }
}

/// Brent's cycle detection for hot linked-node walks.
///
/// It reports a repeated nonzero node within twice the cycle's length without
/// storing every visited node. Zero is the walk terminator and is treated as
/// already seen; callers should stop before recording it.
#[derive(Debug, Clone, Copy)]
pub struct CycleCheck {
    marker: u64,
    span: usize,
    steps: usize,
}

impl CycleCheck {
    /// Creates a detector with no visited nodes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            marker: 0,
            span: 1,
            steps: 0,
        }
    }

    /// Records one nonzero `node`, returning `true` when the walk repeats.
    pub fn repeats(&mut self, node: u64) -> bool {
        if node == self.marker {
            return true;
        }
        self.steps += 1;
        if self.steps == self.span {
            self.marker = node;
            self.span = self.span.saturating_mul(2);
            self.steps = 0;
        }
        false
    }
}

impl Default for CycleCheck {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn checked_pointer_add(
    width: PointerWidth,
    pointer: Address,
    offset: u64,
) -> Option<Address> {
    let limit = match width {
        PointerWidth::Bits32 => u64::from(u32::MAX),
        PointerWidth::Bits64 => u64::MAX,
    };
    pointer
        .get()
        .checked_add(offset)
        .filter(|value| *value <= limit)
        .map(Address::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cycle_check_finds_every_cycle_and_passes_a_chain() {
        let mut check = CycleCheck::new();
        assert!((1..=1000_u64).all(|node| !check.repeats(node)));
        for prefix in 0..20_u64 {
            for cycle in 1..40_u64 {
                let mut check = CycleCheck::new();
                let node = |step: u64| {
                    if step < prefix {
                        step + 1
                    } else {
                        1000 + (step - prefix) % cycle
                    }
                };
                let bound = 2 * prefix.max(cycle) + cycle + 2;
                let found = (0..bound).find(|step| check.repeats(node(*step)));
                let found = found.unwrap_or_else(|| panic!("prefix {prefix} cycle {cycle}"));
                assert!(
                    found >= prefix + cycle,
                    "prefix {prefix} cycle {cycle}: {found}"
                );
            }
        }
    }

    #[test]
    fn pointer_width_bytes() {
        assert_eq!(PointerWidth::Bits32.bytes(), 4);
        assert_eq!(PointerWidth::Bits64.bytes(), 8);
    }

    #[test]
    fn pointer_addition_respects_target_width() {
        assert_eq!(
            checked_pointer_add(PointerWidth::Bits32, Address::new(u64::from(u32::MAX)), 0),
            Some(Address::new(u64::from(u32::MAX)))
        );
        assert_eq!(
            checked_pointer_add(PointerWidth::Bits32, Address::new(u64::from(u32::MAX)), 1),
            None
        );
        assert_eq!(
            checked_pointer_add(PointerWidth::Bits64, Address::new(u64::MAX), 1),
            None
        );
        assert_eq!(
            checked_pointer_add(PointerWidth::Bits64, Address::new(0x1000), 0x20),
            Some(Address::new(0x1020))
        );
    }
}
