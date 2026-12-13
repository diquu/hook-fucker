#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetKind {
    Direct,
    IndirectSlot,
    Absolute,
    Unresolved,
}

#[derive(Debug)]
pub struct HookMatch {
    pub severity: &'static str,
    pub description: &'static str,
    pub offset: usize,
    pub target: Option<u64>,
    pub target_kind: TargetKind,
}

pub fn inspect_at(bytes: &[u8], address: u64) -> Vec<HookMatch> {
    let mut hits = Vec::new();

    if bytes.len() >= 5 && bytes[0] == 0xE9 {
        let rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description:
                "Relative near jump at executable-region start; possible inline redirection",
            offset: 0,
            target: Some(address.wrapping_add(5).wrapping_add(rel as u64)),
            target_kind: TargetKind::Direct,
        });
    } else if bytes.len() >= 6 && bytes[0..2] == [0xFF, 0x25] {
        let disp = i32::from_le_bytes(bytes[2..6].try_into().unwrap()) as i64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description:
                "RIP-relative indirect jump at executable-region start; possible trampoline",
            offset: 0,
            target: Some(address.wrapping_add(6).wrapping_add(disp as u64)),
            target_kind: TargetKind::IndirectSlot,
        });
    } else if bytes.len() >= 12 && bytes[0..2] == [0x48, 0xB8] && bytes[10..12] == [0xFF, 0xE0] {
        let target = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "MOV RAX, immediate; JMP RAX trampoline pattern",
            offset: 0,
            target: Some(target),
            target_kind: TargetKind::Absolute,
        });
    } else if bytes.len() >= 2 && bytes[0..2] == [0xFF, 0xE0] {
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "Indirect JMP RAX at executable-region start; destination unresolved",
            offset: 0,
            target: None,
            target_kind: TargetKind::Unresolved,
        });
    }

    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_jump() {
        let hits = inspect_at(&[0xE9, 5, 0, 0, 0], 0x1000);
        assert_eq!(hits[0].target, Some(0x100A));
        assert_eq!(hits[0].target_kind, TargetKind::Direct);
    }

    #[test]
    fn identifies_rip_relative_pointer_slot_not_destination() {
        let hits = inspect_at(&[0xFF, 0x25, 5, 0, 0, 0], 0x1000);
        assert_eq!(hits[0].target, Some(0x100B));
        assert_eq!(hits[0].target_kind, TargetKind::IndirectSlot);
    }

    #[test]
    fn detects_absolute_register_trampoline() {
        let mut bytes = vec![0x48, 0xB8];
        bytes.extend_from_slice(&0x123456789ABCDEF0u64.to_le_bytes());
        bytes.extend_from_slice(&[0xFF, 0xE0]);

        let hits = inspect_at(&bytes, 0x1000);
        assert_eq!(hits[0].target, Some(0x123456789ABCDEF0));
        assert_eq!(hits[0].target_kind, TargetKind::Absolute);
    }

    #[test]
    fn ignores_normal_prologue() {
        assert!(inspect_at(&[0x55, 0x48, 0x89, 0xE5], 0x1000).is_empty());
    }
}
