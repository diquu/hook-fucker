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

/// Inspect bytes at a known API export entrypoint, never an arbitrary page boundary.
///
/// Common x64 detour encodings are recognized. A matching prologue is evidence of
/// redirection, not proof of malicious intent; callers must attribute the destination.
pub fn inspect_at(bytes: &[u8], address: u64) -> Vec<HookMatch> {
    // Intel CET marks indirect-branch landing points with ENDBR64. Detours are
    // commonly installed immediately after this four-byte prefix.
    let prefix_offset = if bytes.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA]) {
        4
    } else {
        0
    };
    let code = &bytes[prefix_offset..];
    let entry = address.wrapping_add(prefix_offset as u64);
    let mut hits = Vec::new();

    if code.len() >= 5 && code[0] == 0xE9 {
        let rel = i32::from_le_bytes(code[1..5].try_into().unwrap()) as i64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "Relative near jump at a configured API entrypoint",
            offset: prefix_offset,
            target: Some(entry.wrapping_add(5).wrapping_add(rel as u64)),
            target_kind: TargetKind::Direct,
        });
    } else if code.len() >= 2 && code[0] == 0xEB {
        let rel = i8::from_le_bytes([code[1]]) as i64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "Short relative jump at a configured API entrypoint",
            offset: prefix_offset,
            target: Some(entry.wrapping_add(2).wrapping_add(rel as u64)),
            target_kind: TargetKind::Direct,
        });
    } else if code.len() >= 6 && code[0..2] == [0xFF, 0x25] {
        let disp = i32::from_le_bytes(code[2..6].try_into().unwrap()) as i64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "RIP-relative indirect jump at a configured API entrypoint",
            offset: prefix_offset,
            target: Some(entry.wrapping_add(6).wrapping_add(disp as u64)),
            target_kind: TargetKind::IndirectSlot,
        });
    } else if code.len() >= 12 && code[0..2] == [0x48, 0xB8] && code[10..12] == [0xFF, 0xE0] {
        let target = u64::from_le_bytes(code[2..10].try_into().unwrap());
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "MOV RAX, immediate; JMP RAX trampoline at API entrypoint",
            offset: prefix_offset,
            target: Some(target),
            target_kind: TargetKind::Absolute,
        });
    } else if code.len() >= 13
        && code[0..2] == [0x49, 0xBB]
        && code[10..13] == [0x41, 0xFF, 0xE3]
    {
        let target = u64::from_le_bytes(code[2..10].try_into().unwrap());
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "MOV R11, immediate; JMP R11 trampoline at API entrypoint",
            offset: prefix_offset,
            target: Some(target),
            target_kind: TargetKind::Absolute,
        });
    } else if code.len() >= 6 && code[0] == 0x68 && code[5] == 0xC3 {
        let target = u32::from_le_bytes(code[1..5].try_into().unwrap()) as u64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "PUSH immediate; RET trampoline at API entrypoint",
            offset: prefix_offset,
            target: Some(target),
            target_kind: TargetKind::Absolute,
        });
    } else if code.len() >= 3 && code[0] == 0x6A && code[2] == 0xC3 {
        let target = code[1] as i8 as i64 as u64;
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "PUSH short immediate; RET trampoline at API entrypoint",
            offset: prefix_offset,
            target: Some(target),
            target_kind: TargetKind::Absolute,
        });
    } else if code.len() >= 3 && code[0..3] == [0x31, 0xC0, 0xC3] {
        hits.push(HookMatch {
            severity: "REVIEW",
            description: "Zero-return stub at a configured API entrypoint",
            offset: prefix_offset,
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
    fn resolves_short_relative_jump() {
        let hits = inspect_at(&[0xEB, 0x0A], 0x1000);
        assert_eq!(hits[0].target, Some(0x100C));
    }

    #[test]
    fn identifies_rip_relative_pointer_slot_not_destination() {
        let hits = inspect_at(&[0xFF, 0x25, 5, 0, 0, 0], 0x1000);
        assert_eq!(hits[0].target, Some(0x100B));
        assert_eq!(hits[0].target_kind, TargetKind::IndirectSlot);
    }

    #[test]
    fn detects_detour_after_endbr64_prefix() {
        let bytes = [0xF3, 0x0F, 0x1E, 0xFA, 0xE9, 0x05, 0x00, 0x00, 0x00];
        let hits = inspect_at(&bytes, 0x1000);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 4);
        assert_eq!(hits[0].target, Some(0x100E));
    }

    #[test]
    fn ignores_endbr64_followed_by_normal_syscall_prologue() {
        let bytes = [
            0xF3, 0x0F, 0x1E, 0xFA, 0x4C, 0x8B, 0xD1, 0xB8, 1, 0, 0, 0, 0x0F, 0x05, 0xC3,
        ];
        assert!(inspect_at(&bytes, 0x1000).is_empty());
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
    fn detects_r11_register_trampoline() {
        let mut bytes = vec![0x49, 0xBB];
        bytes.extend_from_slice(&0x123456789ABCDEF0u64.to_le_bytes());
        bytes.extend_from_slice(&[0x41, 0xFF, 0xE3]);

        let hits = inspect_at(&bytes, 0x1000);
        assert_eq!(hits[0].target, Some(0x123456789ABCDEF0));
        assert_eq!(hits[0].target_kind, TargetKind::Absolute);
    }

    #[test]
    fn detects_push_return_trampoline() {
        let hits = inspect_at(&[0x68, 0x78, 0x56, 0x34, 0x12, 0xC3], 0x1000);
        assert_eq!(hits[0].target, Some(0x12345678));
    }

    #[test]
    fn detects_zero_return_stub() {
        let hits = inspect_at(&[0x31, 0xC0, 0xC3], 0x1000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].target_kind, TargetKind::Unresolved);
    }

    #[test]
    fn ignores_normal_syscall_prologue() {
        assert!(inspect_at(
            &[0x4C, 0x8B, 0xD1, 0xB8, 1, 0, 0, 0, 0x0F, 0x05, 0xC3],
            0x1000
        )
        .is_empty());
    }

    #[test]
    fn ignores_normal_prologue() {
        assert!(inspect_at(&[0x55, 0x48, 0x89, 0xE5], 0x1000).is_empty());
    }
}
