#[derive(Debug)]
pub struct HookMatch {
    pub severity: &'static str,
    pub description: &'static str,
    pub offset: usize,
    pub target: Option<u64>,
}

pub fn inspect_at(bytes: &[u8], address: u64) -> Vec<HookMatch> {
    let mut hits = Vec::new();
    if bytes.len() >= 5 && bytes[0] == 0xE9 {
        let rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64;
        hits.push(HookMatch { severity: "REVIEW", description: "Relative near jump at executable-region start; possible inline hook", offset: 0, target: Some(address.wrapping_add(5).wrapping_add(rel as u64)) });
    } else if bytes.len() >= 6 && bytes[0..2] == [0xFF, 0x25] {
        let disp = i32::from_le_bytes(bytes[2..6].try_into().unwrap()) as i64;
        hits.push(HookMatch { severity: "REVIEW", description: "RIP-relative indirect jump at executable-region start; possible trampoline", offset: 0, target: Some(address.wrapping_add(6).wrapping_add(disp as u64)) });
    } else if bytes.len() >= 12 && bytes[0..2] == [0x48, 0xB8] && bytes[10..12] == [0xFF, 0xE0] {
        let target = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
        hits.push(HookMatch { severity: "REVIEW", description: "MOV RAX, immediate; JMP RAX trampoline pattern", offset: 0, target: Some(target) });
    } else if bytes.len() >= 6 && bytes[0..2] == [0xFF, 0xE0] {
        hits.push(HookMatch { severity: "REVIEW", description: "Indirect jump through RAX at region start; possible trampoline", offset: 0, target: None });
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
    }
    #[test]
    fn detects_absolute_register_trampoline() {
        let mut b = vec![0x48, 0xB8];
        b.extend_from_slice(&0x123456789ABCDEF0u64.to_le_bytes());
        b.extend_from_slice(&[0xFF, 0xE0]);
        assert_eq!(inspect_at(&b, 0x1000)[0].target, Some(0x123456789ABCDEF0));
    }
    #[test]
    fn ignores_normal_prologue() {
        assert!(inspect_at(&[0x55,0x48,0x89,0xE5], 0x1000).is_empty());
    }
}