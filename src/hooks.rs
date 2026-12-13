#[derive(Debug)]
pub struct HookMatch {
    pub severity: &'static str,
    pub description: &'static str,
    pub offset: usize,
}

pub fn inspect_prefix(bytes: &[u8]) -> Vec<HookMatch> {
    let mut hits = Vec::new();
    if bytes.len() >= 5 && bytes[0] == 0xE9 {
        hits.push(HookMatch {
            severity: "SUSPICIOUS",
            description: "Relative near jump at region start",
            offset: 0,
        });
    } else if bytes.len() >= 2 && bytes[0] == 0xEB {
        hits.push(HookMatch {
            severity: "INFO",
            description: "Short jump at region start",
            offset: 0,
        });
    } else if bytes.len() >= 6 && bytes[0] == 0xFF && bytes[1] == 0x25 {
        hits.push(HookMatch {
            severity: "SUSPICIOUS",
            description: "Indirect absolute-memory jump at region start",
            offset: 0,
        });
    } else if bytes.len() >= 12 && bytes.starts_with(&[0x48, 0xB8]) && bytes[10..12] == [0xFF, 0xE0] {
        hits.push(HookMatch {
            severity: "SUSPICIOUS",
            description: "MOV RAX, immediate; JMP RAX trampoline pattern",
            offset: 0,
        });
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_relative_jump() {
        assert_eq!(inspect_prefix(&[0xE9, 1, 2, 3, 4]).len(), 1);
    }

    #[test]
    fn ignores_normal_prefix() {
        assert!(inspect_prefix(&[0x55, 0x48, 0x89, 0xE5]).is_empty());
    }
}
