use anyhow::{anyhow, Result};
use std::fs;
use std::path::Path;

const MAX_MODULE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STRING_LENGTH: usize = 2048;
const MAX_RESULTS: usize = 32;
const MIN_STRING_LENGTH: usize = 6;

pub fn extract_path_literals(path: &str) -> Result<Vec<String>> {
    let path = Path::new(path);
    let metadata = fs::metadata(path)
        .map_err(|error| anyhow!("Cannot inspect hook target module: {error}"))?;
    if metadata.len() == 0 || metadata.len() > MAX_MODULE_BYTES {
        return Err(anyhow!(
            "Module size {} bytes is outside the inspection limit.",
            metadata.len()
        ));
    }

    let bytes =
        fs::read(path).map_err(|error| anyhow!("Cannot read hook target module: {error}"))?;
    Ok(extract_path_literals_from_bytes(&bytes))
}

pub fn extract_path_literals_from_bytes(bytes: &[u8]) -> Vec<String> {
    let mut candidates = Vec::new();
    candidates.extend(ascii_runs(bytes));
    candidates.extend(utf16_runs(bytes));

    candidates
        .into_iter()
        .flat_map(|value| split_path_candidates(&value))
        .map(|value| normalize_candidate(&value))
        .filter(|value| !value.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .take(MAX_RESULTS)
        .collect()
}

fn split_path_candidates(value: &str) -> Vec<String> {
    let lower = value.to_ascii_lowercase();
    let mut starts = Vec::<usize>::new();

    for (offset, _) in lower.match_indices(":\\") {
        if offset > 0 && lower.as_bytes()[offset - 1].is_ascii_alphabetic() {
            starts.push(offset - 1);
        }
    }

    for marker in [
        "\\\\",
        "\\device\\",
        "\\??\\",
        "\\registry\\",
        "hklm\\",
        "hkcu\\",
        "hkey_local_machine\\",
        "hkey_current_user\\",
    ] {
        starts.extend(lower.match_indices(marker).map(|(offset, _)| offset));
    }

    starts.sort_unstable();
    starts.dedup();

    starts
        .into_iter()
        .filter_map(|start| {
            let suffix = &value[start..];
            let lower_suffix = suffix.to_ascii_lowercase();
            let end = [
                ".exe", ".dll", ".sys", ".dat", ".db", ".pf", ".etl", ".evtx",
            ]
            .iter()
            .filter_map(|extension| {
                lower_suffix
                    .find(extension)
                    .map(|offset| offset + extension.len())
            })
            .min()
            .unwrap_or(suffix.len());

            let candidate = suffix[..end].trim_end_matches(|character: char| {
                character.is_whitespace() || matches!(character, ',' | ';' | '"' | '\'' | ')')
            });

            looks_like_path_or_registry_key(candidate).then(|| candidate.to_string())
        })
        .collect()
}

fn ascii_runs(bytes: &[u8]) -> Vec<String> {
    let mut output = Vec::new();
    let mut current = Vec::new();

    for byte in bytes {
        if (0x20..=0x7E).contains(byte) {
            if current.len() < MAX_STRING_LENGTH {
                current.push(*byte);
            }
        } else {
            push_ascii_run(&mut output, &mut current);
        }
    }
    push_ascii_run(&mut output, &mut current);
    output
}

fn push_ascii_run(output: &mut Vec<String>, current: &mut Vec<u8>) {
    if current.len() >= MIN_STRING_LENGTH {
        output.push(String::from_utf8_lossy(current).into_owned());
    }
    current.clear();
}

fn utf16_runs(bytes: &[u8]) -> Vec<String> {
    let mut output = Vec::new();
    let mut current = Vec::<u16>::new();

    for chunk in bytes.as_chunks::<2>().0 {
        let value = u16::from_le_bytes(*chunk);
        if value >= 0x20 && value != 0xFFFF && current.len() < MAX_STRING_LENGTH {
            current.push(value);
        } else {
            push_utf16_run(&mut output, &mut current);
        }
    }
    push_utf16_run(&mut output, &mut current);
    output
}

fn push_utf16_run(output: &mut Vec<String>, current: &mut Vec<u16>) {
    if current.len() >= MIN_STRING_LENGTH {
        output.push(String::from_utf16_lossy(current));
    }
    current.clear();
}

fn looks_like_path_or_registry_key(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains(":\\")
        || lower.starts_with("\\\\")
        || lower.starts_with("\\device\\")
        || lower.starts_with("\\??\\")
        || lower.starts_with("\\registry\\")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
        || lower.starts_with("hkey_local_machine\\")
        || lower.starts_with("hkey_current_user\\")
        || (lower.contains('\\')
            && [
                ".exe", ".dll", ".sys", ".dat", ".db", ".pf", ".etl", ".evtx",
            ]
            .iter()
            .any(|extension| lower.contains(extension)))
}

fn normalize_candidate(value: &str) -> String {
    value
        .trim_matches(|character: char| character.is_whitespace() || character == '\0')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ascii_windows_file_paths() {
        let bytes = br"noise C:\ProgramData\Sample\target.exe trailing";
        let result = extract_path_literals_from_bytes(bytes);
        assert!(result
            .iter()
            .any(|value| value == r"C:\ProgramData\Sample\target.exe"));
    }

    #[test]
    fn finds_utf16_windows_registry_paths() {
        let value = "\\\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Sample";
        let bytes: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let result = extract_path_literals_from_bytes(&bytes);
        assert!(result
            .iter()
            .any(|candidate| candidate.contains("Registry\\Machine\\SYSTEM")));
    }

    #[test]
    fn ignores_non_path_strings() {
        let bytes = b"this is a normal descriptive string with no file or registry path";
        assert!(extract_path_literals_from_bytes(bytes).is_empty());
    }
}
