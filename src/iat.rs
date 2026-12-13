use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::{Debug::ReadProcessMemory, ToolHelp::{
            CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        }},
    },
};

const MAX_IMPORTS: usize = 65_536;
const MAX_NAMES: usize = 65_536;

#[derive(Debug)]
pub struct IatFinding {
    pub slot: usize,
    pub api: &'static str,
}

fn read_remote(handle: HANDLE, address: usize, len: usize) -> Option<Vec<u8>> {
    if address == 0 || len == 0 || len > 4096 {
        return None;
    }
    let mut data = vec![0u8; len];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const _,
            data.as_mut_ptr().cast(),
            len,
            &mut read,
        )
    };
    (ok != 0 && read == len).then_some(data)
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(offset..offset + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(offset..offset + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(offset..offset + 8)?.try_into().ok()?))
}

fn remote_u32(handle: HANDLE, address: usize) -> Option<u32> {
    u32_at(&read_remote(handle, address, 4)?, 0)
}

fn remote_u64(handle: HANDLE, address: usize) -> Option<u64> {
    u64_at(&read_remote(handle, address, 8)?, 0)
}

fn remote_string(handle: HANDLE, address: usize) -> Option<String> {
    let bytes = read_remote(handle, address, 260)?;
    let end = bytes.iter().position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

#[derive(Clone, Copy)]
struct Pe64 {
    base: usize,
    image_size: usize,
    import_rva: u32,
    import_size: u32,
    export_rva: u32,
}

fn pe64(handle: HANDLE, base: usize) -> Option<Pe64> {
    let headers = read_remote(handle, base, 4096)?;
    if u16_at(&headers, 0)? != 0x5A4D {
        return None;
    }
    let nt = u32_at(&headers, 0x3C)? as usize;
    if u32_at(&headers, nt)? != 0x0000_4550 {
        return None;
    }
    let optional = nt.checked_add(24)?;
    if u16_at(&headers, optional)? != 0x20B {
        return None;
    }
    let image_size = u32_at(&headers, optional + 56)? as usize;
    let export_rva = u32_at(&headers, optional + 112)?;
    let import_rva = u32_at(&headers, optional + 120)?;
    let import_size = u32_at(&headers, optional + 124)?;
    if image_size == 0 {
        return None;
    }
    Some(Pe64 { base, image_size, import_rva, import_size, export_rva })
}

fn find_export(handle: HANDLE, image: Pe64, wanted: &str) -> Option<u32> {
    if image.export_rva == 0 {
        return None;
    }
    let directory = read_remote(handle, image.base + image.export_rva as usize, 40)?;
    let count = (u32_at(&directory, 24)? as usize).min(MAX_NAMES);
    let functions = u32_at(&directory, 28)? as usize;
    let names = u32_at(&directory, 32)? as usize;
    let ordinals = u32_at(&directory, 36)? as usize;

    for index in 0..count {
        let name_rva = remote_u32(handle, image.base + names + index * 4)? as usize;
        let name = remote_string(handle, image.base + name_rva)?;
        if name == wanted {
            let ordinal = u16_at(&read_remote(handle, image.base + ordinals + index * 2, 2)?, 0)? as usize;
            return remote_u32(handle, image.base + functions + ordinal * 4);
        }
    }
    None
}

fn inspect_module(handle: HANDLE, module_base: usize, expected: &[(&'static str, usize)]) -> Vec<IatFinding> {
    let mut findings = Vec::new();
    let Some(image) = pe64(handle, module_base) else { return findings };
    if image.import_rva == 0 || image.import_size < 20 {
        return findings;
    }

    let descriptor_count = (image.import_size as usize / 20).min(MAX_IMPORTS);
    for index in 0..descriptor_count {
        let descriptor_address = image.base + image.import_rva as usize + index * 20;
        let Some(descriptor) = read_remote(handle, descriptor_address, 20) else { break };
        let Some(original_thunk) = u32_at(&descriptor, 0) else { break };
        let Some(name_rva) = u32_at(&descriptor, 12) else { break };
        let Some(first_thunk) = u32_at(&descriptor, 16) else { break };
        if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if name_rva == 0 || first_thunk == 0 {
            continue;
        }
        let Some(dll_name) = remote_string(handle, image.base + name_rva as usize) else { continue };
        if !dll_name.eq_ignore_ascii_case("ntdll.dll") {
            continue;
        }

        // Without OriginalFirstThunk the resolved IAT no longer contains import names.
        if original_thunk == 0 {
            continue;
        }

        for thunk_index in 0..MAX_IMPORTS {
            let lookup = image.base + original_thunk as usize + thunk_index * 8;
            let Some(thunk) = remote_u64(handle, lookup) else { break };
            if thunk == 0 {
                break;
            }
            if thunk & (1u64 << 63) != 0 || thunk > u32::MAX as u64 {
                continue;
            }
            let name_address = image.base + thunk as usize + 2;
            let Some(function_name) = remote_string(handle, name_address) else { continue };
            let Some((api, expected_address)) = expected.iter().find(|(api, _)| *api == function_name) else { continue; };

            let slot = image.base + first_thunk as usize + thunk_index * 8;
            if let Some(actual) = remote_u64(handle, slot) {
                if actual as usize != *expected_address {
                    findings.push(IatFinding { slot, api: *api });
                }
            }
        }
    }
    findings
}

pub fn scan_process(handle: HANDLE, pid: u32) -> Vec<IatFinding> {
    let snapshot = unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut modules = Vec::new();
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    unsafe {
        if Module32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let end = entry.szModule.iter().position(|c| *c == 0).unwrap_or(entry.szModule.len());
                let name = String::from_utf16_lossy(&entry.szModule[..end]);
                modules.push((name, entry.modBaseAddr as usize));
                if Module32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }

    let Some((_, ntdll_base)) = modules.iter().find(|(name, _)| name.eq_ignore_ascii_case("ntdll.dll")) else {
        return Vec::new();
    };
    let Some(ntdll) = pe64(handle, *ntdll_base) else { return Vec::new() };
    let apis: &[&'static str] = &["NtCreateFile", "NtOpenFile", "NtQueryAttributesFile", "NtQueryDirectoryFile", "NtReadFile", "NtWriteFile"];
    let expected: Vec<(&'static str, usize)> = apis.iter().filter_map(|api| {
        find_export(handle, ntdll, api).map(|rva| (*api, ntdll.base + rva as usize))
    }).collect();
    if expected.is_empty() { return Vec::new(); }

    let mut findings = Vec::new();
    for (_, base) in modules {
        findings.extend(inspect_module(handle, base, &expected));
    }
    findings
}
