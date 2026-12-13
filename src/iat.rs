use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    System::Diagnostics::{
        Debug::ReadProcessMemory,
        ToolHelp::{
            CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        },
    },
};

const MAX_IMPORTS: usize = 65_536;
const MAX_NAMES: usize = 65_536;
const MAX_REMOTE_STRING: usize = 260;
const MAX_IMAGE_SIZE: usize = 1024 * 1024 * 1024;
pub const CONFIGURED_APIS: &[&str] = &[
    "NtCreateFile",
    "NtOpenFile",
    "NtReadFile",
    "NtWriteFile",
    "NtQueryAttributesFile",
    "NtQueryDirectoryFile",
    "NtQueryInformationFile",
    "NtSetInformationFile",
    "NtQueryVolumeInformationFile",
    "NtFsControlFile",
    "NtDeviceIoControlFile",
    "NtCreateKey",
    "NtOpenKey",
    "NtOpenKeyEx",
    "NtQueryKey",
    "NtQueryValueKey",
    "NtEnumerateKey",
    "NtEnumerateValueKey",
    "NtSetValueKey",
    "NtDeleteKey",
    "NtDeleteValueKey",
    "NtRenameKey",
    "NtFlushKey",
    "NtNotifyChangeKey",
    "EtwEventWrite",
    "EtwEventWriteFull",
    "EtwEventWriteEx",
    "EtwEventWriteTransfer",
    "NtTraceControl",
    "NtTraceEvent",
];
pub const CONFIGURED_API_COUNT: usize = CONFIGURED_APIS.len();
pub const KERNELBASE_APIS: &[&str] = &[
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "DeviceIoControl",
    "FindFirstFileW",
    "FindNextFileW",
    "GetFileAttributesW",
    "DeleteFileW",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegEnumKeyExW",
    "RegEnumValueW",
    "RegSetValueExW",
    "RegDeleteValueW",
    "RegCreateKeyExW",
    "RegGetValueW",
];

pub const ADVAPI32_APIS: &[&str] = &[
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegEnumKeyExW",
    "RegEnumValueW",
    "RegSetValueExW",
    "RegDeleteValueW",
    "RegCreateKeyExW",
    "RegGetValueW",
];

#[derive(Clone, Debug)]
pub struct ApiExport {
    pub name: &'static str,
    pub library: String,
    pub address: usize,
}

#[derive(Clone, Debug)]
pub struct LoadedModule {
    pub name: String,
    pub path: String,
    pub base: usize,
    pub size: usize,
}

#[derive(Debug)]
pub struct IatFinding {
    pub slot: usize,
    pub api: &'static str,
    pub source_library: String,
    pub target: u64,
    pub source_module: String,
}

#[derive(Debug, Default)]
pub struct IatScanReport {
    pub snapshot_available: bool,
    pub api_exports: Vec<ApiExport>,
    pub modules: Vec<LoadedModule>,
    pub modules_seen: usize,
    pub modules_parsed: usize,
    pub modules_unparsed: usize,
    pub modules_import_incomplete: usize,
    pub ntdll_available: bool,
    pub apis_resolved: usize,
    pub findings: Vec<IatFinding>,
    pub issue: Option<&'static str>,
}

impl IatScanReport {
    pub fn is_complete(&self) -> bool {
        self.snapshot_available
            && self.modules_seen > 0
            && self.modules_unparsed == 0
            && self.modules_import_incomplete == 0
            && self.ntdll_available
            && self.apis_resolved > 0
            && self.issue.is_none()
    }
}

fn read_remote(handle: HANDLE, address: usize, len: usize) -> Option<Vec<u8>> {
    if address == 0 || len == 0 || len > 1024 * 1024 {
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
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn remote_u16(handle: HANDLE, address: usize) -> Option<u16> {
    u16_at(&read_remote(handle, address, 2)?, 0)
}

fn remote_u32(handle: HANDLE, address: usize) -> Option<u32> {
    u32_at(&read_remote(handle, address, 4)?, 0)
}

fn remote_u64(handle: HANDLE, address: usize) -> Option<u64> {
    u64_at(&read_remote(handle, address, 8)?, 0)
}

#[derive(Clone, Copy, Debug)]
struct Pe64 {
    base: usize,
    image_size: usize,
    import_rva: u32,
    import_size: u32,
    export_rva: u32,
    export_size: u32,
}

fn image_address(image: Pe64, rva: u32, len: usize) -> Option<usize> {
    let start = usize::try_from(rva).ok()?;
    let end = start.checked_add(len)?;
    if end > image.image_size {
        return None;
    }
    image.base.checked_add(start)
}

fn table_entry_address(
    image: Pe64,
    table_rva: u32,
    index: usize,
    entry_size: usize,
) -> Option<usize> {
    let offset = index.checked_mul(entry_size)?;
    let rva = usize::try_from(table_rva).ok()?.checked_add(offset)?;
    let rva = u32::try_from(rva).ok()?;
    image_address(image, rva, entry_size)
}

fn remote_string_at_rva(handle: HANDLE, image: Pe64, rva: u32) -> Option<String> {
    let start = usize::try_from(rva).ok()?;
    let remaining = image.image_size.checked_sub(start)?;
    let limit = remaining.min(MAX_REMOTE_STRING);
    if limit == 0 {
        return None;
    }

    let mut output = Vec::new();
    let mut offset = 0usize;

    while offset < limit {
        let chunk_len = (limit - offset).min(64);
        let address = image.base.checked_add(start)?.checked_add(offset)?;

        if let Some(chunk) = read_remote(handle, address, chunk_len) {
            if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
                output.extend_from_slice(&chunk[..end]);
                return Some(String::from_utf8_lossy(&output).into_owned());
            }
            output.extend_from_slice(&chunk);
            offset = offset.checked_add(chunk_len)?;
            continue;
        }

        // A string can end immediately before an unreadable page boundary.
        for index in 0..chunk_len {
            let byte_address = address.checked_add(index)?;
            let byte = read_remote(handle, byte_address, 1)?.first().copied()?;
            if byte == 0 {
                return Some(String::from_utf8_lossy(&output).into_owned());
            }
            output.push(byte);
        }
        offset = offset.checked_add(chunk_len)?;
    }

    None
}

fn pe64(handle: HANDLE, base: usize) -> Option<Pe64> {
    let headers = read_remote(handle, base, 4096)?;
    if u16_at(&headers, 0)? != 0x5A4D {
        return None;
    }

    let nt = usize::try_from(u32_at(&headers, 0x3C)?).ok()?;
    if u32_at(&headers, nt)? != 0x0000_4550 {
        return None;
    }

    let section_count = u16_at(&headers, nt.checked_add(6)?)? as usize;
    if section_count == 0 || section_count > 96 {
        return None;
    }

    let optional_size = u16_at(&headers, nt.checked_add(20)?)? as usize;
    let optional = nt.checked_add(24)?;
    let optional_end = optional.checked_add(optional_size)?;
    if optional_size < 240 || optional_end > headers.len() {
        return None;
    }
    if u16_at(&headers, optional)? != 0x20B {
        return None;
    }

    let image_size = usize::try_from(u32_at(&headers, optional.checked_add(56)?)?).ok()?;
    if image_size < optional_end || image_size > MAX_IMAGE_SIZE {
        return None;
    }
    base.checked_add(image_size)?;

    let directory_count = u32_at(&headers, optional.checked_add(108)?)?;
    let (export_rva, export_size) = if directory_count >= 1 {
        (
            u32_at(&headers, optional.checked_add(112)?)?,
            u32_at(&headers, optional.checked_add(116)?)?,
        )
    } else {
        (0, 0)
    };
    let (import_rva, import_size) = if directory_count >= 2 {
        (
            u32_at(&headers, optional.checked_add(120)?)?,
            u32_at(&headers, optional.checked_add(124)?)?,
        )
    } else {
        (0, 0)
    };

    Some(Pe64 {
        base,
        image_size,
        import_rva,
        import_size,
        export_rva,
        export_size,
    })
}

fn find_export(handle: HANDLE, image: Pe64, wanted: &str) -> Option<u32> {
    if image.export_rva == 0 || image.export_size < 40 {
        return None;
    }

    let directory_address = image_address(image, image.export_rva, 40)?;
    let directory = read_remote(handle, directory_address, 40)?;
    let function_count = (u32_at(&directory, 20)? as usize).min(MAX_NAMES);
    let name_count = (u32_at(&directory, 24)? as usize).min(MAX_NAMES);
    let functions_rva = u32_at(&directory, 28)?;
    let names_rva = u32_at(&directory, 32)?;
    let ordinals_rva = u32_at(&directory, 36)?;

    for index in 0..name_count {
        let name_entry = table_entry_address(image, names_rva, index, 4)?;
        let name_rva = remote_u32(handle, name_entry)?;
        let name = remote_string_at_rva(handle, image, name_rva)?;
        if name != wanted {
            continue;
        }

        let ordinal_entry = table_entry_address(image, ordinals_rva, index, 2)?;
        let ordinal = remote_u16(handle, ordinal_entry)? as usize;
        if ordinal >= function_count {
            return None;
        }

        let function_entry = table_entry_address(image, functions_rva, ordinal, 4)?;
        let function_rva = remote_u32(handle, function_entry)?;
        let export_end = image.export_rva.checked_add(image.export_size)?;
        if function_rva == 0 || (function_rva >= image.export_rva && function_rva < export_end) {
            // Forwarded exports need their own resolver; do not misclassify them as direct RVAs.
            return None;
        }

        image_address(image, function_rva, 1)?;
        return Some(function_rva);
    }

    None
}

fn inspect_module(
    handle: HANDLE,
    image: Pe64,
    source_module: &str,
    expected: &[ApiExport],
) -> Result<Vec<IatFinding>, &'static str> {
    let mut findings = Vec::new();
    if image.import_rva == 0 && image.import_size == 0 {
        return Ok(findings);
    }
    if image.import_rva == 0 || image.import_size < 20 {
        return Err("Invalid import directory range.");
    }

    let import_end = image
        .import_rva
        .checked_add(image.import_size)
        .ok_or("Import directory range overflowed.")?;
    if usize::try_from(import_end).unwrap_or(usize::MAX) > image.image_size {
        return Err("Import directory exceeds the PE image.");
    }

    let descriptor_count = (image.import_size as usize / 20).min(MAX_IMPORTS);
    let mut descriptor_terminated = false;

    for index in 0..descriptor_count {
        let descriptor_address = table_entry_address(image, image.import_rva, index, 20)
            .ok_or("Import descriptor address is outside the PE image.")?;
        let descriptor = read_remote(handle, descriptor_address, 20)
            .ok_or("Import descriptor could not be read.")?;
        let original_thunk = u32_at(&descriptor, 0).ok_or("Invalid import lookup table RVA.")?;
        let name_rva = u32_at(&descriptor, 12).ok_or("Invalid import name RVA.")?;
        let first_thunk = u32_at(&descriptor, 16).ok_or("Invalid IAT RVA.")?;

        if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            descriptor_terminated = true;
            break;
        }
        if name_rva == 0 || first_thunk == 0 {
            return Err("Import descriptor contains a missing required RVA.");
        }

        let dll_name = remote_string_at_rva(handle, image, name_rva)
            .ok_or("Importing module name could not be read.")?;
        let has_expected_exports = expected
            .iter()
            .any(|api| api.library.eq_ignore_ascii_case(&dll_name));
        if !has_expected_exports {
            continue;
        }
        if original_thunk == 0 {
            return Err("Configured API import has no original lookup table.");
        }

        let mut thunk_terminated = false;
        for thunk_index in 0..MAX_IMPORTS {
            let lookup_address = table_entry_address(image, original_thunk, thunk_index, 8)
                .ok_or("Import lookup entry exceeds the PE image.")?;
            let thunk = remote_u64(handle, lookup_address)
                .ok_or("Import lookup entry could not be read.")?;
            if thunk == 0 {
                thunk_terminated = true;
                break;
            }
            if thunk & (1u64 << 63) != 0 {
                continue;
            }
            if thunk > u32::MAX as u64 {
                return Err("Import name RVA exceeds the PE32+ address range.");
            }

            let name_rva = u32::try_from(thunk)
                .ok()
                .and_then(|value| value.checked_add(2))
                .ok_or("Import name RVA overflowed.")?;
            let function_name = remote_string_at_rva(handle, image, name_rva)
                .ok_or("Imported function name could not be read.")?;
            let Some(api) = expected.iter().find(|api| {
                api.library.eq_ignore_ascii_case(&dll_name) && api.name == function_name
            }) else {
                continue;
            };

            let slot = table_entry_address(image, first_thunk, thunk_index, 8)
                .ok_or("IAT slot exceeds the PE image.")?;
            let actual = remote_u64(handle, slot).ok_or("IAT slot could not be read.")?;
            if actual != api.address as u64 {
                findings.push(IatFinding {
                    slot,
                    api: api.name,
                    source_library: api.library.clone(),
                    target: actual,
                    source_module: source_module.to_string(),
                });
            }
        }

        if !thunk_terminated {
            return Err(
                "Configured API import lookup table did not terminate within its safety limit.",
            );
        }
    }

    if !descriptor_terminated {
        return Err("Import descriptor table did not terminate within its declared range.");
    }

    Ok(findings)
}

struct ModuleSnapshot(HANDLE);

impl Drop for ModuleSnapshot {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn scan_process(handle: HANDLE, pid: u32) -> IatScanReport {
    let mut report = IatScanReport::default();
    let raw_snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if raw_snapshot == INVALID_HANDLE_VALUE {
        report.issue = Some("Module snapshot could not be created.");
        return report;
    }
    report.snapshot_available = true;
    let snapshot = ModuleSnapshot(raw_snapshot);

    let mut modules = Vec::new();
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

    unsafe {
        if Module32FirstW(snapshot.0, &mut entry) == 0 {
            report.issue = Some("Module enumeration could not be started.");
            return report;
        }

        loop {
            let end = entry
                .szModule
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(entry.szModule.len());
            let name = String::from_utf16_lossy(&entry.szModule[..end]);
            let path_end = entry
                .szExePath
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(entry.szExePath.len());
            let path = String::from_utf16_lossy(&entry.szExePath[..path_end]);
            modules.push(LoadedModule {
                name,
                path,
                base: entry.modBaseAddr as usize,
                size: entry.modBaseSize as usize,
            });

            if Module32NextW(snapshot.0, &mut entry) == 0 {
                break;
            }
        }
    }

    report.modules_seen = modules.len();
    report.modules = modules.clone();
    if modules.is_empty() {
        report.issue = Some("Module enumeration returned no modules.");
        return report;
    }

    let mut parsed_modules = Vec::new();
    for module in modules {
        if let Some(image) = pe64(handle, module.base) {
            report.modules_parsed += 1;
            parsed_modules.push((module, image));
        } else {
            report.modules_unparsed += 1;
        }
    }

    let Some((_, ntdll)) = parsed_modules
        .iter()
        .find(|(module, _)| module.name.eq_ignore_ascii_case("ntdll.dll"))
    else {
        report.issue = Some("Loaded ntdll.dll could not be located or parsed.");
        return report;
    };
    report.ntdll_available = true;

    let apis: &[&'static str] = CONFIGURED_APIS;
    let expected: Vec<(&'static str, usize)> = apis
        .iter()
        .filter_map(|api| {
            find_export(handle, *ntdll, api)
                .and_then(|rva| ntdll.base.checked_add(rva as usize))
                .map(|address| (*api, address))
        })
        .collect();
    report.apis_resolved = expected.len();
    report.api_exports = expected
        .iter()
        .map(|(name, address)| ApiExport {
            name,
            library: "ntdll.dll".to_string(),
            address: *address,
        })
        .collect();

    for (library, api_names) in [
        ("kernelbase.dll", KERNELBASE_APIS),
        ("advapi32.dll", ADVAPI32_APIS),
    ] {
        let Some((module, image)) = parsed_modules
            .iter()
            .find(|(module, _)| module.name.eq_ignore_ascii_case(library))
        else {
            continue;
        };

        for api in api_names {
            let Some(address) = find_export(handle, *image, api)
                .and_then(|rva| image.base.checked_add(rva as usize))
            else {
                continue;
            };

            if !report
                .api_exports
                .iter()
                .any(|existing| existing.name == *api && existing.address == address)
            {
                report.api_exports.push(ApiExport {
                    name: api,
                    library: module.name.clone(),
                    address,
                });
            }
        }
    }

    if expected.is_empty() {
        report.issue = Some("No configured ntdll exports could be resolved.");
        return report;
    }

    let expected_imports = report.api_exports.clone();
    for (module, image) in parsed_modules {
        match inspect_module(handle, image, &module.name, &expected_imports) {
            Ok(findings) => report.findings.extend(findings),
            Err(_) => report.modules_import_incomplete += 1,
        }
    }

    if report.modules_unparsed > 0 {
        report.issue = Some("One or more loaded modules could not be parsed.");
    } else if report.modules_import_incomplete > 0 {
        report.issue = Some("One or more module import tables could not be fully inspected.");
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_image() -> Pe64 {
        Pe64 {
            base: 0x1000,
            image_size: 0x2000,
            import_rva: 0x400,
            import_size: 0x200,
            export_rva: 0x800,
            export_size: 0x100,
        }
    }

    #[test]
    fn default_iat_report_is_not_considered_complete() {
        assert!(!IatScanReport::default().is_complete());
    }

    #[test]
    fn incomplete_import_table_prevents_complete_coverage() {
        let report = IatScanReport {
            snapshot_available: true,
            api_exports: Vec::new(),
            modules: Vec::new(),
            modules_seen: 1,
            modules_parsed: 1,
            modules_unparsed: 0,
            modules_import_incomplete: 1,
            ntdll_available: true,
            apis_resolved: CONFIGURED_API_COUNT,
            findings: Vec::new(),
            issue: Some("Import table incomplete."),
        };

        assert!(!report.is_complete());
    }

    #[test]
    fn image_ranges_are_bounded() {
        assert_eq!(image_address(test_image(), 0x100, 4), Some(0x1100));
        assert_eq!(image_address(test_image(), 0x1FFF, 1), Some(0x2FFF));
        assert!(image_address(test_image(), 0x2000, 1).is_none());
        assert!(image_address(test_image(), 0x1FFF, 2).is_none());
    }

    #[test]
    fn table_offsets_use_checked_arithmetic() {
        assert_eq!(table_entry_address(test_image(), 0x100, 3, 4), Some(0x110C));
        assert!(table_entry_address(test_image(), u32::MAX, 4, 8).is_none());
    }

    #[test]
    fn little_endian_reads_reject_truncated_buffers() {
        assert_eq!(u16_at(&[0x34, 0x12], 0), Some(0x1234));
        assert_eq!(u32_at(&[0x78, 0x56, 0x34, 0x12], 0), Some(0x12345678));
        assert!(u64_at(&[1, 2, 3], 0).is_none());
        assert!(u32_at(&[1, 2], usize::MAX).is_none());
    }
}
