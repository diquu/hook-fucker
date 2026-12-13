use crate::{
    hooks::{self, TargetKind},
    iat,
    process::ProcessInfo,
};
use anyhow::Result;
use std::collections::BTreeSet;
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE},
    System::{
        Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
        },
        Threading::{IsWow64Process, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ},
    },
};

#[derive(Debug)]
pub struct Finding {
    pub severity: &'static str,
    pub api: &'static str,
    pub library: String,
    pub description: String,
    pub address: usize,
    pub target: Option<u64>,
    pub target_slot: Option<u64>,
    pub target_module: Option<String>,
    pub target_module_path: Option<String>,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub inaccessible: bool,
    pub open_error: Option<u32>,
    pub architecture_checked: bool,
    pub unsupported_bitness: bool,
    pub architecture_check_failed: bool,
    pub process_image_path: Option<String>,
    pub regions_scanned: usize,
    pub regions_truncated: usize,
    pub regions_partial: usize,
    pub regions_unreadable: usize,
    pub bytes_read: usize,
    pub iat_checked: bool,
    pub iat_complete: bool,
    pub iat_modules_seen: usize,
    pub iat_modules_parsed: usize,
    pub iat_modules_unparsed: usize,
    pub iat_modules_import_incomplete: usize,
    pub iat_ntdll_available: bool,
    pub iat_apis_resolved: usize,
    pub iat_issue: Option<&'static str>,
    pub iat_hooks_found: usize,
    pub api_entrypoints_checked: usize,
    pub api_entrypoints_unreadable: usize,
    pub api_entrypoints_available: BTreeSet<String>,
    pub api_entrypoints_checked_names: BTreeSet<String>,
    pub api_entrypoints_unreadable_names: BTreeSet<String>,
    pub api_entrypoint_inline_findings: usize,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectClass {
    ProcessLocal,
    ApplicationBundle,
    RuntimeDispatch,
    ExternalModule,
    Unattributed,
}

const MAX_REGION_SAMPLE: usize = 1024 * 1024;

const RUNTIME_MODULES: &[&str] = &[
    "coreclr.dll",
    "clr.dll",
    "clrjit.dll",
    "mscorwks.dll",
    "mscoree.dll",
    "kernelbase.dll",
    "kernel32.dll",
    "ntdll.dll",
    "win32u.dll",
    "user32.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
];

pub fn classify_redirect(
    process_name: &str,
    process_path: Option<&str>,
    target_module: Option<&str>,
    target_path: Option<&str>,
) -> RedirectClass {
    let Some(target_module) = target_module else {
        return RedirectClass::Unattributed;
    };

    if target_module.eq_ignore_ascii_case(process_name) {
        return RedirectClass::ProcessLocal;
    }

    if let (Some(process_path), Some(target_path)) = (process_path, target_path) {
        if same_directory(process_path, target_path) {
            return RedirectClass::ApplicationBundle;
        }
    }

    if RUNTIME_MODULES
        .iter()
        .any(|module| target_module.eq_ignore_ascii_case(module))
    {
        return RedirectClass::RuntimeDispatch;
    }

    RedirectClass::ExternalModule
}

fn same_directory(left: &str, right: &str) -> bool {
    fn parent(path: &str) -> Option<&str> {
        let end = path.rfind(['\\', '/'])?;
        Some(&path[..=end])
    }

    match (parent(left), parent(right)) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    }
}

fn is_executable(protect: u32) -> bool {
    if protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
        return false;
    }
    matches!(
        protect & 0xFF,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

unsafe fn read_remote_pointer(handle: HANDLE, address: usize) -> Option<u64> {
    if address == 0 {
        return None;
    }

    let mut value = 0u64;
    let mut bytes_read = 0usize;
    let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
        handle,
        address as *const _,
        (&mut value as *mut u64).cast(),
        std::mem::size_of::<u64>(),
        &mut bytes_read,
    );

    (ok != 0 && bytes_read == std::mem::size_of::<u64>()).then_some(value)
}

fn module_for_address(address: u64, modules: &[iat::LoadedModule]) -> Option<&iat::LoadedModule> {
    let address = usize::try_from(address).ok()?;
    modules.iter().find(|module| {
        let Some(end) = module.base.checked_add(module.size) else {
            return false;
        };
        module.size > 0 && address >= module.base && address < end
    })
}

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn scan_process(process: &ProcessInfo) -> Result<ScanReport> {
    unsafe {
        let raw_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, process.pid);

        if raw_handle.is_null() {
            return Ok(ScanReport {
                inaccessible: true,
                open_error: Some(GetLastError()),
                ..Default::default()
            });
        }

        let handle = ProcessHandle(raw_handle);
        let mut report = ScanReport::default();
        let mut is_wow64 = 0;
        if IsWow64Process(handle.0, &mut is_wow64) == 0 {
            report.architecture_check_failed = true;
            return Ok(report);
        }
        report.architecture_checked = true;
        if is_wow64 != 0 {
            report.unsupported_bitness = true;
            return Ok(report);
        }

        let mut address = 0usize;
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        loop {
            let queried = VirtualQueryEx(handle.0, address as *const _, &mut mbi, mbi_size);
            if queried == 0 {
                break;
            }

            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            let next = base.saturating_add(size);
            if next <= address || size == 0 {
                break;
            }

            // Sample executable pages for coverage metrics, but do not interpret
            // the first bytes of an arbitrary page as a hook. JIT stubs, runtime
            // dispatch and page padding commonly start with branch instructions.
            if mbi.State == MEM_COMMIT && is_executable(mbi.Protect) {
                report.regions_scanned += 1;
                let read_len = size.min(MAX_REGION_SAMPLE);
                if size > read_len {
                    report.regions_truncated += 1;
                }

                let mut buffer = vec![0u8; read_len];
                let mut bytes_read = 0usize;
                let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                    handle.0,
                    base as *const _,
                    buffer.as_mut_ptr().cast(),
                    read_len,
                    &mut bytes_read,
                );

                report.bytes_read = report.bytes_read.saturating_add(bytes_read);
                if bytes_read > 0 && bytes_read < read_len {
                    report.regions_partial += 1;
                }
                if bytes_read == 0 || (ok == 0 && bytes_read < 6) {
                    report.regions_unreadable += 1;
                }
            }

            address = next;
        }

        let iat_report = iat::scan_process(handle.0, process.pid);
        report.process_image_path = iat_report
            .modules
            .iter()
            .find(|module| module.name.eq_ignore_ascii_case(&process.name))
            .map(|module| module.path.clone());
        report.iat_checked = true;
        report.iat_complete = iat_report.is_complete();
        report.iat_modules_seen = iat_report.modules_seen;
        report.iat_modules_parsed = iat_report.modules_parsed;
        report.iat_modules_unparsed = iat_report.modules_unparsed;
        report.iat_modules_import_incomplete = iat_report.modules_import_incomplete;
        report.iat_ntdll_available = iat_report.ntdll_available;
        report.iat_apis_resolved = iat_report.apis_resolved;
        report.iat_issue = iat_report.issue;
        report.iat_hooks_found = iat_report.findings.len();

        for api in &iat_report.api_exports {
            report
                .api_entrypoints_available
                .insert(format!("{}!{}", api.library, api.name));
            let mut buffer = [0u8; 32];
            let mut bytes_read = 0usize;
            let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                handle.0,
                api.address as *const _,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut bytes_read,
            );
            if ok == 0 || bytes_read < 6 {
                report.api_entrypoints_unreadable += 1;
                report
                    .api_entrypoints_unreadable_names
                    .insert(api.name.to_string());
                continue;
            }

            report.api_entrypoints_checked += 1;
            report
                .api_entrypoints_checked_names
                .insert(api.name.to_string());
            for hit in hooks::inspect_at(&buffer[..bytes_read], api.address as u64) {
                let (target, target_slot) = match hit.target_kind {
                    TargetKind::IndirectSlot => {
                        let slot = hit.target;
                        let destination =
                            slot.and_then(|value| read_remote_pointer(handle.0, value as usize));
                        (destination, slot)
                    }
                    TargetKind::Unresolved => (None, None),
                    _ => (hit.target, None),
                };

                report.api_entrypoint_inline_findings += 1;
                report.findings.push(Finding {
                    severity: "REDIRECT",
                    api: api.name,
                    library: api.library.clone(),
                    description: format!("{}!{}: {}", api.library, api.name, hit.description),
                    address: api.address.saturating_add(hit.offset),
                    target,
                    target_slot,
                    target_module: None,
                    target_module_path: None,
                });
            }
        }

        let module_inventory = iat_report.modules;
        for finding in &mut report.findings {
            if let Some(module) = finding
                .target
                .and_then(|target| module_for_address(target, &module_inventory))
            {
                finding.target_module = Some(module.name.clone());
                finding.target_module_path = Some(module.path.clone());
            }
        }

        for hit in iat_report.findings {
            report.findings.push(Finding {
                severity: "IAT",
                api: hit.api,
                library: hit.source_library.clone(),
                description: format!(
                    "{}: {}!{} IAT slot differs from the resolved export",
                    hit.source_module, hit.source_library, hit.api
                ),
                address: hit.slot,
                target: Some(hit.target),
                target_slot: None,
                target_module: module_for_address(hit.target, &module_inventory)
                    .map(|module| module.name.clone()),
                target_module_path: module_for_address(hit.target, &module_inventory)
                    .map(|module| module.path.clone()),
            });
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_attribution_respects_checked_range_bounds() {
        let modules = vec![iat::LoadedModule {
            name: "sample.dll".to_string(),
            path: "C:\\\\sample.dll".to_string(),
            base: 0x1000,
            size: 0x200,
        }];

        assert_eq!(
            module_for_address(0x1000, &modules).map(|module| module.name.as_str()),
            Some("sample.dll")
        );
        assert_eq!(
            module_for_address(0x11FF, &modules).map(|module| module.name.as_str()),
            Some("sample.dll")
        );
        assert!(module_for_address(0x1200, &modules).is_none());
        assert!(module_for_address(0x0FFF, &modules).is_none());
    }

    #[test]
    fn executable_protection_filter_rejects_guarded_and_no_access_pages() {
        assert!(!is_executable(PAGE_EXECUTE_READ | PAGE_GUARD));
        assert!(!is_executable(PAGE_NOACCESS));
        assert!(is_executable(PAGE_EXECUTE_READ));
        assert!(is_executable(PAGE_EXECUTE_READWRITE));
    }

    #[test]
    fn redirects_into_the_process_image_are_classified_as_local() {
        assert_eq!(
            classify_redirect("zen.exe", None, Some("ZEN.EXE"), None),
            RedirectClass::ProcessLocal
        );
    }

    #[test]
    fn known_runtime_targets_are_not_classified_as_external() {
        assert_eq!(
            classify_redirect("app.exe", None, Some("coreclr.dll"), None),
            RedirectClass::RuntimeDispatch
        );
    }

    #[test]
    fn unrelated_module_targets_require_review() {
        assert_eq!(
            classify_redirect("app.exe", None, Some("ksandbox.dll"), None),
            RedirectClass::ExternalModule
        );
    }

    #[test]
    fn same_install_directory_is_classified_as_application_bundle() {
        assert_eq!(
            classify_redirect(
                "wpscenter.exe",
                Some("C:\\\\Program Files\\\\WPS\\\\wpscenter.exe"),
                Some("ksandbox.dll"),
                Some("c:\\\\program files\\\\wps\\\\ksandbox.dll")
            ),
            RedirectClass::ApplicationBundle
        );
    }

    #[test]
    fn unknown_targets_are_not_assumed_clean() {
        assert_eq!(
            classify_redirect("app.exe", None, None, None),
            RedirectClass::Unattributed
        );
    }
}
