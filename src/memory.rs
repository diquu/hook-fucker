use crate::{
    hooks::{self, TargetKind},
    iat,
    process::ProcessInfo,
};
use anyhow::Result;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
        },
        Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ},
    },
};

const MAX_REGION_SAMPLE: usize = 1024 * 1024;

#[derive(Debug)]
pub struct Finding {
    pub severity: &'static str,
    pub description: String,
    pub address: usize,
    pub target: Option<u64>,
    pub target_slot: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub inaccessible: bool,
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
    pub findings: Vec<Finding>,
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
                ..Default::default()
            });
        }

        let handle = ProcessHandle(raw_handle);
        let mut report = ScanReport::default();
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

                if bytes_read >= 6 {
                    for hit in hooks::inspect_at(&buffer[..bytes_read], base as u64) {
                        let (target, target_slot) = match hit.target_kind {
                            TargetKind::IndirectSlot => {
                                let slot = hit.target;
                                let destination = slot.and_then(|value| {
                                    read_remote_pointer(handle.0, value as usize)
                                });
                                (destination, slot)
                            }
                            TargetKind::Unresolved => (None, None),
                            _ => (hit.target, None),
                        };

                        report.findings.push(Finding {
                            severity: hit.severity,
                            description: hit.description.to_string(),
                            address: base.saturating_add(hit.offset),
                            target,
                            target_slot,
                        });
                    }
                }
            }

            address = next;
        }

        let iat_report = iat::scan_process(handle.0, process.pid);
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
        for hit in iat_report.findings {
            report.findings.push(Finding {
                severity: "REVIEW",
                description: format!(
                    "ntdll!{} IAT entry redirected from the loaded ntdll export",
                    hit.api
                ),
                address: hit.slot,
                target: None,
                target_slot: None,
            });
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_protection_filter_rejects_guarded_and_no_access_pages() {
        assert!(!is_executable(PAGE_EXECUTE_READ | PAGE_GUARD));
        assert!(!is_executable(PAGE_NOACCESS));
        assert!(is_executable(PAGE_EXECUTE_READ));
        assert!(is_executable(PAGE_EXECUTE_READWRITE));
    }
}
