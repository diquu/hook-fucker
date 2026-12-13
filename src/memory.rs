use crate::{hooks, iat, process::ProcessInfo};
use anyhow::Result;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::{
        Memory::{
            VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE,
            PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
            PAGE_GUARD, PAGE_NOACCESS,
        },
        Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ},
    },
};

#[derive(Debug)]
pub struct Finding {
    pub severity: &'static str,
    pub description: String,
    pub address: usize,
    pub target: Option<u64>,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub inaccessible: bool,
    pub regions_scanned: usize,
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

pub fn scan_process(process: &ProcessInfo) -> Result<ScanReport> {
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            0,
            process.pid,
        );

        if handle.is_null() {
            return Ok(ScanReport {
                inaccessible: true,
                ..Default::default()
            });
        }

        let mut report = ScanReport::default();
        let mut address = 0usize;
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        loop {
            let queried = VirtualQueryEx(
                handle,
                address as *const _,
                &mut mbi,
                mbi_size,
            );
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
                let read_len = size.min(1024 * 1024);
                let mut buffer = vec![0u8; read_len];
                let mut bytes_read = 0usize;

                let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                    handle,
                    base as *const _,
                    buffer.as_mut_ptr().cast(),
                    read_len,
                    &mut bytes_read,
                );

                if ok != 0 && bytes_read >= 6 {
                    for hit in hooks::inspect_at(&buffer[..bytes_read], base as u64) {
                        report.findings.push(Finding {
                            severity: hit.severity,
                            description: hit.description.to_string(),
                            address: base.saturating_add(hit.offset),
                            target: hit.target,
                        });
                    }
                }
            }

            address = next;
        }

        let iat_hits = iat::scan_process(handle, process.pid);
        report.iat_hooks_found = iat_hits.len();
        for hit in iat_hits {
            report.findings.push(Finding {
                severity: "REVIEW",
                description: format!("ntdll!{} IAT entry redirected from loaded ntdll export", hit.api),
                address: hit.slot,
                target: None,
            });
        }

        CloseHandle(handle);
        Ok(report)
    }
}
