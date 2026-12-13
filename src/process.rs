use anyhow::Result;
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    },
};

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

struct SnapshotHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub fn enumerate() -> Result<Vec<ProcessInfo>> {
    unsafe {
        let raw_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw_snapshot == INVALID_HANDLE_VALUE {
            anyhow::bail!("CreateToolhelp32Snapshot failed");
        }
        let snapshot = SnapshotHandle(raw_snapshot);

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut items = Vec::new();

        if Process32FirstW(snapshot.0, &mut entry) == 0 {
            anyhow::bail!("Process32FirstW failed");
        }

        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&character| character == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);

            // PID 0 is the synthetic System Idle Process, not an inspectable user process.
            if entry.th32ProcessID != 0 {
                items.push(ProcessInfo {
                    pid: entry.th32ProcessID,
                    name,
                });
            }

            if Process32NextW(snapshot.0, &mut entry) == 0 {
                break;
            }
        }

        items.sort_by_key(|process| process.pid);
        Ok(items)
    }
}
