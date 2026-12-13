use anyhow::{anyhow, Result};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE},
    System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_MANAGER_ENUMERATE_SERVICE,
    },
};

const SC_ENUM_PROCESS_INFO: i32 = 0;
const SERVICE_WIN32: u32 = 0x30;
const SERVICE_STATE_ALL: u32 = 0x03;
const MAX_SERVICE_BUFFER: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub pid: u32,
    pub state: &'static str,
}

struct ScManager(HANDLE);

impl Drop for ScManager {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

pub fn enumerate() -> Result<Vec<ServiceInfo>> {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() || manager == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "OpenSCManagerW failed with Windows error {}",
                GetLastError()
            ));
        }
        let manager = ScManager(manager);

        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume = 0u32;
        let first_call = EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            null_mut(),
            0,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume,
            null(),
        );

        if first_call != 0 && services_returned == 0 {
            return Ok(Vec::new());
        }

        let error = GetLastError();
        if error != ERROR_MORE_DATA && bytes_needed == 0 {
            return Err(anyhow!(
                "EnumServicesStatusExW sizing failed with Windows error {error}"
            ));
        }

        let requested = (bytes_needed as usize).clamp(1, MAX_SERVICE_BUFFER);
        let word_count = requested.div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; word_count];
        let buffer_size = (storage.len() * std::mem::size_of::<usize>()) as u32;
        bytes_needed = 0;
        services_returned = 0;
        resume = 0;

        let ok = EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            storage.as_mut_ptr().cast(),
            buffer_size,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume,
            null(),
        );

        if ok == 0 {
            return Err(anyhow!(
                "EnumServicesStatusExW failed with Windows error {}",
                GetLastError()
            ));
        }

        let entries = std::slice::from_raw_parts(
            storage.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            services_returned as usize,
        );

        let mut services = Vec::with_capacity(entries.len());
        for entry in entries {
            let status = entry.ServiceStatusProcess;
            if status.dwProcessId == 0 {
                continue;
            }

            services.push(ServiceInfo {
                name: read_wide(entry.lpServiceName),
                display_name: read_wide(entry.lpDisplayName),
                pid: status.dwProcessId,
                state: state_name(status.dwCurrentState),
            });
        }

        services.sort_by(|left, right| {
            left.pid
                .cmp(&right.pid)
                .then_with(|| left.name.cmp(&right.name))
        });
        Ok(services)
    }
}

unsafe fn read_wide(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }

    let mut length = 0usize;
    while length < 4096 && *value.add(length) != 0 {
        length += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(value, length))
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "STOPPED",
        2 => "STARTING",
        3 => "STOPPING",
        4 => "RUNNING",
        5 => "RESUMING",
        6 => "PAUSING",
        7 => "PAUSED",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_states_are_mapped_to_names() {
        assert_eq!(state_name(1), "STOPPED");
        assert_eq!(state_name(4), "RUNNING");
        assert_eq!(state_name(7), "PAUSED");
        assert_eq!(state_name(0), "UNKNOWN");
    }
}
