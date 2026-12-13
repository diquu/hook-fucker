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
const SERVICE_DRIVER: u32 = 0x0B;
const SERVICE_KERNEL_DRIVER: u32 = 0x01;
const SERVICE_FILE_SYSTEM_DRIVER: u32 = 0x02;
const SERVICE_STATE_ALL: u32 = 0x03;
const MAX_SERVICE_BUFFER: usize = 256 * 1024;

#[derive(Clone, Debug)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub pid: u32,
    pub state: &'static str,
}

#[derive(Clone, Debug)]
pub struct DriverServiceInfo {
    pub name: String,
    pub display_name: String,
    pub state: &'static str,
    pub driver_kind: &'static str,
}

struct RawServiceInfo {
    name: String,
    display_name: String,
    pid: u32,
    state: &'static str,
    service_type: u32,
}

struct ScManager(HANDLE);

impl Drop for ScManager {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_manager() -> Result<ScManager> {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() || manager == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "OpenSCManagerW failed with Windows error {}",
                GetLastError()
            ));
        }
        Ok(ScManager(manager))
    }
}

fn enumerate_type(service_type: u32) -> Result<Vec<RawServiceInfo>> {
    unsafe {
        let manager = open_manager()?;
        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume = 0u32;
        let first_call = EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            service_type,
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
            service_type,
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

        Ok(entries
            .iter()
            .map(|entry| {
                let status = entry.ServiceStatusProcess;
                RawServiceInfo {
                    name: read_wide(entry.lpServiceName),
                    display_name: read_wide(entry.lpDisplayName),
                    pid: status.dwProcessId,
                    state: state_name(status.dwCurrentState),
                    service_type: status.dwServiceType,
                }
            })
            .collect())
    }
}

pub fn enumerate() -> Result<Vec<ServiceInfo>> {
    let mut services: Vec<_> = enumerate_type(SERVICE_WIN32)?
        .into_iter()
        .filter(|service| service.pid != 0)
        .map(|service| ServiceInfo {
            name: service.name,
            display_name: service.display_name,
            pid: service.pid,
            state: service.state,
        })
        .collect();

    services.sort_by(|left, right| {
        left.pid
            .cmp(&right.pid)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(services)
}

pub fn enumerate_drivers() -> Result<Vec<DriverServiceInfo>> {
    let mut drivers: Vec<_> = enumerate_type(SERVICE_DRIVER)?
        .into_iter()
        .map(|driver| DriverServiceInfo {
            name: driver.name,
            display_name: driver.display_name,
            state: driver.state,
            driver_kind: driver_kind_name(driver.service_type),
        })
        .collect();

    drivers.sort_by(|left, right| {
        left.state
            .cmp(right.state)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(drivers)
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

fn driver_kind_name(service_type: u32) -> &'static str {
    match service_type & 0x0F {
        SERVICE_KERNEL_DRIVER => "KERNEL DRIVER",
        SERVICE_FILE_SYSTEM_DRIVER => "FILESYSTEM DRIVER",
        _ => "OTHER DRIVER",
    }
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

    #[test]
    fn driver_service_types_are_distinguished() {
        assert_eq!(driver_kind_name(SERVICE_KERNEL_DRIVER), "KERNEL DRIVER");
        assert_eq!(
            driver_kind_name(SERVICE_FILE_SYSTEM_DRIVER),
            "FILESYSTEM DRIVER"
        );
        assert_eq!(
            driver_kind_name(SERVICE_KERNEL_DRIVER | 0x100),
            "KERNEL DRIVER"
        );
    }
}
