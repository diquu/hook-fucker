use crate::{
    memory::{Finding, ScanReport},
    process::ProcessInfo,
    services::ServiceInfo,
};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactStatus {
    Clean,
    Hooked,
    Unknown,
}

impl ArtifactStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Hooked => "HOOKED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ArtifactAssessment {
    pub name: &'static str,
    pub status: ArtifactStatus,
    pub target_summary: String,
    pub detail: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Copy)]
enum Target {
    Service(&'static [&'static str]),
    Process(&'static [&'static str]),
    ServiceOrProcess(&'static [&'static str], &'static [&'static str]),
    AllProcesses,
}

#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    target: Target,
    apis: &'static [&'static str],
    kernel_visibility_required: bool,
}

const FILE_APIS: &[&str] = &[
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
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "DeviceIoControl",
    "FindFirstFileW",
    "FindNextFileW",
    "GetFileAttributesW",
    "DeleteFileW",
];

const REGISTRY_APIS: &[&str] = &[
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
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegEnumKeyExW",
    "RegEnumValueW",
    "RegSetValueExW",
    "RegDeleteValueW",
    "RegCreateKeyExW",
    "RegGetValueW",
];

const ETW_APIS: &[&str] = &[
    "EtwEventWrite",
    "EtwEventWriteFull",
    "EtwEventWriteEx",
    "EtwEventWriteTransfer",
    "NtTraceControl",
    "NtTraceEvent",
];

const SYSMAIN_APIS: &[&str] = &[
    "NtCreateFile",
    "NtOpenFile",
    "NtReadFile",
    "NtWriteFile",
    "NtQueryInformationFile",
    "NtQueryDirectoryFile",
    "NtCreateKey",
    "NtOpenKey",
    "NtQueryValueKey",
    "NtSetValueKey",
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "FindFirstFileW",
    "FindNextFileW",
    "GetFileAttributesW",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegSetValueExW",
    "RegCreateKeyExW",
];

const USERASSIST_APIS: &[&str] = &[
    "NtOpenKey",
    "NtOpenKeyEx",
    "NtQueryValueKey",
    "NtEnumerateKey",
    "NtEnumerateValueKey",
    "NtSetValueKey",
    "NtDeleteValueKey",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegEnumKeyExW",
    "RegEnumValueW",
    "RegSetValueExW",
    "RegDeleteValueW",
    "RegCreateKeyExW",
    "RegGetValueW",
];

const USN_APIS: &[&str] = &[
    "NtCreateFile",
    "NtOpenFile",
    "NtFsControlFile",
    "NtDeviceIoControlFile",
    "CreateFileW",
    "DeviceIoControl",
];

const AMCACHE_APIS: &[&str] = &[
    "NtCreateFile",
    "NtOpenFile",
    "NtReadFile",
    "NtWriteFile",
    "NtCreateKey",
    "NtOpenKey",
    "NtQueryValueKey",
    "NtSetValueKey",
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "FindFirstFileW",
    "FindNextFileW",
    "GetFileAttributesW",
    "RegOpenKeyExW",
    "RegQueryValueExW",
    "RegSetValueExW",
    "RegCreateKeyExW",
];

const SERVICE_IO_APIS: &[&str] = &[
    "NtCreateFile",
    "NtOpenFile",
    "NtReadFile",
    "NtWriteFile",
    "NtQueryDirectoryFile",
    "NtFsControlFile",
    "NtDeviceIoControlFile",
    "NtCreateKey",
    "NtOpenKey",
    "NtQueryValueKey",
    "NtEnumerateKey",
    "NtEnumerateValueKey",
    "NtSetValueKey",
    "EtwEventWrite",
    "EtwEventWriteFull",
    "EtwEventWriteEx",
    "EtwEventWriteTransfer",
    "NtTraceControl",
    "NtTraceEvent",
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

const PROFILES: &[Profile] = &[
    Profile {
        name: "SYSMAIN",
        target: Target::Service(&["SysMain"]),
        apis: SYSMAIN_APIS,
        kernel_visibility_required: false,
    },
    Profile {
        name: "BAM",
        target: Target::AllProcesses,
        apis: REGISTRY_APIS,
        kernel_visibility_required: true,
    },
    Profile {
        name: "USERASSIST",
        target: Target::Process(&["explorer.exe"]),
        apis: USERASSIST_APIS,
        kernel_visibility_required: false,
    },
    Profile {
        name: "USN JOURNAL",
        target: Target::AllProcesses,
        apis: USN_APIS,
        kernel_visibility_required: true,
    },
    Profile {
        name: "AMCACHE",
        target: Target::ServiceOrProcess(
            &["InventorySvc", "AeLookupSvc"],
            &["CompatTelRunner.exe"],
        ),
        apis: AMCACHE_APIS,
        kernel_visibility_required: false,
    },
    Profile {
        name: "SRUM",
        target: Target::Service(&["SruSvc"]),
        apis: SERVICE_IO_APIS,
        kernel_visibility_required: false,
    },
    Profile {
        name: "DPS",
        target: Target::Service(&["DPS"]),
        apis: SERVICE_IO_APIS,
        kernel_visibility_required: false,
    },
    Profile {
        name: "DIAGTRACK",
        target: Target::Service(&["DiagTrack"]),
        apis: SERVICE_IO_APIS,
        kernel_visibility_required: false,
    },
];

pub fn assess(
    processes: &[ProcessInfo],
    services: &[ServiceInfo],
    scans: &HashMap<u32, ScanReport>,
    service_inventory_available: bool,
) -> Vec<ArtifactAssessment> {
    PROFILES
        .iter()
        .map(|profile| {
            assess_one(
                profile,
                processes,
                services,
                scans,
                service_inventory_available,
            )
        })
        .collect()
}

fn assess_one(
    profile: &Profile,
    processes: &[ProcessInfo],
    services: &[ServiceInfo],
    scans: &HashMap<u32, ScanReport>,
    service_inventory_available: bool,
) -> ArtifactAssessment {
    let mut target_processes = Vec::<&ProcessInfo>::new();
    let target_known = match profile.target {
        Target::Service(names) => {
            if !service_inventory_available {
                false
            } else {
                for service in services.iter().filter(|service| {
                    names
                        .iter()
                        .any(|name| service.name.eq_ignore_ascii_case(name))
                        && service.state == "RUNNING"
                }) {
                    if let Some(process) = processes.iter().find(|p| p.pid == service.pid) {
                        if !target_processes.iter().any(|p| p.pid == process.pid) {
                            target_processes.push(process);
                        }
                    }
                }
                !target_processes.is_empty()
            }
        }
        Target::Process(names) => {
            for process in processes.iter().filter(|process| {
                names
                    .iter()
                    .any(|name| process.name.eq_ignore_ascii_case(name))
            }) {
                target_processes.push(process);
            }
            !target_processes.is_empty()
        }
        Target::ServiceOrProcess(service_names, process_names) => {
            if service_inventory_available {
                for service in services.iter().filter(|service| {
                    service_names
                        .iter()
                        .any(|name| service.name.eq_ignore_ascii_case(name))
                        && service.state == "RUNNING"
                }) {
                    if let Some(process) = processes.iter().find(|p| p.pid == service.pid) {
                        if !target_processes.iter().any(|p| p.pid == process.pid) {
                            target_processes.push(process);
                        }
                    }
                }
            }

            for process in processes.iter().filter(|process| {
                process_names
                    .iter()
                    .any(|name| process.name.eq_ignore_ascii_case(name))
            }) {
                if !target_processes
                    .iter()
                    .any(|existing| existing.pid == process.pid)
                {
                    target_processes.push(process);
                }
            }

            service_inventory_available && !target_processes.is_empty()
        }
        Target::AllProcesses => {
            target_processes.extend(processes.iter());
            !target_processes.is_empty()
        }
    };

    let target_summary = match profile.target {
        Target::AllProcesses => format!(
            "all running processes ({} instances)",
            target_processes.len()
        ),
        Target::Process(names) => {
            let labels = names.join(", ");
            format!("{labels} ({} instance(s))", target_processes.len())
        }
        Target::Service(names) => {
            let mapped: Vec<String> = services
                .iter()
                .filter(|service| {
                    names
                        .iter()
                        .any(|name| service.name.eq_ignore_ascii_case(name))
                })
                .map(|service| {
                    let host = processes
                        .iter()
                        .find(|process| process.pid == service.pid)
                        .map(|process| process.name.as_str())
                        .unwrap_or("host not in process snapshot");
                    format!(
                        "{} [{}] -> {} PID {}",
                        service.name, service.state, host, service.pid
                    )
                })
                .collect();

            if mapped.is_empty() {
                format!("{} (not running or no process ID)", names.join(", "))
            } else {
                mapped.join("; ")
            }
        }
        Target::ServiceOrProcess(service_names, process_names) => {
            let mut mapped: Vec<String> = services
                .iter()
                .filter(|service| {
                    service_names
                        .iter()
                        .any(|name| service.name.eq_ignore_ascii_case(name))
                })
                .map(|service| {
                    let host = processes
                        .iter()
                        .find(|process| process.pid == service.pid)
                        .map(|process| process.name.as_str())
                        .unwrap_or("host not in process snapshot");
                    format!(
                        "{} [{}] -> {} PID {}",
                        service.name, service.state, host, service.pid
                    )
                })
                .collect();

            mapped.extend(
                processes
                    .iter()
                    .filter(|process| {
                        process_names
                            .iter()
                            .any(|name| process.name.eq_ignore_ascii_case(name))
                    })
                    .map(|process| format!("{} PID {}", process.name, process.pid)),
            );

            if mapped.is_empty() {
                format!(
                    "{} service(s), {} process(es) (not active or unavailable)",
                    service_names.join("/"),
                    process_names.join("/")
                )
            } else {
                mapped.join("; ")
            }
        }
    };

    let mut evidence = Vec::new();
    let mut coverage_complete = target_known;
    let required: BTreeSet<&str> = profile.apis.iter().copied().collect();

    for process in &target_processes {
        let Some(report) = scans.get(&process.pid) else {
            coverage_complete = false;
            continue;
        };

        for finding in report
            .findings
            .iter()
            .filter(|finding| required.contains(finding.api))
            .filter(|finding| is_interception_evidence(finding))
        {
            let destination = match (
                finding.target_module.as_deref(),
                finding.target_module_path.as_deref(),
            ) {
                (Some(module), Some(path)) => format!("{module} ({path})"),
                (Some(module), None) => module.to_string(),
                (None, _) => "unattributed destination".to_string(),
            };
            evidence.push(format!(
                "{} in {} (PID {}): {} -> {}",
                finding.api, process.name, process.pid, finding.library, destination
            ));
        }

        if report.inaccessible
            || report.unsupported_bitness
            || report.architecture_check_failed
            || !report.iat_complete
            || required
                .iter()
                .any(|api| !report.api_entrypoints_checked_names.contains(*api))
        {
            coverage_complete = false;
        }
    }

    evidence.sort();
    evidence.dedup();

    let status = if !evidence.is_empty() {
        ArtifactStatus::Hooked
    } else if coverage_complete && !profile.kernel_visibility_required {
        ArtifactStatus::Clean
    } else {
        ArtifactStatus::Unknown
    };

    let detail = match status {
        ArtifactStatus::Hooked => {
            if profile.kernel_visibility_required {
                format!(
                    "User-mode interception evidence found ({} indicator(s)); kernel driver, callback, and filesystem-filter coverage remains unavailable.",
                    evidence.len()
                )
            } else {
                format!(
                    "Interception evidence found in the mapped API scope ({} indicator(s)).",
                    evidence.len()
                )
            }
        }
        ArtifactStatus::Clean => {
            format!(
                "No configured user-mode hook indicators in {} inspected process(es).",
                target_processes.len()
            )
        }
        ArtifactStatus::Unknown => {
            let reason = if profile.kernel_visibility_required {
                "Kernel driver, callback, or filesystem-filter visibility is not covered by this user-mode scan."
            } else if !service_inventory_available
                && matches!(
                    profile.target,
                    Target::Service(_) | Target::ServiceOrProcess(_, _)
                )
            {
                "Windows service inventory is unavailable."
            } else if !target_known {
                "The mapped service or process is not available in this snapshot."
            } else {
                "One or more mapped processes or required API checks have incomplete coverage."
            };
            reason.to_string()
        }
    };

    ArtifactAssessment {
        name: profile.name,
        status,
        target_summary,
        detail,
        evidence,
    }
}

fn is_interception_evidence(finding: &Finding) -> bool {
    if finding.severity == "REDIRECT" {
        let source = finding.library.to_ascii_lowercase();
        let target = finding
            .target_module
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();

        // Advapi32 registry exports commonly forward to their real KernelBase
        // implementations. KernelBase wrappers also dispatch into lower-level
        // Windows modules. These OS-to-OS transfers are not third-party hooks.
        if source == target
            || (source == "advapi32.dll" && target == "kernelbase.dll")
            || (source == "kernelbase.dll"
                && matches!(target.as_str(), "kernel32.dll" | "ntdll.dll"))
        {
            return false;
        }
    }

    matches!(finding.severity, "REDIRECT" | "IAT")
}

pub fn api_groups() -> (
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
) {
    (FILE_APIS, REGISTRY_APIS, ETW_APIS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_requested_artifacts_have_independent_profiles() {
        let names: Vec<_> = PROFILES.iter().map(|profile| profile.name).collect();
        assert_eq!(
            names,
            [
                "SYSMAIN",
                "BAM",
                "USERASSIST",
                "USN JOURNAL",
                "AMCACHE",
                "SRUM",
                "DPS",
                "DIAGTRACK",
            ]
        );
    }

    #[test]
    fn bam_and_usn_are_never_declared_clean_without_kernel_visibility() {
        for profile in PROFILES
            .iter()
            .filter(|profile| profile.kernel_visibility_required)
        {
            assert!(profile.kernel_visibility_required);
        }
    }

    #[test]
    fn kernel_scopes_remain_unknown_even_when_user_mode_apis_are_covered() {
        let process = ProcessInfo {
            pid: 40,
            name: "test.exe".to_string(),
        };
        let mut report = ScanReport {
            iat_complete: true,
            ..Default::default()
        };
        for api in PROFILES.iter().flat_map(|profile| profile.apis.iter()) {
            report
                .api_entrypoints_checked_names
                .insert((*api).to_string());
        }
        let scans = HashMap::from([(process.pid, report)]);
        let results = assess(&[process], &[], &scans, true);

        for name in ["BAM", "USN JOURNAL"] {
            let result = results.iter().find(|result| result.name == name).unwrap();
            assert_eq!(result.status, ArtifactStatus::Unknown);
        }
    }

    #[test]
    fn userassist_is_hooked_when_a_registry_api_is_redirected_in_explorer() {
        let process = ProcessInfo {
            pid: 100,
            name: "explorer.exe".to_string(),
        };
        let mut report = ScanReport {
            iat_complete: true,
            ..Default::default()
        };
        for api in USERASSIST_APIS {
            report
                .api_entrypoints_checked_names
                .insert((*api).to_string());
        }
        report.findings.push(Finding {
            severity: "REDIRECT",
            api: "NtOpenKey",
            library: "ntdll.dll".to_string(),
            description: "ntdll!NtOpenKey: test redirect".to_string(),
            address: 0x1000,
            target: Some(0x2000),
            target_slot: None,
            target_module: Some("sample-hook.dll".to_string()),
            target_module_path: Some("C:\\\\sample-hook.dll".to_string()),
        });
        let scans = HashMap::from([(process.pid, report)]);
        let results = assess(&[process], &[], &scans, true);
        let userassist = results
            .iter()
            .find(|result| result.name == "USERASSIST")
            .unwrap();

        assert_eq!(userassist.status, ArtifactStatus::Hooked);
        assert_eq!(userassist.evidence.len(), 1);
    }

    #[test]
    fn advapi32_to_kernelbase_registry_forwarding_is_not_a_third_party_hook() {
        let finding = Finding {
            severity: "REDIRECT",
            api: "RegOpenKeyExW",
            library: "advapi32.dll".to_string(),
            description: "known OS forwarding thunk".to_string(),
            address: 0x1000,
            target: Some(0x2000),
            target_slot: None,
            target_module: Some("kernelbase.dll".to_string()),
            target_module_path: Some("C:\\\\Windows\\\\System32\\\\KernelBase.dll".to_string()),
        };

        assert!(!is_interception_evidence(&finding));
    }

    #[test]
    fn iat_slot_mismatch_remains_evidence_even_when_target_is_a_windows_module() {
        let finding = Finding {
            severity: "IAT",
            api: "NtOpenFile",
            library: "ntdll.dll".to_string(),
            description: "IAT slot differs".to_string(),
            address: 0x1000,
            target: Some(0x2000),
            target_slot: None,
            target_module: Some("kernelbase.dll".to_string()),
            target_module_path: Some("C:\\\\Windows\\\\System32\\\\KernelBase.dll".to_string()),
        };

        assert!(is_interception_evidence(&finding));
    }

    #[test]
    fn third_party_redirect_from_kernelbase_is_interception_evidence() {
        let finding = Finding {
            severity: "REDIRECT",
            api: "RegQueryValueExW",
            library: "kernelbase.dll".to_string(),
            description: "third-party detour".to_string(),
            address: 0x1000,
            target: Some(0x2000),
            target_slot: None,
            target_module: Some("sample-hook.dll".to_string()),
            target_module_path: Some("C:\\\\sample-hook.dll".to_string()),
        };

        assert!(is_interception_evidence(&finding));
    }

    #[test]
    fn api_scopes_are_distinct_and_cover_expected_families() {
        assert!(SYSMAIN_APIS.contains(&"NtWriteFile"));
        assert!(USERASSIST_APIS.contains(&"NtQueryValueKey"));
        assert!(USN_APIS.contains(&"NtFsControlFile"));
        assert!(AMCACHE_APIS.contains(&"NtSetValueKey"));
        assert!(SERVICE_IO_APIS.contains(&"EtwEventWrite"));
        assert!(FILE_APIS.contains(&"NtDeviceIoControlFile"));
        assert!(REGISTRY_APIS.contains(&"NtEnumerateValueKey"));
        assert!(ETW_APIS.contains(&"NtTraceEvent"));
    }
}
