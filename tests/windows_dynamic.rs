#![cfg(windows)]

use hook_fucker::{memory, process, process::ProcessInfo};

#[test]
fn process_enumerator_includes_the_current_process() {
    let current_pid = std::process::id();
    let processes = process::enumerate().expect("process enumeration should succeed");

    assert!(
        processes.iter().any(|entry| entry.pid == current_pid),
        "the current test process should be visible in the Toolhelp snapshot"
    );
}

#[test]
fn current_process_can_be_inspected_read_only() {
    let current = ProcessInfo {
        pid: std::process::id(),
        name: "windows_dynamic_test".to_string(),
    };

    let report = memory::scan_process(&current)
        .expect("the scanner should complete a read-only self-process inspection");

    assert!(
        !report.inaccessible,
        "the current process should be readable"
    );
    assert!(
        report.regions_scanned > 0,
        "at least one executable region should be visited"
    );
    assert!(
        report.bytes_read > 0,
        "the scanner should read process memory"
    );
}
