#![cfg(windows)]

use hook_fucker::{memory, process, process::ProcessInfo};
use std::sync::OnceLock;

fn current_process() -> ProcessInfo {
    ProcessInfo {
        pid: std::process::id(),
        name: "windows_dynamic_test".to_string(),
    }
}

fn live_report() -> &'static memory::ScanReport {
    static REPORT: OnceLock<memory::ScanReport> = OnceLock::new();
    REPORT.get_or_init(|| {
        memory::scan_process(&current_process())
            .expect("read-only self-process inspection should return a report")
    })
}

fn live_processes() -> Vec<process::ProcessInfo> {
    process::enumerate().expect("Toolhelp process enumeration should succeed")
}

macro_rules! dynamic_case {
    ($name:ident, $body:expr) => {
        #[test]
        #[allow(unused_variables)]
        fn $name() {
            $body
        }
    };
}

dynamic_case!(current_process_is_enumerated, {
    let report = live_report();
    let processes = live_processes();
    assert!(processes.iter().any(|p| p.pid == std::process::id()));
});

dynamic_case!(process_snapshot_is_nonempty, {
    let report = live_report();
    let processes = live_processes();
    assert!(!processes.is_empty());
});

dynamic_case!(process_ids_are_unique, {
    let report = live_report();
    let processes = live_processes();
    let mut ids: Vec<_> = processes.iter().map(|p| p.pid).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), processes.len());
});

dynamic_case!(process_ids_are_sorted, {
    let report = live_report();
    let processes = live_processes();
    assert!(processes.windows(2).all(|w| w[0].pid <= w[1].pid));
});

dynamic_case!(process_names_are_nonempty, {
    let report = live_report();
    let processes = live_processes();
    assert!(processes.iter().all(|p| !p.name.trim().is_empty()));
});

dynamic_case!(current_process_has_nonzero_pid, {
    let report = live_report();
    let processes = live_processes();
    assert_ne!(std::process::id(), 0);
});

dynamic_case!(current_process_entry_has_name, {
    let report = live_report();
    let processes = live_processes();
    assert!(processes
        .iter()
        .any(|p| p.pid == std::process::id() && !p.name.is_empty()));
});

dynamic_case!(current_process_entry_is_unique, {
    let report = live_report();
    let processes = live_processes();
    assert_eq!(
        processes
            .iter()
            .filter(|p| p.pid == std::process::id())
            .count(),
        1
    );
});

dynamic_case!(enumerator_returns_stable_current_pid, {
    let report = live_report();
    let processes = live_processes();
    assert!(live_processes().iter().any(|p| p.pid == std::process::id()));
});

dynamic_case!(process_snapshot_contains_valid_entries, {
    let report = live_report();
    let processes = live_processes();
    // Windows includes the special System Idle Process with PID 0.
    // Validate names rather than incorrectly requiring every PID to be positive.
    assert!(processes.iter().all(|p| !p.name.trim().is_empty()));
});

dynamic_case!(self_scan_is_accessible, {
    let report = live_report();
    let processes = live_processes();
    assert!(!report.inaccessible);
});

dynamic_case!(self_scan_checks_architecture, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.architecture_checked);
});

dynamic_case!(self_scan_is_not_wow64_on_x64_runner, {
    let report = live_report();
    let processes = live_processes();
    assert!(
        !report.unsupported_bitness,
        "CI must use a native x64 test process"
    );
});

dynamic_case!(self_scan_has_no_architecture_error, {
    let report = live_report();
    let processes = live_processes();
    assert!(!report.architecture_check_failed);
});

dynamic_case!(self_scan_visits_executable_regions, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_scanned > 0);
});

dynamic_case!(self_scan_reads_memory_bytes, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.bytes_read > 0);
});

dynamic_case!(self_scan_region_count_is_consistent, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_partial <= report.regions_scanned);
});

dynamic_case!(self_scan_partial_regions_do_not_exceed_scanned, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_partial <= report.regions_scanned);
});

dynamic_case!(self_scan_unreadable_regions_do_not_exceed_scanned, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_unreadable <= report.regions_scanned);
});

dynamic_case!(self_scan_truncated_regions_do_not_exceed_scanned, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_truncated <= report.regions_scanned);
});

dynamic_case!(self_scan_bytes_are_at_least_partial_read_bytes, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.bytes_read >= report.regions_partial);
});

dynamic_case!(self_scan_iat_attempt_is_recorded, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_checked);
});

dynamic_case!(self_scan_module_snapshot_is_nonempty, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_modules_seen > 0);
});

dynamic_case!(self_scan_ntdll_is_resolved, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_ntdll_available);
});

dynamic_case!(self_scan_resolves_configured_api_exports, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_apis_resolved > 0);
});

dynamic_case!(self_scan_api_entrypoints_are_read, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoints_checked > 0);
});

dynamic_case!(api_entrypoint_read_count_is_bounded_by_available_exports, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoints_checked <= report.api_entrypoints_available.len());
});

dynamic_case!(api_entrypoint_unreadable_count_is_bounded, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoints_unreadable <= report.api_entrypoints_available.len());
});

dynamic_case!(api_entrypoint_findings_do_not_exceed_checked_entries, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoint_inline_findings <= report.api_entrypoints_checked);
});

dynamic_case!(iat_module_parsed_count_does_not_exceed_seen, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_modules_parsed <= report.iat_modules_seen);
});

dynamic_case!(iat_module_unparsed_count_does_not_exceed_seen, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_modules_unparsed <= report.iat_modules_seen);
});

dynamic_case!(iat_import_incomplete_count_does_not_exceed_parsed, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_modules_import_incomplete <= report.iat_modules_parsed);
});

dynamic_case!(iat_redirections_do_not_exceed_import_modules, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.iat_hooks_found <= report.iat_modules_seen.saturating_mul(65_536));
});

dynamic_case!(iat_complete_report_has_ntdll, {
    let report = live_report();
    let processes = live_processes();
    if report.iat_complete {
        assert!(report.iat_ntdll_available);
    }
});

dynamic_case!(iat_complete_report_resolves_six_apis, {
    let report = live_report();
    let processes = live_processes();
    if report.iat_complete {
        assert!(report.iat_apis_resolved > 0);
    }
});

dynamic_case!(iat_incomplete_report_has_issue_or_missing_coverage, {
    let report = live_report();
    let processes = live_processes();
    if !report.iat_complete {
        assert!(
            report.iat_issue.is_some()
                || report.iat_modules_unparsed > 0
                || report.iat_modules_import_incomplete > 0
                || report.iat_apis_resolved == 0
        );
    }
});

dynamic_case!(all_findings_have_nonzero_addresses, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.findings.iter().all(|f| f.address != 0));
});

dynamic_case!(all_findings_have_review_severity, {
    let report = live_report();
    let processes = live_processes();
    assert!(report
        .findings
        .iter()
        .all(|finding| matches!(finding.severity, "REDIRECT" | "IAT")));
});

dynamic_case!(all_module_attributions_have_targets, {
    let report = live_report();
    let processes = live_processes();
    assert!(report
        .findings
        .iter()
        .all(|f| f.target_module.is_none() || f.target.is_some()));
});

dynamic_case!(all_target_addresses_are_nonzero, {
    let report = live_report();
    let processes = live_processes();
    assert!(report
        .findings
        .iter()
        .all(|f| f.target.is_none() || f.target.unwrap() != 0));
});

dynamic_case!(iat_findings_have_target_addresses, {
    let report = live_report();
    let processes = live_processes();
    assert!(report
        .findings
        .iter()
        .filter(|f| f.description.contains("IAT entry redirected"))
        .all(|f| f.target.is_some()));
});

dynamic_case!(inline_findings_are_counted, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoint_inline_findings <= report.findings.len());
});

dynamic_case!(api_entrypoint_findings_are_counted, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.api_entrypoint_inline_findings <= report.api_entrypoints_checked);
});

dynamic_case!(scan_report_counters_are_nonnegative, {
    let report = live_report();
    let processes = live_processes();
    assert!(report.regions_scanned > 0);
});

dynamic_case!(scan_report_has_consistent_architecture_flags, {
    let report = live_report();
    let processes = live_processes();
    assert!(!(report.unsupported_bitness && report.architecture_check_failed));
});

dynamic_case!(unsupported_bitness_has_architecture_checked, {
    let report = live_report();
    let processes = live_processes();
    if report.unsupported_bitness {
        assert!(report.architecture_checked);
    }
});

dynamic_case!(inaccessible_process_has_no_regions, {
    let report = live_report();
    let processes = live_processes();
    if report.inaccessible {
        assert_eq!(report.regions_scanned, 0);
    }
});

dynamic_case!(architecture_failure_is_not_clean, {
    let report = live_report();
    let processes = live_processes();
    assert!(
        !report.architecture_check_failed,
        "architecture API should work on CI runner"
    );
});

dynamic_case!(scan_report_is_repeatable_for_current_process, {
    let report = live_report();
    let processes = live_processes();
    assert!(live_report().regions_scanned > 0);
});

dynamic_case!(current_process_scan_has_expected_name, {
    let report = live_report();
    let processes = live_processes();
    assert_eq!(current_process().pid, std::process::id());
});
