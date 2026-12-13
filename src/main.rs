#[cfg(windows)]
mod console;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use hook_fucker::{memory, process};
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
fn main() {
    if let Err(error) = run() {
        console::print_error(&format!("{error:#}"));
    }

    console::wait_for_exit();
}

#[cfg(windows)]
fn run() -> Result<()> {
    let package_version = env!("CARGO_PKG_VERSION");
    let display_version = package_version.strip_suffix(".0").unwrap_or(package_version);
    console::show_intro(&format!("v{display_version}"));

    let started = Instant::now();
    let processes = process::enumerate()?;
    let total = processes.len();
    console::print_scan_header(total);
    let progress = console::ProgressBar::new(total);

    let mut inspected = 0usize;
    let mut inaccessible = 0usize;
    let mut unsupported_architecture = 0usize;
    let mut architecture_check_failed = 0usize;
    let mut failed = 0usize;
    let mut regions = 0usize;
    let mut truncated_regions = 0usize;
    let mut partial_regions = 0usize;
    let mut unreadable_regions = 0usize;
    let mut bytes_read = 0usize;
    let mut iat_redirections = 0usize;
    let mut iat_checked_processes = 0usize;
    let mut iat_incomplete_processes = 0usize;
    let mut iat_modules_seen = 0usize;
    let mut iat_modules_parsed = 0usize;
    let mut iat_modules_unparsed = 0usize;
    let mut iat_import_tables_incomplete = 0usize;
    let mut iat_apis_resolved = 0usize;
    let mut api_entrypoints_checked = 0usize;
    let mut api_entrypoints_unreadable = 0usize;
    let mut api_entrypoint_inline_findings = 0usize;
    let mut findings_total = 0usize;
    let mut reports = Vec::new();
    let mut errors = Vec::new();

    for (index, process_info) in processes.into_iter().enumerate() {
        progress.update(index, &process_info.name, process_info.pid);

        match memory::scan_process(&process_info) {
            Ok(report) => {
                if report.inaccessible {
                    inaccessible += 1;
                } else if report.unsupported_bitness {
                    unsupported_architecture += 1;
                } else if report.architecture_check_failed {
                    architecture_check_failed += 1;
                } else {
                    inspected += 1;
                }
                regions += report.regions_scanned;
                truncated_regions += report.regions_truncated;
                partial_regions += report.regions_partial;
                unreadable_regions += report.regions_unreadable;
                bytes_read += report.bytes_read;
                iat_redirections += report.iat_hooks_found;
                api_entrypoints_checked += report.api_entrypoints_checked;
                api_entrypoints_unreadable += report.api_entrypoints_unreadable;
                api_entrypoint_inline_findings += report.api_entrypoint_inline_findings;
                if report.iat_checked {
                    iat_checked_processes += 1;
                    iat_modules_seen += report.iat_modules_seen;
                    iat_modules_parsed += report.iat_modules_parsed;
                    iat_modules_unparsed += report.iat_modules_unparsed;
                    iat_import_tables_incomplete += report.iat_modules_import_incomplete;
                    iat_apis_resolved += report.iat_apis_resolved;
                    if !report.iat_complete {
                        iat_incomplete_processes += 1;
                    }
                }
                findings_total += report.findings.len();
                reports.push((process_info.clone(), report));
            }
            Err(error) => {
                failed += 1;
                errors.push((process_info.clone(), format!("{error:#}")));
            }
        }

        progress.update(index + 1, &process_info.name, process_info.pid);
    }

    progress.finish();

    for (process_info, report) in reports {
        if report.inaccessible
            || report.unsupported_bitness
            || report.architecture_check_failed
            || !report.findings.is_empty()
            || (report.iat_checked && !report.iat_complete)
        {
            println!(
                "\nPROCESS  {}  (PID {})",
                process_info.name, process_info.pid
            );
        }

        if report.inaccessible {
            println!("  [UNAVAILABLE] Process memory could not be opened.");
        }
        if report.unsupported_bitness {
            println!(
                "  [UNSUPPORTED] WOW64 process skipped; x86 memory decoding is not implemented."
            );
        }
        if report.architecture_check_failed {
            println!("  [INCOMPLETE] Process architecture could not be determined.");
        }
        if report.iat_checked && !report.iat_complete {
            println!(
                "  [IAT INCOMPLETE] {}",
                report.iat_issue.unwrap_or("IAT coverage is incomplete.")
            );
            println!(
                "      Modules parsed: {}/{}; import tables incomplete: {}; configured APIs resolved: {}/6",
                report.iat_modules_parsed,
                report.iat_modules_seen,
                report.iat_modules_import_incomplete,
                report.iat_apis_resolved
            );
        }

        for finding in report.findings {
            println!(
                "  [{}] {} @ 0x{:016X}",
                finding.severity, finding.description, finding.address
            );
            if let Some(slot) = finding.target_slot {
                println!("      -> pointer slot 0x{slot:016X}");
            }
            if let Some(target) = finding.target {
                println!("      -> destination 0x{target:016X}");
                if let Some(module) = finding.target_module {
                    println!("      -> destination module: {module}");
                } else {
                    println!(
                        "      -> destination module: not attributed in the loaded-module snapshot"
                    );
                }
            }
        }
    }

    for (process_info, error) in errors {
        println!(
            "\nPROCESS  {}  (PID {})\n  [ERROR] Scan incomplete: {}",
            process_info.name, process_info.pid, error
        );
    }

    println!("\nSCAN SUMMARY");
    println!("Processes discovered:       {total}");
    println!("Processes inspected:        {inspected}");
    println!("Processes inaccessible:     {inaccessible}");
    println!("Unsupported WOW64 processes: {unsupported_architecture}");
    println!("Architecture check failures: {architecture_check_failed}");
    println!("Processes with errors:       {failed}");
    println!("Executable regions visited:  {regions}");
    println!("Regions sampled partially:   {truncated_regions}");
    println!("Regions partially readable:  {partial_regions}");
    println!("Regions unreadable:          {unreadable_regions}");
    println!("Bytes read:                  {bytes_read}");
    println!("IAT checks attempted:        {iat_checked_processes}");
    println!("IAT checks incomplete:       {iat_incomplete_processes}");
    println!("IAT modules parsed:           {iat_modules_parsed}/{iat_modules_seen}");
    println!("IAT modules not parsed:       {iat_modules_unparsed}");
    println!("IAT import tables incomplete: {iat_import_tables_incomplete}");
    println!("IAT API exports resolved:     {iat_apis_resolved}");
    println!("API entrypoints inspected:    {api_entrypoints_checked}");
    println!("API entrypoints unreadable:   {api_entrypoints_unreadable}");
    println!("API inline branch findings:   {api_entrypoint_inline_findings}");
    println!("IAT redirections:             {iat_redirections}");
    println!("Findings:                     {findings_total}");
    println!("Elapsed:                     {:.2?}", started.elapsed());

    if findings_total == 0 {
        println!("No heuristic matches found. This does not prove that the system is clean.");
    }
    println!("A scan may be incomplete when process access or memory reads are restricted.");

    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("HOOK FUCKER is a Windows-only process inspection tool.");
}
