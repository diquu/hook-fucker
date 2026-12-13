#[cfg(windows)]
mod console;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use hook_fucker::{memory, process};
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
fn main() -> Result<()> {
    console::show_intro();

    println!("HOOK FUCKER v{}", env!("CARGO_PKG_VERSION"));
    println!("Read-only process and memory inspection");
    println!("No command-line arguments or report exports.\n");

    let started = Instant::now();
    let processes = process::enumerate()?;
    let total = processes.len();
    let progress = console::ProgressBar::new(total);

    let mut inspected = 0usize;
    let mut inaccessible = 0usize;
    let mut failed = 0usize;
    let mut regions = 0usize;
    let mut truncated_regions = 0usize;
    let mut partial_regions = 0usize;
    let mut unreadable_regions = 0usize;
    let mut bytes_read = 0usize;
    let mut iat_redirections = 0usize;
    let mut findings_total = 0usize;
    let mut reports = Vec::new();
    let mut errors = Vec::new();

    for (index, process_info) in processes.into_iter().enumerate() {
        progress.update(index, &process_info.name, process_info.pid);

        match memory::scan_process(&process_info) {
            Ok(report) => {
                if report.inaccessible {
                    inaccessible += 1;
                } else {
                    inspected += 1;
                }
                regions += report.regions_scanned;
                truncated_regions += report.regions_truncated;
                partial_regions += report.regions_partial;
                unreadable_regions += report.regions_unreadable;
                bytes_read += report.bytes_read;
                iat_redirections += report.iat_hooks_found;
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
        if report.inaccessible || !report.findings.is_empty() {
            println!(
                "\nPROCESS  {}  (PID {})",
                process_info.name, process_info.pid
            );
        }

        if report.inaccessible {
            println!("  [UNAVAILABLE] Process memory could not be opened.");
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
    println!("Processes with errors:       {failed}");
    println!("Executable regions visited:  {regions}");
    println!("Regions sampled partially:   {truncated_regions}");
    println!("Regions partially readable:  {partial_regions}");
    println!("Regions unreadable:          {unreadable_regions}");
    println!("Bytes read:                  {bytes_read}");
    println!("IAT redirections:            {iat_redirections}");
    println!("Findings:                    {findings_total}");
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
