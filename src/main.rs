#[cfg(windows)]
mod console;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use hook_fucker::{
    artifacts,
    memory::{self, RedirectClass},
    process::{self, ProcessInfo},
    services::{self, ServiceInfo},
};
#[cfg(windows)]
use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
struct RedirectGroup {
    process_count: BTreeSet<u32>,
    apis: BTreeSet<String>,
    count: usize,
}

#[cfg(windows)]
fn main() {
    let _terminal_mode = console::VirtualTerminalMode::enable();
    if let Err(error) = run() {
        console::print_error(&format!("{error:#}"));
    }

    console::wait_for_exit();
}

#[cfg(windows)]
fn run() -> Result<()> {
    let package_version = env!("CARGO_PKG_VERSION");
    let display_version = package_version
        .strip_suffix(".0")
        .unwrap_or(package_version);
    console::show_intro();

    let started = Instant::now();
    let processes = process::enumerate()?;
    let service_result = services::enumerate();
    let (service_list, service_error) = match service_result {
        Ok(items) => (items, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };

    let total = processes.len();
    console::print_scan_header(total, service_list.len(), &format!("v{display_version}"));
    let progress = console::ProgressBar::new(total);

    let mut inspected = 0usize;
    let mut inaccessible = 0usize;
    let mut access_errors = BTreeMap::<u32, usize>::new();
    let mut unsupported_architecture = 0usize;
    let mut architecture_check_failed = 0usize;
    let mut failed = 0usize;
    let mut executable_regions = 0usize;
    let mut iat_incomplete = 0usize;
    let mut iat_modules_seen = 0usize;
    let mut iat_modules_parsed = 0usize;
    let mut api_entrypoints_checked = 0usize;
    let mut api_entrypoints_unreadable = 0usize;
    let mut api_redirects = 0usize;
    let mut iat_redirects = 0usize;

    let mut self_redirects = 0usize;
    let mut bundle_redirects = 0usize;
    let mut runtime_redirects = 0usize;
    let mut external_redirects = 0usize;
    let mut unattributed_redirects = 0usize;

    let mut redirect_groups = BTreeMap::<(String, String, String), RedirectGroup>::new();
    let mut scans = HashMap::<u32, memory::ScanReport>::new();

    for (index, process_info) in processes.iter().enumerate() {
        progress.update(index, &process_info.name, process_info.pid);

        match memory::scan_process(process_info) {
            Ok(report) => {
                if report.inaccessible {
                    inaccessible += 1;
                    if let Some(error) = report.open_error {
                        *access_errors.entry(error).or_default() += 1;
                    }
                } else if report.unsupported_bitness {
                    unsupported_architecture += 1;
                } else if report.architecture_check_failed {
                    architecture_check_failed += 1;
                } else {
                    inspected += 1;
                }

                executable_regions += report.regions_scanned;

                if report.iat_checked {
                    iat_modules_seen += report.iat_modules_seen;
                    iat_modules_parsed += report.iat_modules_parsed;
                    if !report.iat_complete {
                        iat_incomplete += 1;
                    }
                }

                if !report.inaccessible && !report.unsupported_bitness {
                    api_entrypoints_checked += report.api_entrypoints_checked;
                    api_entrypoints_unreadable += report.api_entrypoints_unreadable;
                }

                for finding in &report.findings {
                    let is_iat = finding.severity == "IAT";
                    if is_iat {
                        iat_redirects += 1;
                    } else {
                        api_redirects += 1;
                    }

                    let class = memory::classify_redirect(
                        &process_info.name,
                        report.process_image_path.as_deref(),
                        finding.target_module.as_deref(),
                        finding.target_module_path.as_deref(),
                    );

                    let class_name = match class {
                        RedirectClass::ProcessLocal => {
                            self_redirects += 1;
                            "process-local"
                        }
                        RedirectClass::ApplicationBundle => {
                            bundle_redirects += 1;
                            "application-bundle"
                        }
                        RedirectClass::RuntimeDispatch => {
                            runtime_redirects += 1;
                            "runtime"
                        }
                        RedirectClass::ExternalModule => {
                            external_redirects += 1;
                            "external"
                        }
                        RedirectClass::Unattributed => {
                            unattributed_redirects += 1;
                            "unattributed"
                        }
                    };

                    let target = finding
                        .target_module
                        .clone()
                        .unwrap_or_else(|| "unknown target".to_string());
                    let key = (class_name.to_string(), process_info.name.clone(), target);
                    let group = redirect_groups.entry(key).or_insert_with(|| RedirectGroup {
                        process_count: BTreeSet::new(),
                        apis: BTreeSet::new(),
                        count: 0,
                    });
                    group.process_count.insert(process_info.pid);
                    group.count += 1;
                    group.apis.insert(finding.api.to_string());
                }
                scans.insert(process_info.pid, report);
            }
            Err(_) => failed += 1,
        }

        progress.update(index + 1, &process_info.name, process_info.pid);
    }

    progress.finish();

    let artifact_results =
        artifacts::assess(&processes, &service_list, &scans, service_error.is_none());
    console::print_section("ARTIFACT HOOK STATUS");
    for result in &artifact_results {
        println!("  {:<12}: {}", result.name, result.status.label());
        if result.status != artifacts::ArtifactStatus::Clean {
            println!("    {}", result.detail);
        }
        for item in &result.evidence {
            println!("    -> {item}");
        }
    }
    println!();

    print_inventory(&processes, &service_list, service_error.as_deref());
    print_redirects(&redirect_groups);

    let incomplete = inaccessible
        + unsupported_architecture
        + architecture_check_failed
        + failed
        + iat_incomplete
        + api_entrypoints_unreadable;

    console::print_section("ASSESSMENT");
    println!(
        "Processes examined       {inspected:>4} / {total:<4}   ({:.0}%)",
        if total == 0 {
            0.0
        } else {
            inspected as f64 * 100.0 / total as f64
        }
    );
    println!("Access denied / closed   {inaccessible:>4}");
    for (code, count) in &access_errors {
        println!("  Win32 error {code:<4}            {count:>4} process(es)");
    }
    println!("WOW64 not decoded        {unsupported_architecture:>4}");
    println!("Architecture failures   {architecture_check_failed:>4}");
    println!("Scan errors              {failed:>4}");
    println!("Executable regions       {executable_regions:>4}");
    println!(
        "API entrypoints          {api_entrypoints_checked:>4} checked / {api_entrypoints_unreadable} unreadable"
    );
    println!("API entrypoint redirects {api_redirects:>4}");
    println!("IAT redirects            {iat_redirects:>4}");
    println!("IAT modules              {iat_modules_parsed:>4} / {iat_modules_seen}");
    println!();

    println!("Process-local redirects  {self_redirects:>4}");
    println!("App-bundled redirects    {bundle_redirects:>4}");
    println!("Runtime dispatch         {runtime_redirects:>4}");
    println!("External module targets  {external_redirects:>4}");
    println!("Unattributed targets     {unattributed_redirects:>4}");
    println!();

    let hooked_artifacts = artifact_results
        .iter()
        .filter(|result| result.status == artifacts::ArtifactStatus::Hooked)
        .count();
    let unknown_artifacts = artifact_results
        .iter()
        .filter(|result| result.status == artifacts::ArtifactStatus::Unknown)
        .count();

    if hooked_artifacts > 0 {
        println!(
            "VERDICT: HOOK INDICATORS FOUND — {hooked_artifacts} artifact scope(s) contain API interception evidence."
        );
        println!(
            "A hook indicates interception; it does not by itself prove that a file was hidden."
        );
    } else if unknown_artifacts > 0 || incomplete > 0 {
        println!(
            "VERDICT: INCONCLUSIVE — {unknown_artifacts} artifact scope(s) lack sufficient coverage."
        );
    } else {
        println!("VERDICT: CLEAN WITHIN THE INSPECTED USER-MODE API SCOPE.");
    }

    println!(
        "Coverage: {} configured NTDLL exports plus direct KernelBase/Advapi32 wrappers; IAT comparison covers configured NTDLL, KernelBase, and Advapi32 imports; API-set aliases are not fully resolved. Kernel drivers, callbacks, minifilters, and direct syscalls are not inspected.",
        hook_fucker::iat::CONFIGURED_API_COUNT
    );
    println!("Elapsed: {:.2?}", started.elapsed());

    Ok(())
}

#[cfg(windows)]
fn print_inventory(
    processes: &[ProcessInfo],
    services: &[ServiceInfo],
    service_error: Option<&str>,
) {
    console::print_section("PROCESS INVENTORY");

    let mut image_counts = BTreeMap::<String, usize>::new();
    let mut process_by_pid = HashMap::<u32, &str>::new();
    for process in processes {
        *image_counts.entry(process.name.clone()).or_default() += 1;
        process_by_pid.insert(process.pid, &process.name);
    }

    let mut images: Vec<_> = image_counts.iter().collect();
    images.sort_by(|left, right| right.1.cmp(left.1).then_with(|| left.0.cmp(right.0)));
    println!(
        "{} process instances across {} executable names",
        processes.len(),
        image_counts.len()
    );
    for (name, count) in images {
        println!("  x{count:<4} {name}");
    }

    console::print_section("WINDOWS SERVICES");
    match service_error {
        Some(error) => println!("Service inventory unavailable: {error}"),
        None => {
            println!("{} services associated with a process ID", services.len());
            for service in services {
                let process_name = process_by_pid
                    .get(&service.pid)
                    .copied()
                    .unwrap_or("process not in snapshot");
                println!(
                    "  {:<8} PID {:<6} {:<28} {:<30} {}",
                    service.state,
                    service.pid,
                    shorten(process_name, 28),
                    shorten(&service.name, 30),
                    service.display_name
                );
            }
        }
    }
}

#[cfg(windows)]
fn print_redirects(groups: &BTreeMap<(String, String, String), RedirectGroup>) {
    console::print_section("REDIRECTION DETAILS");

    if groups.is_empty() {
        println!("No configured NTDLL API or IAT redirections were observed.");
        return;
    }

    for ((class, process_name, target), group) in groups {
        let apis = group.apis.iter().cloned().collect::<Vec<_>>().join(", ");
        println!(
            "  {:<18} {:<24} -> {:<24} {} event(s) / {} process(es)",
            class,
            shorten(process_name, 24),
            shorten(target, 24),
            group.count,
            group.process_count.len()
        );
        if !apis.is_empty() {
            println!("    APIs: {apis}");
        }
    }
}

#[cfg(windows)]
fn shorten(value: &str, limit: usize) -> String {
    let mut chars = value.chars();
    let mut output: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() && limit > 1 {
        output.pop();
        output.push('…');
    }
    output
}

#[cfg(not(windows))]
fn main() {
    eprintln!("HOOK FUCKER is a Windows-only process inspection tool.");
}
