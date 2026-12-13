#[cfg(windows)]
mod console;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use hook_fucker::{
    memory::{self, RedirectClass, ScanReport},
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
    console::print_scan_header(total, service_list.len());
    let progress = console::ProgressBar::new(total);

    let mut inspected = 0usize;
    let mut inaccessible = 0usize;
    let mut access_errors = BTreeMap::<u32, usize>::new();
    let mut unsupported_architecture = 0usize;
    let mut architecture_check_failed = 0usize;
    let mut failed = 0usize;
    let mut executable_regions = 0usize;
    let mut iat_checked = 0usize;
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
    let mut records = Vec::<(ProcessInfo, ScanReport)>::with_capacity(total);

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
                    iat_checked += 1;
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

                    let (class_name, class_count) = match class {
                        RedirectClass::ProcessLocal => {
                            self_redirects += 1;
                            ("process-local", &mut self_redirects)
                        }
                        RedirectClass::ApplicationBundle => {
                            bundle_redirects += 1;
                            ("application-bundle", &mut bundle_redirects)
                        }
                        RedirectClass::RuntimeDispatch => {
                            runtime_redirects += 1;
                            ("runtime", &mut runtime_redirects)
                        }
                        RedirectClass::ExternalModule => {
                            external_redirects += 1;
                            ("external", &mut external_redirects)
                        }
                        RedirectClass::Unattributed => {
                            unattributed_redirects += 1;
                            ("unattributed", &mut unattributed_redirects)
                        }
                    };
                    let _ = class_count;

                    let target = finding
                        .target_module
                        .clone()
                        .unwrap_or_else(|| "unknown target".to_string());
                    let key = (
                        class_name.to_string(),
                        process_info.name.clone(),
                        target,
                    );
                    let group = redirect_groups.entry(key).or_insert_with(|| RedirectGroup {
                        process_count: BTreeSet::new(),
                        apis: BTreeSet::new(),
                        count: 0,
                    });
                    group.process_count.insert(process_info.pid);
                    group.count += 1;
                    if let Some(api) = finding
                        .description
                        .split_once("ntdll!")
                        .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""))
                    {
                        if !api.is_empty() {
                            group.apis.insert(api.trim_end_matches(':').to_string());
                        }
                    } else if let Some(api) = finding.description.split("ntdll!").nth(1) {
                        group.apis.insert(api.split_whitespace().next().unwrap_or("").to_string());
                    }
                }

                records.push((process_info.clone(), report));
            }
            Err(_) => failed += 1,
        }

        progress.update(index + 1, &process_info.name, process_info.pid);
    }

    progress.finish();

    print_inventory(&processes, &service_list, service_error.as_deref());
    print_redirects(&redirect_groups);

    let incomplete = inaccessible
        + unsupported_architecture
        + architecture_check_failed
        + failed
        + iat_incomplete;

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
    println!("WOW64 not decoded        {unsupported_architecture:>4}");
    println!("Architecture failures   {architecture_check_failed:>4}");
    println!("Scan errors              {failed:>4}");
    println!("Executable regions       {executable_regions:>4}");
    println!(
        "NTDLL entrypoints        {api_entrypoints_checked:>4} checked / {api_entrypoints_unreadable} unreadable"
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

    if external_redirects > 0 || unattributed_redirects > 0 {
        println!(
            "VERDICT: REVIEW REQUIRED — external or unattributed redirections were found."
        );
        println!("A redirection proves interception, not malware by itself.");
    } else if incomplete > 0 {
        println!(
            "VERDICT: INCONCLUSIVE — no external redirections in the inspected targets, but coverage is incomplete."
        );
        println!(
            "Some processes were protected, inaccessible, unsupported, or had incomplete module coverage."
        );
    } else if self_redirects + bundle_redirects + runtime_redirects > 0 {
        println!(
            "VERDICT: NO EXTERNAL HOOKS DETECTED — observed redirects stay inside the process, its install directory, or a known runtime."
        );
    } else {
        println!("VERDICT: NO CONFIGURED HOOKS DETECTED.");
    }

    println!(
        "Coverage note: checks cover six NTDLL file APIs and their IAT imports; this is not a whole-system malware verdict."
    );
    println!("Elapsed: {:.2?}", started.elapsed());

    // Keep reports alive until the summary has finished rendering. This also
    // makes it straightforward to add per-process drill-down output later.
    drop(records);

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
    for (name, count) in images.iter().take(18) {
        println!("  {name:<34} x{count}");
    }
    if images.len() > 18 {
        println!("  ... {} other executable names", images.len() - 18);
    }

    console::print_section("WINDOWS SERVICES");
    match service_error {
        Some(error) => println!("Service inventory unavailable: {error}"),
        None => {
            println!("{} services associated with a running PID", services.len());
            for service in services.iter().take(20) {
                let process_name = process_by_pid
                    .get(&service.pid)
                    .copied()
                    .unwrap_or("process not in snapshot");
                println!(
                    "  {:<30} {:<22} PID {}  {}",
                    shorten(&service.display_name, 30),
                    shorten(&service.name, 22),
                    service.pid,
                    process_name
                );
            }
            if services.len() > 20 {
                println!("  ... {} more services", services.len() - 20);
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
