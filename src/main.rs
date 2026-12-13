#[cfg(windows)]
mod console;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use hook_fucker::{artifacts, cli, kernel, memory, process, services, strings};
#[cfg(windows)]
use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(windows)]
use std::time::Instant;

#[cfg(windows)]
fn main() {
    let _terminal_mode = console::VirtualTerminalMode::enable();
    let options = match cli::parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            console::print_error(&format!("{error:#}"));
            console::wait_for_exit();
            return;
        }
    };
    if options.help {
        println!("{}", cli::USAGE);
        return;
    }
    if let Err(error) = run(options.verbose) {
        console::print_error(&format!("{error:#}"));
    }

    console::wait_for_exit();
}

#[cfg(windows)]
fn run(verbose: bool) -> Result<()> {
    let package_version = env!("CARGO_PKG_VERSION");
    let display_version = package_version
        .strip_suffix(".0")
        .unwrap_or(package_version);
    console::show_intro();

    let started = Instant::now();
    let processes = process::enumerate()?;
    let (service_list, service_error) = match services::enumerate() {
        Ok(items) => (items, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };

    let (driver_list, driver_error) = match services::enumerate_drivers() {
        Ok(items) => (items, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };
    let filter_inventory = kernel::enumerate_filters();
    let loaded_driver_inventory = kernel::enumerate_loaded_drivers();

    console::print_scan_header(
        processes.len(),
        service_list.len(),
        &format!("v{display_version}"),
    );
    let progress = console::ProgressBar::new(processes.len());
    let mut scans = HashMap::<u32, memory::ScanReport>::new();

    for (index, process_info) in processes.iter().enumerate() {
        progress.update(index, &process_info.name, process_info.pid);
        if let Ok(report) = memory::scan_process(process_info) {
            scans.insert(process_info.pid, report);
        }
        progress.update(index + 1, &process_info.name, process_info.pid);
    }
    progress.finish();

    let artifact_results =
        artifacts::assess(&processes, &service_list, &scans, service_error.is_none());

    let mut hook_module_paths = BTreeMap::<String, BTreeSet<String>>::new();
    let mut process_hook_candidates = BTreeMap::<String, (BTreeSet<String>, BTreeSet<u32>)>::new();

    for (pid, report) in &scans {
        let Some(process_info) = processes.iter().find(|process| process.pid == *pid) else {
            continue;
        };

        for finding in &report.findings {
            if !artifacts::is_process_hook_candidate(finding, &process_info.name) {
                continue;
            }

            let Some(module_name) = finding.target_module.as_deref() else {
                continue;
            };
            let key = format!("{} -> {}", process_info.name, module_name);
            let entry = process_hook_candidates
                .entry(key)
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            entry.0.insert(finding.api.to_string());
            entry.1.insert(*pid);

            let Some(module_path) = finding.target_module_path.as_deref() else {
                continue;
            };
            let class = memory::classify_redirect(
                &process_info.name,
                report.process_image_path.as_deref(),
                Some(module_name),
                Some(module_path),
            );
            if matches!(
                class,
                memory::RedirectClass::ExternalModule | memory::RedirectClass::ApplicationBundle
            ) {
                hook_module_paths
                    .entry(module_path.to_string())
                    .or_default()
                    .insert(finding.api.to_string());
            }
        }
    }

    print_artifact_results(&artifact_results);
    print_overall_verdict(&artifact_results);

    if !process_hook_candidates.is_empty() {
        print_process_candidates(&process_hook_candidates);
    }
    if !hook_module_paths.is_empty() {
        print_static_module_clues(&hook_module_paths);
    }

    print_kernel_inventory(
        &driver_list,
        driver_error.as_deref(),
        &loaded_driver_inventory,
        &filter_inventory,
        verbose,
    );
    print_limitations();

    println!("\n  Elapsed: {:.2?}", started.elapsed());
    Ok(())
}

#[cfg(windows)]
fn print_artifact_results(results: &[artifacts::ArtifactAssessment]) {
    console::print_section("ARTIFACT CHECKS");

    for result in results {
        print!("  {:<13}", result.name);
        console::print_tag(result.status.label());
        println!();

        console::print_wrapped(5, &format!("Target: {}", result.target_summary));
        console::print_wrapped(5, &format!("Detail: {}", result.detail));

        for evidence in &result.evidence {
            console::print_wrapped(7, &format!("- {evidence}"));
        }
        println!();
    }
}

#[cfg(windows)]
fn print_overall_verdict(results: &[artifacts::ArtifactAssessment]) {
    let hooked = results
        .iter()
        .filter(|result| result.status == artifacts::ArtifactStatus::Hooked)
        .count();
    let clean = results
        .iter()
        .filter(|result| result.status == artifacts::ArtifactStatus::Clean)
        .count();
    let unknown = results
        .iter()
        .filter(|result| result.status == artifacts::ArtifactStatus::Unknown)
        .count();

    let (label, explanation) = if hooked > 0 {
        (
            "HOOK INDICATORS FOUND",
            format!("Attributable interception evidence was found in {hooked} artifact scope(s)."),
        )
    } else if unknown > 0 {
        (
            "INCONCLUSIVE",
            format!(
                "No artifact-specific hook was confirmed. {unknown} artifact scope(s) remain UNKNOWN."
            ),
        )
    } else {
        (
            "NO HOOK INDICATORS",
            "No configured hook indicators were found in the inspected artifact scopes."
                .to_string(),
        )
    };

    console::print_section("OVERALL VERDICT");
    print!("  Result: ");
    console::print_tag(label);
    println!();
    console::print_wrapped(4, &explanation);
    console::print_wrapped(
        4,
        &format!("Artifact scopes: {hooked} HOOKED  |  {clean} CLEAN  |  {unknown} UNKNOWN"),
    );

    if hooked > 0 {
        console::print_wrapped(
            4,
            "A hook indicates interception; it does not prove malicious intent or that a specific file was hidden.",
        );
    }
}

#[cfg(windows)]
fn print_process_candidates(candidates: &BTreeMap<String, (BTreeSet<String>, BTreeSet<u32>)>) {
    console::print_section("PROCESS-LEVEL REDIRECT CANDIDATES");
    console::print_wrapped(
        4,
        "These are process findings only. They are not automatically evidence that an artifact is being filtered.",
    );

    for (target, (apis, pids)) in candidates {
        console::print_wrapped(4, target);
        console::print_wrapped(
            7,
            &format!(
                "APIs: {}",
                apis.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
        console::print_wrapped(
            7,
            &format!(
                "PIDs: {}",
                pids.iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        println!();
    }
}

#[cfg(windows)]
fn print_static_module_clues(modules: &BTreeMap<String, BTreeSet<String>>) {
    console::print_section("STATIC MODULE STRING CLUES");

    for (module_path, apis) in modules {
        console::print_wrapped(4, &format!("Module: {module_path}"));
        console::print_wrapped(
            7,
            &format!(
                "APIs: {}",
                apis.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );

        match strings::extract_path_literals(module_path) {
            Ok(candidates) if !candidates.is_empty() => {
                console::print_wrapped(7, "Embedded path/registry strings:");
                for candidate in candidates {
                    console::print_wrapped(9, &format!("- {candidate}"));
                }
            }
            Ok(_) => console::print_wrapped(7, "No valid embedded path/registry strings found."),
            Err(error) => {
                console::print_wrapped(7, &format!("String inspection unavailable: {error}"));
            }
        }
        println!();
    }

    console::print_wrapped(
        4,
        "Static strings are clues only; they do not prove which arguments a redirect filters.",
    );
}

#[cfg(windows)]
fn print_kernel_inventory(
    driver_services: &[services::DriverServiceInfo],
    driver_error: Option<&str>,
    loaded_drivers: &kernel::LoadedDriverInventory,
    filters: &kernel::FilterInventory,
    verbose: bool,
) {
    console::print_section("KERNEL INVENTORY");

    console::print_subsection("DRIVER SERVICES");
    match driver_error {
        Some(error) => console::print_wrapped(4, &format!("Unavailable: {error}")),
        None => {
            let running = driver_services
                .iter()
                .filter(|driver| driver.state == "RUNNING")
                .count();
            let registered_by_kind = driver_kind_counts(driver_services, false);
            let running_by_kind = driver_kind_counts(driver_services, true);

            console::print_wrapped(
                4,
                &format!(
                    "Registered: {}  ({})",
                    driver_services.len(),
                    registered_by_kind
                ),
            );
            console::print_wrapped(4, &format!("Running:    {running}  ({running_by_kind}"));

            if verbose {
                for kind in ["KERNEL DRIVER", "FILESYSTEM DRIVER", "OTHER DRIVER"] {
                    let group: Vec<_> = driver_services
                        .iter()
                        .filter(|driver| driver.driver_kind == kind && driver.state == "RUNNING")
                        .collect();
                    if group.is_empty() {
                        continue;
                    }

                    console::print_subsection(&format!("RUNNING {kind}S"));
                    for driver in group {
                        console::print_wrapped(
                            6,
                            &format!("{} — {}", driver.name, driver.display_name),
                        );
                    }
                }
            }
        }
    }

    console::print_subsection("LOADED DRIVER IMAGES");
    if loaded_drivers.complete {
        console::print_wrapped(
            4,
            &format!("Resolved image paths: {}", loaded_drivers.drivers.len()),
        );
    } else {
        console::print_wrapped(
            4,
            &format!(
                "Inventory incomplete: {}",
                loaded_drivers
                    .issue
                    .as_deref()
                    .unwrap_or("unspecified enumeration error")
            ),
        );
        console::print_wrapped(
            4,
            &format!("Resolved image paths: {}", loaded_drivers.drivers.len()),
        );
    }
    if verbose {
        for driver in &loaded_drivers.drivers {
            console::print_wrapped(6, &driver.path);
        }
    }

    console::print_subsection("FILTER MANAGER");
    if filters.complete {
        let active = filters
            .filters
            .iter()
            .filter(|filter| filter.instances.is_some_and(|count| count > 0))
            .count();
        let inactive = filters
            .filters
            .iter()
            .filter(|filter| filter.instances == Some(0))
            .count();
        let unknown = filters
            .filters
            .iter()
            .filter(|filter| filter.instances.is_none())
            .count();

        console::print_wrapped(
            4,
            &format!(
                "Filters: {} total  |  {active} active  |  {inactive} no instances  |  {unknown} instance count unknown",
                filters.filters.len()
            ),
        );
    } else {
        console::print_wrapped(
            4,
            &format!(
                "Inventory incomplete: {}",
                filters
                    .issue
                    .as_deref()
                    .unwrap_or("unspecified enumeration error")
            ),
        );
    }

    println!();
    println!(
        "      {:<20} {:<14} {:>9} {:>10}  {}",
        "FILTER", "TYPE", "INSTANCES", "ALTITUDE", "DRIVER"
    );
    println!(
        "      {:<20} {:<14} {:>9} {:>10}  {}",
        "--------------------", "--------------", "---------", "----------", "----------------"
    );

    for filter in filters
        .filters
        .iter()
        .filter(|filter| verbose || filter.instances != Some(0))
    {
        let instances = filter
            .instances
            .map(|count| count.to_string())
            .unwrap_or_else(|| "?".to_string());
        let altitude = filter.altitude.as_deref().unwrap_or("?");
        let driver = kernel::driver_for_filter(&filter.name, &loaded_drivers.drivers);
        let image_name = driver
            .map(|item| item.path.rsplit(['\\', '/']).next().unwrap_or(&item.path))
            .unwrap_or("-");

        println!(
            "      {:<20} {:<14} {:>9} {:>10}  {}",
            filter.name, filter.kind, instances, altitude, image_name
        );

        if verbose {
            if let Some(driver) = driver {
                console::print_wrapped(8, &format!("Image: {}", driver.path));
            }
        }
    }

    console::print_wrapped(
        4,
        "Inventory only: a registered/loaded driver or minifilter is not, by itself, evidence of a hook.",
    );
}

#[cfg(windows)]
fn driver_kind_counts(drivers: &[services::DriverServiceInfo], running_only: bool) -> String {
    let mut counts = BTreeMap::<&str, usize>::new();
    for driver in drivers
        .iter()
        .filter(|driver| !running_only || driver.state == "RUNNING")
    {
        *counts.entry(driver.driver_kind).or_default() += 1;
    }

    if counts.is_empty() {
        return "none".to_string();
    }

    counts
        .iter()
        .map(|(kind, count)| {
            let short_name = match *kind {
                "KERNEL DRIVER" => "kernel",
                "FILESYSTEM DRIVER" => "filesystem",
                _ => "other",
            };
            format!("{count} {short_name}")
        })
        .collect::<Vec<_>>()
        .join("  |  ")
}

#[cfg(windows)]
fn print_limitations() {
    console::print_section("LIMITATIONS");
    console::print_wrapped(
        4,
        &format!(
            "User-mode checks cover {} configured NTDLL APIs plus direct KernelBase/Advapi32 wrappers; API-set aliases are not fully resolved.",
            hook_fucker::iat::CONFIGURED_API_COUNT
        ),
    );
    console::print_wrapped(
        4,
        "Kernel driver code, callback pointers, dispatch integrity, and minifilter callback routines are not inspected. BAM and USN therefore remain UNKNOWN.",
    );
    console::print_wrapped(
        4,
        "Live filename/path arguments and direct syscalls are not traced.",
    );
}

#[cfg(not(windows))]
fn main() {
    eprintln!("HOOK FUCKER is a Windows-only process inspection tool.");
}
