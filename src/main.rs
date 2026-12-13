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
    let service_result = services::enumerate();
    let (service_list, service_error) = match service_result {
        Ok(items) => (items, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };

    let driver_result = services::enumerate_drivers();
    let (driver_list, driver_error) = match driver_result {
        Ok(items) => (items, None),
        Err(error) => (Vec::new(), Some(format!("{error:#}"))),
    };
    let filter_inventory = kernel::enumerate_filters();
    let loaded_driver_inventory = kernel::enumerate_loaded_drivers();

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
    let mut api_entrypoints_available = 0usize;
    let mut api_entrypoints_checked = 0usize;
    let mut api_entrypoints_unreadable = 0usize;
    let mut api_redirects = 0usize;
    let mut iat_redirects = 0usize;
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
                api_entrypoints_available += report.api_entrypoints_available.len();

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
                    if finding.severity == "IAT" {
                        iat_redirects += 1;
                    } else {
                        api_redirects += 1;
                    }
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

    console::print_section("ARTIFACT-SPECIFIC HOOK STATUS");
    println!("HOOKED means an attributable redirect in the mapped process scope; exact path arguments are not traced.");
    for result in &artifact_results {
        println!(
            "  {:<12} {:<8} {}",
            result.name,
            result.status.label(),
            result.target_summary
        );
        println!("      {}", result.detail);
        for item in &result.evidence {
            println!("        - {item}");
        }
    }

    console::print_section("PROCESS-LEVEL REDIRECT CANDIDATES");
    println!("These process findings are not automatically evidence that BAM, USN, or another artifact is filtered.");
    if process_hook_candidates.is_empty() {
        println!("  No attributable third-party process redirects found.");
    } else {
        for (target, (apis, pids)) in &process_hook_candidates {
            let pid_list = pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  {}  [{}]  PID(s): {}",
                target,
                apis.iter().cloned().collect::<Vec<_>>().join(", "),
                pid_list
            );
        }
    }

    console::print_section("STATIC MODULE STRING CLUES");
    if hook_module_paths.is_empty() {
        println!("  No external or application-bundled redirect modules were attributed.");
    }
    for (module_path, apis) in &hook_module_paths {
        println!(
            "  {}  [{}]",
            module_path,
            apis.iter().cloned().collect::<Vec<_>>().join(", ")
        );
        match strings::extract_path_literals(module_path) {
            Ok(candidates) if !candidates.is_empty() => {
                for candidate in candidates {
                    println!("      {candidate}");
                }
            }
            Ok(_) => println!("      No valid embedded path/registry literals found."),
            Err(error) => println!("      String inspection unavailable: {error}"),
        }
    }
    println!(
        "  Static strings are clues only; they do not prove which arguments a redirect filters."
    );
    println!();

    console::print_section("KERNEL DRIVER / FILTER INVENTORY");
    match &driver_error {
        Some(error) => println!("Driver service inventory unavailable: {error}"),
        None => {
            let running = driver_list
                .iter()
                .filter(|driver| driver.state == "RUNNING")
                .count();
            let mut by_kind = BTreeMap::<&str, usize>::new();
            for driver in &driver_list {
                *by_kind.entry(driver.driver_kind).or_default() += 1;
            }
            println!(
                "{} driver services registered; {} RUNNING ({})",
                driver_list.len(),
                running,
                by_kind
                    .iter()
                    .map(|(kind, count)| format!("{kind}: {count}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if verbose {
                for driver in driver_list
                    .iter()
                    .filter(|driver| driver.state == "RUNNING")
                {
                    println!(
                        "  {:<18} {:<28} {}",
                        driver.driver_kind, driver.name, driver.display_name
                    );
                }
            }
        }
    }

    if loaded_driver_inventory.complete {
        println!(
            "{} loaded kernel driver image(s) resolved",
            loaded_driver_inventory.drivers.len()
        );
    } else {
        println!(
            "Loaded kernel driver inventory incomplete: {}",
            loaded_driver_inventory
                .issue
                .as_deref()
                .unwrap_or("unspecified enumeration error")
        );
        println!(
            "{} driver image path(s) resolved",
            loaded_driver_inventory.drivers.len()
        );
    }
    if verbose {
        for driver in &loaded_driver_inventory.drivers {
            println!("  {}", driver.path);
        }
    }

    if filter_inventory.complete {
        let active_filters = filter_inventory
            .filters
            .iter()
            .filter(|filter| filter.instances.unwrap_or(0) > 0)
            .count();
        println!(
            "{} Filter Manager filters enumerated; {} have active instances",
            filter_inventory.filters.len(),
            active_filters
        );
    } else {
        println!(
            "Filter Manager inventory incomplete: {}",
            filter_inventory
                .issue
                .as_deref()
                .unwrap_or("unspecified enumeration error")
        );
    }
    for filter in filter_inventory
        .filters
        .iter()
        .filter(|filter| verbose || filter.instances.unwrap_or(0) > 0)
    {
        let instances = filter
            .instances
            .map(|count| format!("{count} instance(s)"))
            .unwrap_or_else(|| "instance count unavailable".to_string());
        let altitude = filter
            .altitude
            .as_deref()
            .map(|value| format!("altitude {value}"))
            .unwrap_or_else(|| "altitude unavailable".to_string());
        println!(
            "  {:<14} {:<28} {:<20} {}",
            filter.kind, filter.name, instances, altitude
        );
        if let Some(driver) =
            kernel::driver_for_filter(&filter.name, &loaded_driver_inventory.drivers)
        {
            println!("    image: {}", driver.path);
        }
    }
    println!(
        "Inventory only: a registered/loaded driver or minifilter is not itself evidence of a hook."
    );
    println!();

    let incomplete = inaccessible
        + unsupported_architecture
        + architecture_check_failed
        + failed
        + iat_incomplete
        + api_entrypoints_unreadable
        + usize::from(driver_error.is_some())
        + usize::from(!filter_inventory.complete)
        + usize::from(!loaded_driver_inventory.complete);

    console::print_section("SCAN COVERAGE");
    println!(
        "Readable processes       {inspected:>4} / {total:<4}   ({:.0}%)",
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
    println!(
        "Service inventory        {}",
        service_error
            .as_deref()
            .map(|error| format!("UNAVAILABLE — {error}"))
            .unwrap_or_else(|| format!("{} services", service_list.len()))
    );
    println!(
        "API entrypoints          {api_entrypoints_checked:>4} checked / {api_entrypoints_available} available / {api_entrypoints_unreadable} unreadable"
    );
    println!("Raw inline branch patterns {api_redirects:>4}");
    println!("IAT slot differences      {iat_redirects:>4}");
    println!(
        "Attributable process targets {}",
        process_hook_candidates.len()
    );
    println!("IAT modules parsed       {iat_modules_parsed:>4} / {iat_modules_seen}");
    println!("Executable regions       {executable_regions:>4}");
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
            "VERDICT: ARTIFACT-SCOPE INTERCEPTION EVIDENCE — {hooked_artifacts} scope(s) are HOOKED."
        );
        println!(
            "Interception does not prove malicious intent or that a specific file was hidden."
        );
        if unknown_artifacts > 0 || incomplete > 0 {
            println!(
                "{unknown_artifacts} artifact scope(s) remain UNKNOWN; incomplete coverage can hide additional findings."
            );
        }
    } else if unknown_artifacts > 0 || incomplete > 0 {
        println!(
            "VERDICT: INCONCLUSIVE — no artifact-specific HOOKED scope was established; {unknown_artifacts} scope(s) remain UNKNOWN."
        );
    } else {
        println!("VERDICT: NO HOOK INDICATORS FOUND WITHIN THE INSPECTED SCOPES.");
    }
    if !process_hook_candidates.is_empty() {
        println!(
            "{} process-level redirect target(s) are listed separately and are not used as artifact verdicts.",
            process_hook_candidates.len()
        );
    }

    println!(
        "Kernel visibility: {} driver service(s), {} loaded driver image(s), {} Filter Manager filter(s); callback/dispatch code integrity is not inspected.",
        driver_list.len(),
        loaded_driver_inventory.drivers.len(),
        filter_inventory.filters.len()
    );
    println!(
        "Coverage: {} NTDLL APIs plus direct KernelBase/Advapi32 wrappers; named IAT imports are compared across configured NTDLL, KernelBase, and Advapi32 exports. API-set aliases are not fully resolved. Kernel callbacks/dispatch integrity and direct syscalls remain outside this user-mode scan.",
        hook_fucker::iat::CONFIGURED_API_COUNT
    );
    println!(
        "Path attribution: API and destination DLL are identified; live filename/path arguments are not traced."
    );
    println!("Elapsed: {:.2?}", started.elapsed());

    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("HOOK FUCKER is a Windows-only process inspection tool.");
}
