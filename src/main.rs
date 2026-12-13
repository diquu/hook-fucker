mod hooks;
mod memory;
mod process;

use anyhow::Result;
use clap::Parser;

#[derive(Parser)]
#[command(name = "HOOK FUCKER", version, about = "Read-only Windows hook and memory anomaly scanner")]
struct Args {
    #[arg(long, help = "Skip startup animation")]
    no_intro: bool,
    #[arg(long, help = "Include processes that cannot be opened (reported as inaccessible)")]
    all: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if !args.no_intro {
        println!(r#"
 _   _  ___   ___  _  __   _____ _   _  _____ _  __ _____ ____  
| | | |/ _ \ / _ \| |/ /  |  ___| | | |/ ____| |/ /| ____|  _ \
| |_| | | | | | | | ' /   | |_  | | | | |    | ' / |  _| | |_) |
|  _  | |_| | |_| | . \   |  _| | |_| | |____| . \ | |___|  _ <
|_| |_|\___/ \___/|_|\_\  |_|    \___/ \_____|_|\_\|_____|_| \_\
"#);
        println!("                 Windows inspection toolkit\n");
    }

    if !cfg!(windows) {
        anyhow::bail!("This build target is Windows only.");
    }

    println!("[*] HOOK FUCKER v{}", env!("CARGO_PKG_VERSION"));
    println!("[*] Mode: read-only process and memory inspection");
    println!("[*] Scanning processes...\n");

    let entries = process::enumerate()?;
    let mut findings = 0usize;

    for process in entries {
        match memory::scan_process(&process) {
            Ok(report) => {
                if report.inaccessible && !args.all {
                    continue;
                }
                println!("PROCESS  {}  (PID {})", process.name, process.pid);
                if report.inaccessible {
                    println!("  [!] Unable to open process; try an elevated console.");
                }
                for item in report.findings {
                    findings += 1;
                    println!("  [{}] {} @ 0x{:016X}", item.severity, item.description, item.address);
                    if let Some(target) = item.target { println!("      -> destination 0x{:016X}", target); }
                }
                if report.regions_scanned > 0 {
                    println!("  [i] Executable regions inspected: {}", report.regions_scanned);
                }
                if report.iat_hooks_found > 0 {
                    println!("  [i] NtCreateFile IAT redirections found: {}", report.iat_hooks_found);
                }
                println!();
            }
            Err(error) => {
                println!("PROCESS  {}  (PID {})", process.name, process.pid);
                println!("  [!] Scan incomplete: {error:#}\n");
            }
        }
    }

    println!("[+] Scan complete. Findings: {findings}");
    println!("[i] Heuristic matches are not proof of malicious activity.");
    Ok(())
}
