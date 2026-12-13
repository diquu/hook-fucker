use std::io::{self, Write};
use std::time::{Duration, Instant};

use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind},
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{self, Clear, ClearType},
};

const ART: &str = r"  _    _  ____   ____  _  __
 | |  | |/ __ \ / __ \| |/ /
 | |__| | |  | | |  | | ' /
 |  __  | |  | | |  | |  <
 | |  | | |__| | |__| | . \
 |_|  |_|\____/ \____/|_|\_\

  _____ _   _  _____ _  __ _____ ____
 |  ___| | | |/ ____| |/ /| ____|  _ \
 | |_  | | | | |    | ' / | |__ | |_) |
 |  _| | |_| | |____| . \ |___ |  _ <
 |_|    \___/ \_____|_|\_\|_____|_| \_\";

const AUTHOR_LINE: &str = "made by diquu -- made with <3";
const INTRO_LINE_DELAY: Duration = Duration::from_millis(240);

pub fn show_intro(version: &str) {
    let mut stdout = io::stdout();
    let raw_mode = terminal::enable_raw_mode().is_ok();

    if raw_mode {
        let _ = execute!(
            stdout,
            EnableMouseCapture,
            Hide,
            Clear(ClearType::All),
            MoveTo(0, 0),
            SetForegroundColor(Color::Cyan),
            Print("BOOT SEQUENCE // PRESS ANY KEY OR CLICK TO SKIP\r\n\r\n"),
            ResetColor
        );

        let mut skipped = false;
        for (index, line) in ART.lines().enumerate() {
            let color = if index < 6 {
                Color::Cyan
            } else if index == 6 {
                Color::DarkGrey
            } else {
                Color::Magenta
            };
            let _ = execute!(
                stdout,
                SetForegroundColor(color),
                Print(line),
                Print("\r\n"),
                ResetColor
            );
            let _ = stdout.flush();

            if wait_for_input(INTRO_LINE_DELAY, true) {
                skipped = true;
                break;
            }
        }

        if skipped {
            let _ = execute!(
                stdout,
                Clear(ClearType::All),
                MoveTo(0, 0),
                SetForegroundColor(Color::Cyan),
                Print("BOOT SEQUENCE // INTRO SKIPPED\r\n\r\n"),
                ResetColor
            );
            for (index, line) in ART.lines().enumerate() {
                let color = if index < 6 {
                    Color::Cyan
                } else if index == 6 {
                    Color::DarkGrey
                } else {
                    Color::Magenta
                };
                let _ = execute!(
                    stdout,
                    SetForegroundColor(color),
                    Print(line),
                    Print("\r\n"),
                    ResetColor
                );
            }
        }

        let _ = execute!(stdout, Show, DisableMouseCapture, ResetColor);
        let _ = terminal::disable_raw_mode();
    } else {
        println!("BOOT SEQUENCE // INTRO");
        println!();
        for line in ART.lines() {
            println!("{line}");
            let _ = stdout.flush();
            std::thread::sleep(INTRO_LINE_DELAY);
        }
    }

    println!();
    println!("  {AUTHOR_LINE}");
    println!("  WINDOWS PROCESS / MEMORY / HOOK INSPECTOR");
    println!("  VERSION  {version}                                      MODE  READ-ONLY");
    println!();
}

pub fn print_scan_header(total: usize) {
    println!("  TARGETS   {total} processes discovered");
    println!("  SCOPE     executable memory, selected ntdll entrypoints, and IAT imports");
    println!("  ACCESS    read-only; no injection, writes, or process modification");
    println!();
}

pub fn print_process_header(name: &str, pid: u32) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Yellow),
        Print(format!("\r\n  PROCESS  {name}  (PID {pid})\r\n")),
        ResetColor
    );
}

pub fn print_section(title: &str) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Green),
        Print(format!("\r\n  {title}\r\n")),
        ResetColor
    );
}

pub fn print_error(message: &str) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Red),
        Print("\r\n  [ERROR] "),
        Print(message),
        ResetColor,
        Print("\r\n")
    );
}

pub struct ProgressBar {
    width: usize,
    total: usize,
}

impl ProgressBar {
    pub fn new(total: usize) -> Self {
        Self { width: 36, total }
    }

    pub fn update(&self, completed: usize, label: &str, pid: u32) {
        let completed = completed.min(self.total);
        let percent = completed
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or(100);
        let filled = percent * self.width / 100;
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(self.width - filled));
        let spinner = ['|', '/', '-', '\\'][completed % 4];
        let name: String = label.chars().take(24).collect();

        let mut stdout = io::stdout();
        let _ = execute!(
            stdout,
            SetForegroundColor(Color::Cyan),
            Print("\r"),
            Clear(ClearType::CurrentLine),
            Print(format!(
                "  {spinner} [{bar}] {percent:3}%  {completed:>4}/{:>4}  {:<24}  PID {pid}",
                self.total, name
            )),
            ResetColor
        );
        let _ = stdout.flush();
    }

    pub fn finish(&self) {
        if self.total == 0 {
            self.update(0, "No processes found", 0);
        }
        println!();
    }
}

pub fn wait_for_exit() {
    println!();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Green),
        Print("  SCAN COMPLETE"),
        ResetColor,
        Print("\r\n  Press any key or click to close this window...")
    );
    let _ = stdout.flush();

    if terminal::enable_raw_mode().is_ok() {
        let _ = execute!(stdout, EnableMouseCapture);
        let _ = wait_for_input(Duration::from_secs(3600), true);
        let _ = execute!(stdout, DisableMouseCapture, ResetColor);
        let _ = terminal::disable_raw_mode();
    } else {
        let mut input = String::new();
        let _ = io::stdin().read_line(&mut input);
    }

    println!();
}

fn wait_for_input(timeout: Duration, allow_mouse: bool) -> bool {
    let started = Instant::now();

    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return false;
        }

        match event::poll(remaining.min(Duration::from_millis(25))) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => return true,
                Ok(Event::Mouse(_)) if allow_mouse => return true,
                Ok(_) => {}
                Err(_) => return false,
            },
            Ok(false) => {}
            Err(_) => return false,
        }
    }
}
