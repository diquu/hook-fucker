use std::ffi::c_void;
use std::io::{self, Write};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind, MouseEventKind},
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{self, Clear, ClearType},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::Console::{
        GetConsoleMode, ReadConsoleW, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
    },
};

const ART: &str = r#"
  +==============================================================================+
  |  HF // SYSTEM FORENSICS                                      RELEASE 0.1     |
  |                                                                              |
  |   _   _  ____   ____  _  __      ______ _    _  _____ _  __ _____ ____       |
  |  | | | |/ __ \ / __ \| |/ /     |  ____| |  | |/ ____| |/ /| ____|  _ \      |
  |  | |_| | |  | | |  | | ' /      | |__  | |  | | |    | ' / | |__ | |_) |     |
  |  |  _  | |  | | |  | |  <       |  __| | |  | | |    | . \ |  __| |  _ <     |
  |  |_| |_|\____/ \____/|_|\_\     |_|     \____/|_____|_|\_\|_____|_| \_\     |
  |                                                                              |
  |   .---------------------------.       .----------------------------------.  |
  |   |  PROCESS SNAPSHOT         |       |  EXECUTABLE MEMORY MAP            |  |
  |   |  PID + MODULE INVENTORY   |       |  INLINE BRANCH / TRAMPOLINE       |  |
  |   '---------------------------'       '----------------------------------'  |
  |                                                                              |
  |        .-----.                    .-------------------------------------.    |
  |       / .---. \                   |  IMPORT ADDRESS TABLE / NTDLL       |    |
  |      | | o o | |                  |  SELECTED FILE API ENTRYPOINTS      |    |
  |      | |  ^  | |                  |  READ-ONLY MEMORY INSPECTION        |    |
  |       \ '---' /                   '-------------------------------------'    |
  |        '-----'                                                              |
  |                                                                              |
  |  [ READ-ONLY ]  [ NATIVE X64 ]  [ NO INJECTION ]  [ NO REMOTE WRITES ]       |
  +==============================================================================+
"#;

const AUTHOR_LINE: &str = "made by diquu -- made with <3";
const LINE_DELAY: Duration = Duration::from_millis(185);
const BOOT_DELAY: Duration = Duration::from_millis(280);
const BOOT_STEPS: [&str; 4] = [
    "[01/04] INITIALIZING CONSOLE OUTPUT",
    "[02/04] LOADING PROCESS ENUMERATION",
    "[03/04] PREPARING MEMORY INSPECTION",
    "[04/04] ENABLING READ-ONLY SCAN MODE",
];

pub fn show_intro(version: &str) {
    let mut stdout = io::stdout();
    let raw_mode = terminal::enable_raw_mode().is_ok();

    if raw_mode {
        let _ = execute!(stdout, EnableMouseCapture, Hide);
    }

    let _ = execute!(
        stdout,
        Clear(ClearType::All),
        MoveTo(0, 0),
        SetForegroundColor(Color::DarkCyan),
        Print("  HOOK FUCKER // STARTUP SEQUENCE\r\n"),
        SetForegroundColor(Color::DarkGrey),
        Print("  Press any key or click to skip. Mouse movement does not skip.\r\n\r\n"),
        ResetColor
    );

    let mut skipped = false;

    for line in ART.lines() {
        let color = if line.contains("HF //") || line.trim().starts_with('+') {
            Color::DarkCyan
        } else if line.contains("_") {
            Color::Magenta
        } else if line.contains('|') {
            Color::Cyan
        } else {
            Color::DarkGrey
        };

        let _ = execute!(stdout, SetForegroundColor(color), Print(line), Print("\r\n"), ResetColor);
        let _ = stdout.flush();

        if raw_mode && wait_for_skip(LINE_DELAY) {
            skipped = true;
            break;
        } else if !raw_mode {
            std::thread::sleep(LINE_DELAY);
        }
    }

    if skipped {
        let _ = execute!(
            stdout,
            Clear(ClearType::All),
            MoveTo(0, 0),
            SetForegroundColor(Color::DarkGrey),
            Print("  HOOK FUCKER // INTRO SKIPPED\r\n\r\n"),
            ResetColor
        );
        for line in ART.lines() {
            let _ = execute!(stdout, Print(line), Print("\r\n"));
        }
    } else if raw_mode && wait_for_skip(Duration::from_millis(500)) {
        skipped = true;
    }

    if !skipped {
        for (index, step) in BOOT_STEPS.iter().enumerate() {
            let color = if index == BOOT_STEPS.len() - 1 {
                Color::Green
            } else {
                Color::DarkCyan
            };
            let _ = execute!(
                stdout,
                SetForegroundColor(color),
                Print("  "),
                Print(step),
                Print("\r\n"),
                ResetColor
            );
            let _ = stdout.flush();

            if raw_mode && wait_for_skip(BOOT_DELAY) {
                skipped = true;
                break;
            } else if !raw_mode {
                std::thread::sleep(BOOT_DELAY);
            }
        }
    } else {
        let _ = execute!(
            stdout,
            SetForegroundColor(Color::Green),
            Print("  [BOOT SEQUENCE SKIPPED]\r\n"),
            ResetColor
        );
    }

    if raw_mode {
        let _ = execute!(stdout, Show, DisableMouseCapture, ResetColor);
        let _ = terminal::disable_raw_mode();
    }

    println!();
    println!("  {AUTHOR_LINE}");
    println!("  WINDOWS PROCESS / MEMORY / HOOK INSPECTOR");
    println!("  VERSION  {version}                                      MODE  READ-ONLY");
    if skipped {
        println!("  INTRO    skipped by user");
    } else {
        println!("  INTRO    complete");
    }
    println!();
    let _ = stdout.flush();
}

fn wait_for_skip(timeout: Duration) -> bool {
    let started = Instant::now();

    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return false;
        }

        match event::poll(remaining.min(Duration::from_millis(20))) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => return true,
                Ok(Event::Mouse(mouse)) if matches!(mouse.kind, MouseEventKind::Down(_)) => {
                    return true;
                }
                Ok(_) => {}
                Err(_) => return false,
            },
            Ok(false) => {}
            Err(_) => return false,
        }
    }
}

pub fn print_scan_header(total: usize) {
    println!("  +-- SCAN TARGETS -----------------------------------------------------------+");
    println!("  |  Processes discovered : {total:<52}|");
    println!("  |  Scope                : executable memory / ntdll / selected IAT       |");
    println!("  |  Access               : read-only                                      |");
    println!("  +----------------------------------------------------------------------------+");
    println!();
}

pub fn print_process_header(name: &str, pid: u32) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Yellow),
        Print(format!("\r\n  [ PROCESS ] {name}  (PID {pid})\r\n")),
        ResetColor
    );
}

pub fn print_section(title: &str) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Green),
        Print(format!("\r\n  === {title} ===\r\n")),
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
        Print("\r\n  Press any key to close this window...")
    );
    let _ = stdout.flush();

    if !wait_for_console_key() {
        print_error("Could not read console input. The window will remain open until it is closed manually.");
        loop {
            std::thread::park();
        }
    }

    println!();
}

fn wait_for_console_key() -> bool {
    const CONIN: [u16; 7] = [
        b'C' as u16,
        b'O' as u16,
        b'N' as u16,
        b'I' as u16,
        b'N' as u16,
        b'

    unsafe {
        let input = CreateFileW(
            CONIN.as_ptr(),
            0x8000_0000 | 0x4000_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );

        if input.is_null() || input == INVALID_HANDLE_VALUE {
            return false;
        }

        let mut original_mode = 0u32;
        if GetConsoleMode(input, &mut original_mode) == 0 {
            let _ = CloseHandle(input);
            return false;
        }

        let raw_mode = original_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        if SetConsoleMode(input, raw_mode) == 0 {
            let _ = CloseHandle(input);
            return false;
        }

        let mut character = [0u16; 1];
        let mut chars_read = 0u32;
        let read_ok = ReadConsoleW(
            input,
            character.as_mut_ptr().cast::<c_void>(),
            1,
            &mut chars_read,
            null(),
        ) != 0;

        let _ = SetConsoleMode(input, original_mode);
        let _ = CloseHandle(input);
        read_ok && chars_read > 0
    }
}
 as u16,
        0,
    ];

    unsafe {
        let input = CreateFileW(
            CONIN.as_ptr(),
            0x8000_0000 | 0x4000_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );

        if input.is_null() || input == INVALID_HANDLE_VALUE {
            return false;
        }

        let mut original_mode = 0u32;
        if GetConsoleMode(input, &mut original_mode) == 0 {
            let _ = CloseHandle(input);
            return false;
        }

        let raw_mode = original_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        if SetConsoleMode(input, raw_mode) == 0 {
            let _ = CloseHandle(input);
            return false;
        }

        let mut character = [0u16; 1];
        let mut chars_read = 0u32;
        let read_ok = ReadConsoleW(
            input,
            character.as_mut_ptr().cast::<c_void>(),
            1,
            &mut chars_read,
            null(),
        ) != 0;

        let _ = SetConsoleMode(input, original_mode);
        let _ = CloseHandle(input);
        read_ok && chars_read > 0
    }
}
