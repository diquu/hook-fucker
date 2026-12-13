use std::io::{self, Write};
use std::time::Duration;

use crossterm::{
    cursor::MoveTo,
    event::{self, DisableMouseCapture, EnableMouseCapture, Event},
    execute,
    terminal::{self, Clear, ClearType},
};

const ART: &str = r#"
 _   _  ___   ___  _  __   _____ _   _  _____ _  __ _____ ____
| | | |/ _ \ / _ \| |/ /  |  ___| | | |/ ____| |/ /| ____|  _ \
| |_| | | | | | | | ' /   | |_  | | | | |    | ' / |  _| | |_) |
|  _  | |_| | |_| | . \   |  _| | |_| | |____| . \ | |___|  _ <
|_| |_|\___/ \___/|_|\_\  |_|    \___/ \_____|_|\_\|_____|_| \_\
"#;

const AUTHOR_LINE: &str = "made by diquu -- made with <3";

pub fn show_intro() {
    let mut stdout = io::stdout();
    if terminal::enable_raw_mode().is_ok() {
        let _ = execute!(stdout, EnableMouseCapture);
        let mut skipped = false;

        for line in ART.lines() {
            println!("{line}");
            let _ = stdout.flush();

            if event::poll(Duration::from_millis(150)).unwrap_or(false) {
                match event::read() {
                    Ok(Event::Key(_)) | Ok(Event::Mouse(_)) => {
                        skipped = true;
                        break;
                    }
                    _ => {}
                }
            }
        }

        if skipped {
            let _ = execute!(stdout, Clear(ClearType::All), MoveTo(0, 0));
            println!("{ART}");
        }

        let _ = execute!(stdout, DisableMouseCapture);
        let _ = terminal::disable_raw_mode();
    } else {
        println!("{ART}");
    }

    println!("{AUTHOR_LINE}");
    println!("                 WINDOWS PROCESS INSPECTION");
    println!("                 Press any key or click to skip the intro.\n");
}

pub struct ProgressBar {
    width: usize,
    total: usize,
}

impl ProgressBar {
    pub fn new(total: usize) -> Self {
        Self { width: 30, total }
    }

    pub fn update(&self, completed: usize, label: &str, pid: u32) {
        let percent = completed
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or(100);
        let filled = percent * self.width / 100;
        let bar = format!("{}{}", "=".repeat(filled), " ".repeat(self.width - filled));
        let name: String = label.chars().take(24).collect();

        print!(
            "\r[{bar}] {percent:3}%  {completed}/{}  {name} ({pid})",
            self.total
        );
        let _ = io::stdout().flush();
    }

    pub fn finish(&self) {
        if self.total == 0 {
            self.update(0, "No processes found", 0);
        }
        println!();
    }
}
