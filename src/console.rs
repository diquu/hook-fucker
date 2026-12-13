use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use crossterm::{
    cursor::{Hide, Show},
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind, MouseButton,
        MouseEventKind,
    },
    execute,
    style::ResetColor,
    terminal::{self, Clear, ClearType},
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    STD_OUTPUT_HANDLE,
};

const AUTHOR_LINE: &str = "made by diquu -- made with <3";
const FPS: Duration = Duration::from_millis(33);
const ANIMATION_LENGTH: f32 = 10.5;
const GLITCH_GLYPHS: &[u8] = b"0123456789[]{}!?<>/\\|#$%&";
const SHADE: &[u8] = b".,:-~=+*x%#@";

const FONT: [(&str, [&str; 7]); 8] = [
    (
        "H",
        [
            "1100011", "1100011", "1100011", "1111111", "1100011", "1100011", "1100011",
        ],
    ),
    (
        "O",
        [
            "0011100", "0110110", "1100011", "1100011", "1100011", "0110110", "0011100",
        ],
    ),
    (
        "K",
        [
            "1100011", "1100110", "1101100", "1111000", "1101100", "1100110", "1100011",
        ],
    ),
    (
        "F",
        [
            "1111111", "1100000", "1100000", "1111110", "1100000", "1100000", "1100000",
        ],
    ),
    (
        "U",
        [
            "1100011", "1100011", "1100011", "1100011", "1100011", "0110110", "0011100",
        ],
    ),
    (
        "C",
        [
            "0011111", "0110000", "1100000", "1100000", "1100000", "0110000", "0011111",
        ],
    ),
    (
        "E",
        [
            "1111111", "1100000", "1100000", "1111110", "1100000", "1100000", "1111111",
        ],
    ),
    (
        "R",
        [
            "1111110", "1100011", "1100011", "1111110", "1101100", "1100110", "1100011",
        ],
    ),
];

#[derive(Clone, Copy)]
struct Pixel {
    x: f32,
    y: f32,
    seed: f32,
}

struct Logo {
    pixels: Vec<Pixel>,
    width: f32,
    height: f32,
}

#[derive(Clone, Copy)]
struct Cell {
    glyph: u8,
    rgb: (u8, u8, u8),
    priority: u8,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            glyph: b' ',
            rgb: (0, 0, 0),
            priority: 0,
        }
    }
}

impl Logo {
    fn new() -> Self {
        let mut pixels = Vec::new();
        let mut cursor_x = 0usize;
        let word = "HOOK FUCKER";
        let mut seed_index = 1usize;

        for ch in word.chars() {
            if ch == ' ' {
                cursor_x += 4;
                continue;
            }

            if let Some((_, rows)) = FONT.iter().find(|(letter, _)| letter.starts_with(ch)) {
                for (y, row) in rows.iter().enumerate() {
                    for (x, bit) in row.bytes().enumerate() {
                        if bit == b'1' {
                            pixels.push(Pixel {
                                x: (cursor_x + x) as f32,
                                y: y as f32,
                                seed: hash01(seed_index),
                            });
                            seed_index += 1;
                        }
                    }
                }
                cursor_x += 8;
            }
        }

        Self {
            pixels,
            width: cursor_x.saturating_sub(1) as f32,
            height: 7.0,
        }
    }
}

pub fn show_intro() {
    let mut stdout = io::stdout();
    let (columns, rows) = terminal::size().unwrap_or((100, 30));
    let width = usize::from(columns).clamp(72, 140);
    let height = usize::from(rows).clamp(24, 42);
    let logo = Logo::new();
    let raw_mode = terminal::enable_raw_mode().is_ok();
    let output_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut original_output_mode = 0u32;
    let output_mode_saved =
        unsafe { GetConsoleMode(output_handle, &mut original_output_mode) } != 0;

    if output_mode_saved {
        unsafe {
            let _ = SetConsoleMode(
                output_handle,
                original_output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            );
        }
    }

    if raw_mode {
        let _ = execute!(stdout, EnableMouseCapture, Hide);
    }

    let started = Instant::now();
    loop {
        let elapsed = started.elapsed().as_secs_f32();
        if elapsed >= ANIMATION_LENGTH {
            break;
        }

        if raw_mode && should_skip() {
            break;
        }

        let frame = make_frame(elapsed, width, height, &logo);
        let _ = stdout.write_all(frame.as_bytes());
        let _ = stdout.flush();
        std::thread::sleep(FPS);
    }

    if raw_mode {
        let _ = execute!(stdout, Show, DisableMouseCapture, ResetColor);
        let _ = terminal::disable_raw_mode();
    }
    if output_mode_saved {
        unsafe {
            let _ = SetConsoleMode(output_handle, original_output_mode);
        }
    }

    let _ = execute!(stdout, Clear(ClearType::All));
    println!("{AUTHOR_LINE}");
    println!();
    let _ = stdout.flush();
}

fn should_skip() -> bool {
    loop {
        match event::poll(Duration::ZERO) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => return true,
                Ok(Event::Mouse(mouse))
                    if mouse.kind == MouseEventKind::Down(MouseButton::Left) =>
                {
                    return true;
                }
                Ok(_) => {}
                Err(_) => return false,
            },
            Ok(false) | Err(_) => return false,
        }
    }
}

fn make_frame(time: f32, width: usize, height: usize, logo: &Logo) -> String {
    let mut cells = vec![Cell::default(); width * height];
    let center_x = width as f32 * 0.5;
    let center_y = height as f32 * 0.5;
    let scale_x = ((width as f32 - 4.0) / logo.width).clamp(0.72, 1.12);
    let origin_x = center_x - logo.width * scale_x * 0.5;
    let origin_y = center_y - logo.height * 0.5;

    let typewriter = (time / 0.78).clamp(0.0, 1.0);
    let typed = (typewriter * 11.0).floor() as usize;
    if time < 1.15 {
        let word = b"HOOK FUCKER";
        let start_x = (width.saturating_sub(word.len())) / 2;
        for (index, glyph) in word.iter().take(typed.min(word.len())).enumerate() {
            put(
                &mut cells,
                width,
                height,
                start_x as f32 + index as f32,
                center_y,
                *glyph,
                (205, 190, 255),
                3,
            );
        }
        if (time * 2.6) as u32 % 2 == 0 && typed < word.len() {
            put(
                &mut cells,
                width,
                height,
                start_x as f32 + typed as f32,
                center_y,
                b'_',
                (225, 215, 255),
                4,
            );
        }
    }

    let swirl =
        std::f32::consts::TAU * (smoothstep(1.3, 4.3, time) + smoothstep(6.0, 7.8, time) * 0.65);
    let breath = 1.0 + 0.012 * (time * 1.7).sin();

    for (index, pixel) in logo.pixels.iter().enumerate() {
        let target_x = origin_x + pixel.x * scale_x;
        let target_y = origin_y + pixel.y;
        let nx = (target_x - center_x) / (logo.width * scale_x * 0.5).max(1.0);
        let ny = (target_y - center_y) / (logo.height * 0.5).max(1.0);
        let radial = (nx * nx + ny * ny).sqrt().min(1.4);
        let settle_at = 1.15 + radial * 2.65 + pixel.seed * 0.52;
        let settled = smoothstep(settle_at - 0.72, settle_at + 0.12, time);

        let dx = (target_x - center_x) * breath;
        let dy = (target_y - center_y) * breath;
        let angle = swirl * (1.0 - settled) * (0.45 + radial);
        let ca = angle.cos();
        let sa = angle.sin();
        let expansion = 1.0 + (1.0 - settled) * (1.1 + pixel.seed * 0.7);
        let moving_x = center_x + (dx * ca - dy * sa) * expansion;
        let moving_y = center_y + (dx * sa + dy * ca) * expansion;

        let (x, y, glyph, mut rgb, priority) = if settled < 0.98 {
            let particle = ((pixel.seed * 10_000.0) as usize + (time * 18.0) as usize) % 6;
            let particle_glyph = [b'.', b':', b'+', b'*', b'x', b'X'][particle];
            let fade = (0.3 + settled * 0.7).min(1.0);
            (
                moving_x,
                moving_y,
                particle_glyph,
                (
                    (80.0 + 120.0 * fade) as u8,
                    (45.0 + 90.0 * fade) as u8,
                    (155.0 + 95.0 * fade) as u8,
                ),
                1,
            )
        } else {
            let ramp = SHADE[((pixel.seed * SHADE.len() as f32) as usize).min(SHADE.len() - 1)];
            let edge =
                pixel.x < 1.0 || pixel.x > logo.width - 8.0 || pixel.y == 0.0 || pixel.y == 6.0;
            let glyph = if edge { b'@' } else { ramp };
            let gradient = (pixel.x / logo.width.max(1.0)).clamp(0.0, 1.0);
            (
                target_x,
                target_y,
                glyph,
                (
                    (95.0 + 100.0 * gradient) as u8,
                    (75.0 + 35.0 * (1.0 - gradient)) as u8,
                    235,
                ),
                2,
            )
        };

        let moving_shine = ((x + y) * 0.5 - (time - 5.1) * 17.0).abs();
        if (4.8..7.0).contains(&time) && moving_shine < 1.8 {
            rgb = (235, 225, 255);
        }

        let glitch_window = (1.1..3.6).contains(&time) && pixel.seed > 0.84;
        let mut final_glyph = glyph;
        if glitch_window && ((time * 9.0 + pixel.seed * 31.0) as u32 % 3 == 0) {
            let pick = (pixel.seed * GLITCH_GLYPHS.len() as f32) as usize;
            final_glyph = GLITCH_GLYPHS[pick.min(GLITCH_GLYPHS.len() - 1)];
            rgb = (175, 125, 255);
        }

        put(&mut cells, width, height, x, y, final_glyph, rgb, priority);

        if settled < 0.98 && time > 1.0 {
            let trail_x = target_x + (moving_x - target_x) * 0.28;
            let trail_y = target_y + (moving_y - target_y) * 0.28;
            put(
                &mut cells,
                width,
                height,
                trail_x,
                trail_y,
                b'.',
                (105, 80, 175),
                1,
            );
        }

        let _ = index;
    }

    draw_stars(&mut cells, width, height, time);

    if time > 7.0 {
        let radius = (time - 7.0) * 13.0;
        for y in 0..height {
            for x in 0..width {
                let dx = x as f32 - center_x;
                let dy = (y as f32 - center_y) * 1.7;
                let distance = (dx * dx + dy * dy).sqrt();
                let band = (distance - radius).abs();
                if band < 0.85 {
                    let fade = (1.0 - band / 0.85).clamp(0.0, 1.0);
                    put(
                        &mut cells,
                        width,
                        height,
                        x as f32,
                        y as f32,
                        b'o',
                        (
                            (165.0 * fade) as u8,
                            (125.0 * fade) as u8,
                            (255.0 * fade) as u8,
                        ),
                        1,
                    );
                }
            }
        }
    }

    let mut output = String::with_capacity(width * height * 24);
    output.push_str("\x1b[H\x1b[2J");
    for y in 0..height {
        for x in 0..width {
            let cell = cells[y * width + x];
            if cell.glyph == b' ' {
                output.push(' ');
            } else {
                let (r, g, b) = cell.rgb;
                let _ = write!(output, "\x1b[38;2;{r};{g};{b}m{}", cell.glyph as char);
            }
        }
        output.push_str("\x1b[0m\r\n");
    }
    output
}

fn draw_stars(cells: &mut [Cell], width: usize, height: usize, time: f32) {
    if !(1.8..10.0).contains(&time) {
        return;
    }

    for index in 0..72usize {
        let seed = hash01(index + 900);
        let seed2 = hash01(index + 1700);
        let x = (seed * width as f32 + (time * (1.4 + seed2 * 2.5)).sin() * 2.0)
            .rem_euclid(width as f32);
        let y = (seed2 * height as f32 - time * (0.6 + seed * 1.9)).rem_euclid(height as f32);
        let pulse = (0.35 + 0.65 * (time * 1.3 + seed * 7.0).sin().abs()).clamp(0.0, 1.0);
        let brightness = (70.0 + pulse * 125.0) as u8;
        put(
            cells,
            width,
            height,
            x,
            y,
            if index % 5 == 0 { b'+' } else { b'.' },
            (brightness / 2, brightness / 3, brightness),
            1,
        );
    }
}

fn put(
    cells: &mut [Cell],
    width: usize,
    height: usize,
    x: f32,
    y: f32,
    glyph: u8,
    rgb: (u8, u8, u8),
    priority: u8,
) {
    let x = x.round() as isize;
    let y = y.round() as isize;
    if x < 0 || y < 0 || x as usize >= width || y as usize >= height {
        return;
    }

    let cell = &mut cells[y as usize * width + x as usize];
    if priority >= cell.priority {
        cell.glyph = glyph;
        cell.rgb = rgb;
        cell.priority = priority;
    }
}

fn hash01(seed: usize) -> f32 {
    let mut value = seed as u32;
    value ^= value >> 16;
    value = value.wrapping_mul(0x7FEB_352D);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846C_A68B);
    value ^= value >> 16;
    value as f32 / u32::MAX as f32
}

fn smoothstep(start: f32, end: f32, value: f32) -> f32 {
    let x = ((value - start) / (end - start)).clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

pub fn print_scan_header(total: usize, services: usize, version: &str) {
    println!();
    println!("  HOOK FUCKER {version}");
    println!("  {total} processes  /  {services} services");
    println!();
}

pub fn print_process_header(name: &str, pid: u32) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        crossterm::style::SetForegroundColor(crossterm::style::Color::Yellow),
        crossterm::style::Print(format!("\r\n  {name}  [{pid}]\r\n")),
        ResetColor
    );
}

pub fn print_section(title: &str) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        crossterm::style::SetForegroundColor(crossterm::style::Color::Green),
        crossterm::style::Print(format!("\r\n  {title}\r\n")),
        ResetColor
    );
}

pub fn print_error(message: &str) {
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        crossterm::style::SetForegroundColor(crossterm::style::Color::Red),
        crossterm::style::Print(format!("\r\n  {message}\r\n")),
        ResetColor
    );
}

pub struct ProgressBar {
    width: usize,
    total: usize,
}

impl ProgressBar {
    pub fn new(total: usize) -> Self {
        Self { width: 34, total }
    }

    pub fn update(&self, completed: usize, label: &str, pid: u32) {
        let completed = completed.min(self.total);
        let percent = completed
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or(100);
        let filled = percent * self.width / 100;
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(self.width - filled));
        let name: String = label.chars().take(20).collect();
        let mut stdout = io::stdout();
        let _ = execute!(
            stdout,
            crossterm::style::SetForegroundColor(crossterm::style::Color::Cyan),
            crossterm::style::Print(format!(
                "\r  [{bar}] {percent:3}%  {completed:>3}/{:>3}  {:<20}  {pid}",
                self.total, name
            )),
            ResetColor
        );
        let _ = stdout.flush();
    }

    pub fn finish(&self) {
        println!();
    }
}

pub fn wait_for_exit() {
    println!();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        crossterm::style::SetForegroundColor(crossterm::style::Color::DarkGrey),
        crossterm::style::Print("  Press any key to close."),
        ResetColor
    );
    let _ = stdout.flush();

    if !wait_for_console_key() {
        loop {
            std::thread::park();
        }
    }
    println!();
}

fn wait_for_console_key() -> bool {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::Console::{
            GetConsoleMode, ReadConsoleW, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
        },
    };

    const CONIN: [u16; 7] = [67, 79, 78, 73, 78, 36, 0];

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

        if SetConsoleMode(
            input,
            original_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT),
        ) == 0
        {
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
