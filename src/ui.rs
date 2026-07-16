use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use rax::isa::arm::decoder::{
    Aarch64Decoder, AddressingMode, BarrierOption, ExtendedRegister, MemOffset, MemOperand,
    Operand, PrefetchOp, ShiftAmount, ShiftedRegister,
};

use crate::instruction::{Architecture, Instruction, MAX_INSN_LEN, encode_hex};
use crate::record::Report;
use crate::scan::{ScanDirective, ScanEvent, ScanObserver};
use crate::synth::SearchMode;

const INSTRUCTION_LINES: usize = 20;
const ARTIFACT_LINES: usize = 10;
const INDENT: usize = 10;
const MNEMONIC_WIDTH: usize = 10;
const OPERAND_WIDTH: usize = 45;
const RAW_WIDTH: usize = 32;
const DISPLAY_RAW_BYTES: usize = RAW_WIDTH / 2;
const FRAME_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, Debug)]
struct DisplayInstruction {
    mnemonic: String,
    operands: String,
    report: Report,
}

#[derive(Debug)]
struct UiModel {
    architecture: Architecture,
    instructions: VecDeque<DisplayInstruction>,
    artifacts: VecDeque<Report>,
    current: Option<Report>,
    mode: SearchMode,
    tested: u64,
    rejected: u64,
    distinct_artifacts: u64,
    started: Instant,
    rate_samples: VecDeque<(Instant, u64)>,
    rate: u64,
    paused: bool,
}

impl UiModel {
    fn new(architecture: Architecture) -> Self {
        Self {
            architecture,
            instructions: VecDeque::with_capacity(INSTRUCTION_LINES),
            artifacts: VecDeque::with_capacity(ARTIFACT_LINES),
            current: None,
            mode: SearchMode::Tunnel,
            tested: 0,
            rejected: 0,
            distinct_artifacts: 0,
            started: Instant::now(),
            rate_samples: VecDeque::with_capacity(101),
            rate: 0,
            paused: false,
        }
    }

    fn update(&mut self, event: &ScanEvent) {
        let (mnemonic, operands) = display_disassembly(
            self.architecture,
            event.report.instruction,
            event.report.decode.known,
            event.rejection.as_ref().map(ToString::to_string),
        );
        if self.instructions.len() == INSTRUCTION_LINES {
            self.instructions.pop_front();
        }
        self.instructions.push_back(DisplayInstruction {
            mnemonic,
            operands,
            report: event.report,
        });
        if event.distinct_artifact {
            self.artifacts.push_front(event.report);
            if self.artifacts.len() > ARTIFACT_LINES {
                self.artifacts.pop_back();
            }
        }
        self.current = Some(event.report);
        self.mode = event.mode;
        self.tested = event.stats.tested;
        self.rejected = event.stats.rejected;
        self.distinct_artifacts = event.stats.distinct_anomalies;
    }

    fn update_rate(&mut self, now: Instant) {
        let count = self.tested.saturating_add(self.rejected);
        self.rate_samples.push_back((now, count));
        while self.rate_samples.len() > 100 {
            self.rate_samples.pop_front();
        }
        if let Some(&(then, previous)) = self.rate_samples.front() {
            let elapsed_ns = now.duration_since(then).as_nanos();
            if let Some(rate) = u128::from(count.saturating_sub(previous))
                .saturating_mul(1_000_000_000)
                .checked_div(elapsed_ns)
            {
                self.rate = u64::try_from(rate).unwrap_or(u64::MAX);
            }
        }
    }
}

/// ANSI terminal implementation of the original sandsifter full-screen UI.
pub struct TerminalUi {
    _terminal: TerminalGuard,
    model: UiModel,
    last_render: Instant,
    last_canvas: Option<Canvas>,
}

impl TerminalUi {
    /// Enters cbreak/alternate-screen mode.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when stdin/stdout are not terminals or terminal
    /// state cannot be queried or changed.
    pub fn new(architecture: Architecture) -> io::Result<Self> {
        let terminal = TerminalGuard::enter()?;
        let now = Instant::now();
        Ok(Self {
            _terminal: terminal,
            model: UiModel::new(architecture),
            last_render: now.checked_sub(FRAME_INTERVAL).unwrap_or(now),
            last_canvas: None,
        })
    }

    #[must_use]
    pub fn is_available() -> bool {
        unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 }
    }

    fn render(&mut self, force: bool) -> io::Result<()> {
        let now = Instant::now();
        if !force && now.duration_since(self.last_render) < FRAME_INTERVAL {
            return Ok(());
        }
        self.model.update_rate(now);
        let (rows, columns) = terminal_size()?;
        let canvas = compose_frame(&self.model, usize::from(columns), usize::from(rows));
        let frame = canvas.ansi_diff(self.last_canvas.as_ref());
        TerminalGuard::write_frame(&frame)?;
        self.last_canvas = Some(canvas);
        self.last_render = now;
        Ok(())
    }

    fn input(&mut self) -> io::Result<ScanDirective> {
        let mut directive = ScanDirective::Continue;
        while let Some(key) = read_key()? {
            match key {
                b'q' | b'Q' => return Ok(ScanDirective::Stop),
                b'p' | b'P' => self.model.paused = !self.model.paused,
                b'm' | b'M' => {
                    let mode = next_original_mode(self.model.mode);
                    self.model.mode = mode;
                    directive = ScanDirective::ChangeMode(mode);
                }
                _ => {}
            }
        }
        while self.model.paused {
            self.render(true)?;
            std::thread::sleep(Duration::from_millis(25));
            if let Some(key) = read_key()? {
                match key {
                    b'q' | b'Q' => return Ok(ScanDirective::Stop),
                    b'p' | b'P' => self.model.paused = false,
                    b'm' | b'M' => {
                        let mode = next_original_mode(self.model.mode);
                        self.model.mode = mode;
                        directive = ScanDirective::ChangeMode(mode);
                    }
                    _ => {}
                }
            }
        }
        Ok(directive)
    }
}

impl ScanObserver for TerminalUi {
    fn on_event(&mut self, event: &ScanEvent) -> io::Result<ScanDirective> {
        self.model.update(event);
        let directive = self.input()?;
        self.render(event.distinct_artifact || directive != ScanDirective::Continue)?;
        Ok(directive)
    }
}

impl Drop for TerminalUi {
    fn drop(&mut self) {
        let _ = self.render(true);
    }
}

fn next_original_mode(mode: SearchMode) -> SearchMode {
    match mode {
        SearchMode::Brute => SearchMode::Random,
        SearchMode::Random => SearchMode::Tunnel,
        SearchMode::Tunnel | SearchMode::Driven | SearchMode::Directed => SearchMode::Brute,
    }
}

fn display_disassembly(
    architecture: Architecture,
    instruction: Instruction,
    known: bool,
    rejection: Option<String>,
) -> (String, String) {
    if let Some(rejection) = rejection {
        return ("(skip)".to_owned(), rejection);
    }
    if architecture == Architecture::Aarch64 {
        let raw = u32::from_le_bytes(
            instruction.bytes()[..4]
                .try_into()
                .expect("AArch64 instruction word"),
        );
        if let Ok(decoded) = Aarch64Decoder::decode(raw) {
            let operands = decoded
                .operands
                .iter()
                .map(format_aarch64_operand)
                .collect::<Vec<_>>()
                .join(", ");
            let condition = decoded.cond.map_or("", |condition| condition.suffix());
            let mnemonic = if condition.is_empty() {
                decoded.mnemonic.to_string()
            } else {
                format!("{}.{condition}", decoded.mnemonic)
            };
            return (mnemonic, operands);
        }
    }
    if known {
        ("(rax)".to_owned(), String::new())
    } else {
        ("(unk)".to_owned(), String::new())
    }
}

fn format_aarch64_operand(operand: &Operand) -> String {
    match operand {
        Operand::Reg(register) => register.to_string(),
        Operand::Imm(immediate) => {
            let mut value = format_immediate(immediate.value);
            if immediate.shift != 0 {
                let _ = write!(value, ", lsl #{}", immediate.shift);
            }
            value
        }
        Operand::ShiftedReg(register) => format_shifted_register(register),
        Operand::ExtendedReg(register) => format_extended_register(register),
        Operand::Mem(memory) => format_memory_operand(memory),
        Operand::Label(offset) => format_immediate(*offset),
        Operand::RegList(registers) => format!(
            "{{{}}}",
            registers
                .iter()
                .map(|register| format!("r{register}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Operand::Cond(condition) => condition.suffix().to_owned(),
        Operand::SysReg(encoded) => format_system_register(*encoded),
        Operand::Barrier(option) => match option {
            BarrierOption::Raw(value) => format!("#0x{value:x}"),
            _ => option.mnemonic().to_owned(),
        },
        Operand::Prfop(operation) => format_prefetch_operation(*operation),
        Operand::FpReg(register) => register.to_string(),
        Operand::VecArrangement(register) => register.to_string(),
    }
}

fn format_immediate(value: i64) -> String {
    if value < 0 {
        format!("#-0x{:x}", value.unsigned_abs())
    } else {
        format!("#0x{value:x}")
    }
}

fn format_shifted_register(register: &ShiftedRegister) -> String {
    match register.amount {
        ShiftAmount::Immediate(0) => register.reg.to_string(),
        ShiftAmount::Immediate(amount) => {
            format!(
                "{}, {} #{amount}",
                register.reg,
                register.shift_type.mnemonic()
            )
        }
        ShiftAmount::Register(amount) => {
            format!(
                "{}, {} {amount}",
                register.reg,
                register.shift_type.mnemonic()
            )
        }
    }
}

fn format_extended_register(register: &ExtendedRegister) -> String {
    if register.shift == 0 {
        format!("{}, {}", register.reg, register.extend_type.mnemonic())
    } else {
        format!(
            "{}, {} #{}",
            register.reg,
            register.extend_type.mnemonic(),
            register.shift
        )
    }
}

fn format_memory_operand(memory: &MemOperand) -> String {
    let offset = match &memory.offset {
        MemOffset::None => None,
        MemOffset::Imm(value) if *value == 0 => None,
        MemOffset::Imm(value) => Some(format_immediate(*value)),
        MemOffset::Reg(register) => Some(register.to_string()),
        MemOffset::ShiftedReg(register) => Some(format_shifted_register(register)),
        MemOffset::ExtendedReg(register) => Some(format_extended_register(register)),
    };
    match memory.mode {
        AddressingMode::Offset => offset.map_or_else(
            || format!("[{}]", memory.base),
            |offset| format!("[{}, {offset}]", memory.base),
        ),
        AddressingMode::PreIndex => format!(
            "[{}, {}]!",
            memory.base,
            offset.unwrap_or_else(|| "#0x0".to_owned())
        ),
        AddressingMode::PostIndex => format!(
            "[{}], {}",
            memory.base,
            offset.unwrap_or_else(|| "#0x0".to_owned())
        ),
    }
}

fn format_system_register(encoded: u16) -> String {
    let op0 = (encoded >> 14) & 0x3;
    let op1 = (encoded >> 11) & 0x7;
    let crn = (encoded >> 7) & 0xf;
    let crm = (encoded >> 3) & 0xf;
    let op2 = encoded & 0x7;
    format!("s{op0}_{op1}_c{crn}_c{crm}_{op2}")
}

fn format_prefetch_operation(operation: PrefetchOp) -> String {
    match operation {
        PrefetchOp::PLDL1KEEP => "pldl1keep".to_owned(),
        PrefetchOp::PLDL1STRM => "pldl1strm".to_owned(),
        PrefetchOp::PLDL2KEEP => "pldl2keep".to_owned(),
        PrefetchOp::PLDL2STRM => "pldl2strm".to_owned(),
        PrefetchOp::PLDL3KEEP => "pldl3keep".to_owned(),
        PrefetchOp::PLDL3STRM => "pldl3strm".to_owned(),
        PrefetchOp::PSTL1KEEP => "pstl1keep".to_owned(),
        PrefetchOp::PSTL1STRM => "pstl1strm".to_owned(),
        PrefetchOp::PSTL2KEEP => "pstl2keep".to_owned(),
        PrefetchOp::PSTL2STRM => "pstl2strm".to_owned(),
        PrefetchOp::PSTL3KEEP => "pstl3keep".to_owned(),
        PrefetchOp::PSTL3STRM => "pstl3strm".to_owned(),
        PrefetchOp::PLIL1KEEP => "plil1keep".to_owned(),
        PrefetchOp::PLIL1STRM => "plil1strm".to_owned(),
        PrefetchOp::PLIL2KEEP => "plil2keep".to_owned(),
        PrefetchOp::PLIL2STRM => "plil2strm".to_owned(),
        PrefetchOp::PLIL3KEEP => "plil3keep".to_owned(),
        PrefetchOp::PLIL3STRM => "plil3strm".to_owned(),
        PrefetchOp::Raw(value) => format!("#0x{value:x}"),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Style {
    #[default]
    White,
    Gray(u8),
    Blue,
    Red,
    Reverse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cell {
    character: char,
    style: Style,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            character: ' ',
            style: Style::White,
        }
    }
}

struct Canvas {
    columns: usize,
    rows: usize,
    cells: Vec<Cell>,
}

impl Canvas {
    fn new(columns: usize, rows: usize) -> Self {
        Self {
            columns,
            rows,
            cells: vec![Cell::default(); columns.saturating_mul(rows)],
        }
    }

    fn put(&mut self, x: usize, y: usize, text: &str, style: Style) {
        if y >= self.rows {
            return;
        }
        for (offset, character) in text.chars().enumerate() {
            let column = x + offset;
            if column >= self.columns {
                break;
            }
            self.cells[y * self.columns + column] = Cell { character, style };
        }
    }

    fn vertical(&mut self, x: usize, y: usize, text: &str, style: Style) {
        for (offset, character) in text.chars().enumerate() {
            if y + offset >= self.rows || x >= self.columns {
                break;
            }
            self.cells[(y + offset) * self.columns + x] = Cell { character, style };
        }
    }

    fn bracket(&mut self, x: usize, y: usize, height: usize, style: Style) {
        if height < 2 {
            return;
        }
        self.put(x, y, "┌", style);
        for row in 1..height - 1 {
            self.put(x, y + row, "│", style);
        }
        self.put(x, y + height - 1, "└", style);
    }

    fn ansi(&self) -> String {
        let mut output = String::with_capacity(self.cells.len() * 2 + self.rows * 8);
        output.push_str("\x1b[H");
        let mut current = None;
        for row in 0..self.rows {
            for column in 0..self.columns {
                let cell = self.cells[row * self.columns + column];
                if current != Some(cell.style) {
                    push_style_escape(&mut output, cell.style);
                    current = Some(cell.style);
                }
                output.push(cell.character);
            }
            if row + 1 < self.rows {
                output.push_str("\x1b[0m\x1b[E");
                current = None;
            }
        }
        output.push_str("\x1b[0m");
        output
    }

    fn ansi_diff(&self, previous: Option<&Self>) -> String {
        let Some(previous) = previous
            .filter(|previous| previous.columns == self.columns && previous.rows == self.rows)
        else {
            return self.ansi();
        };

        let mut output = String::new();
        let mut current_style = None;
        for row in 0..self.rows {
            let mut column = 0;
            while column < self.columns {
                let index = row * self.columns + column;
                if self.cells[index] == previous.cells[index] {
                    column += 1;
                    continue;
                }
                let _ = write!(output, "\x1b[{};{}H", row + 1, column + 1);
                while column < self.columns {
                    let index = row * self.columns + column;
                    let cell = self.cells[index];
                    if cell == previous.cells[index] {
                        break;
                    }
                    if current_style != Some(cell.style) {
                        push_style_escape(&mut output, cell.style);
                        current_style = Some(cell.style);
                    }
                    output.push(cell.character);
                    column += 1;
                }
            }
        }
        if !output.is_empty() {
            output.push_str("\x1b[0m");
        }
        output
    }

    #[cfg(test)]
    fn plain(&self) -> String {
        let mut output = String::new();
        for row in 0..self.rows {
            for column in 0..self.columns {
                output.push(self.cells[row * self.columns + column].character);
            }
            output.push('\n');
        }
        output
    }
}

#[allow(clippy::too_many_lines)]
fn compose_frame(model: &UiModel, columns: usize, rows: usize) -> Canvas {
    let mut canvas = Canvas::new(columns, rows);
    let total_height = INSTRUCTION_LINES + ARTIFACT_LINES + 7;
    let top = rows.saturating_add(1).saturating_sub(total_height) / 2;
    let left = 1 + INDENT;
    let middle = INSTRUCTION_LINES / 2;

    canvas.bracket(left - 1, top, INSTRUCTION_LINES + 2, Style::Gray(49));
    canvas.vertical(left - 3, top + middle - 5, "sand", Style::Gray(10));
    canvas.vertical(left - 3, top + middle + 5, "sifter", Style::Gray(10));

    let leading_blank = INSTRUCTION_LINES.saturating_sub(model.instructions.len());
    for (index, item) in model.instructions.iter().enumerate() {
        let line = leading_blank + index;
        let y = top + 1 + line;
        let latest = index + 1 == model.instructions.len();
        let mnemonic = truncate(&item.mnemonic, MNEMONIC_WIDTH);
        let operands = truncate(&item.operands, OPERAND_WIDTH);
        canvas.put(
            left,
            y,
            &format!("{mnemonic:>MNEMONIC_WIDTH$} "),
            if latest {
                Style::Gray(49)
            } else {
                Style::Gray(25)
            },
        );
        canvas.put(
            left + MNEMONIC_WIDTH + 1,
            y,
            &format!("{operands:<OPERAND_WIDTH$} "),
            if latest { Style::Blue } else { Style::Gray(25) },
        );
        let raw_x = left + MNEMONIC_WIDTH + 1 + OPERAND_WIDTH + 1;
        if columns > raw_x + RAW_WIDTH {
            let raw = full_raw_hex(item.report.instruction);
            let observed = item.report.observation.length.min(DISPLAY_RAW_BYTES) * 2;
            canvas.put(
                raw_x,
                y,
                &raw[..observed],
                if latest {
                    Style::Gray(44)
                } else {
                    Style::Gray(15)
                },
            );
            canvas.put(
                raw_x + observed,
                y,
                &raw[observed..],
                if latest {
                    Style::Gray(15)
                } else {
                    Style::Gray(5)
                },
            );
        }
    }

    let timestamp_x = left + MNEMONIC_WIDTH + 1 + OPERAND_WIDTH + 1 + RAW_WIDTH + 1;
    if columns > timestamp_x {
        canvas.vertical(
            timestamp_x,
            top + 1,
            &format_elapsed(model.started.elapsed()),
            Style::Gray(25),
        );
    }
    let root = unsafe { libc::geteuid() == 0 };
    canvas.put(
        left - 8,
        top + 1,
        if root { "1" } else { "0" },
        Style::Gray(5),
    );
    canvas.put(
        left - 7,
        top + 1,
        &model.architecture.bitness().to_string(),
        Style::Gray(5),
    );
    canvas.put(
        left - 3,
        top + 1,
        &mode_character(model.mode).to_string(),
        Style::Gray(25),
    );

    let current = model.current.unwrap_or_else(|| Report {
        decode: crate::decode::Decode::default(),
        instruction: Instruction::ZERO,
        observation: crate::record::Observation::default(),
    });
    for (offset, (label, value)) in [
        ("v:", format!("{:2x}", u8::from(current.observation.valid))),
        ("l:", format!("{:2x}", current.observation.length)),
        ("s:", format!("{:2x}", current.observation.signal)),
        ("c:", format!("{:2x}", current.observation.signal_code)),
    ]
    .into_iter()
    .enumerate()
    {
        canvas.put(left - 6, top + middle + offset, label, Style::Gray(25));
        canvas.put(left - 4, top + middle + offset, &value, Style::White);
    }

    let count = model.tested.saturating_add(model.rejected);
    canvas.put(left, top + INSTRUCTION_LINES + 2, "#", Style::Gray(25));
    canvas.put(
        left + 2,
        top + INSTRUCTION_LINES + 2,
        &format_commas(count),
        Style::White,
    );
    let bar = usize::try_from((model.rate / 1_000).min(100)).unwrap_or(100);
    canvas.put(
        left,
        top + INSTRUCTION_LINES + 3,
        &format!("  {}/s{}", model.rate, " ".repeat(bar)),
        Style::Reverse,
    );
    canvas.put(left, top + INSTRUCTION_LINES + 4, "#", Style::Gray(25));
    canvas.put(
        left + 2,
        top + INSTRUCTION_LINES + 4,
        &format_commas(model.distinct_artifacts),
        Style::Red,
    );

    let artifact_top = top + INSTRUCTION_LINES + 5;
    if rows >= artifact_top + ARTIFACT_LINES + 2 {
        canvas.bracket(left - 1, artifact_top, ARTIFACT_LINES + 2, Style::Gray(49));
        for (index, report) in model.artifacts.iter().enumerate() {
            let raw = full_raw_hex(report.instruction);
            let observed = report.observation.length.min(DISPLAY_RAW_BYTES) * 2;
            let y = artifact_top + 1 + index;
            canvas.put(left + 1, y, &raw[..observed], Style::Red);
            canvas.put(left + 1 + observed, y, &raw[observed..], Style::Gray(12));
        }
    }
    canvas
}

fn push_style_escape(output: &mut String, style: Style) {
    match style {
        Style::White => output.push_str("\x1b[0;38;2;255;255;255;48;2;0;0;0m"),
        Style::Gray(index) => {
            let component = u16::from(index.min(49)) * 255 / 49;
            let _ = write!(
                output,
                "\x1b[0;38;2;{component};{component};{component};48;2;0;0;0m"
            );
        }
        Style::Blue => output.push_str("\x1b[0;38;2;0;0;255;48;2;0;0;0m"),
        Style::Red => output.push_str("\x1b[0;38;2;255;0;0;48;2;0;0;0m"),
        Style::Reverse => output.push_str("\x1b[0;38;2;0;0;0;48;2;255;255;255m"),
    }
}

fn full_raw_hex(instruction: Instruction) -> String {
    let mut bytes = [0_u8; 16];
    bytes[..MAX_INSN_LEN].copy_from_slice(instruction.bytes());
    encode_hex(&bytes)
}

fn truncate(input: &str, maximum: usize) -> String {
    input.chars().take(maximum).collect()
}

fn format_elapsed(elapsed: Duration) -> String {
    let total_seconds = elapsed.as_secs();
    let hours = total_seconds / 3_600;
    let minutes = (total_seconds % 3_600) / 60;
    let seconds = total_seconds % 60;
    let centiseconds = elapsed.subsec_millis() / 10;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{centiseconds:02}")
}

fn format_commas(value: u64) -> String {
    let digits = value.to_string();
    let mut output = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, character) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            output.push(',');
        }
        output.push(character);
    }
    output
}

fn mode_character(mode: SearchMode) -> char {
    match mode {
        SearchMode::Brute => 'b',
        SearchMode::Random => 'r',
        SearchMode::Tunnel => 't',
        SearchMode::Driven => 'd',
        SearchMode::Directed => 'i',
    }
}

struct TerminalGuard {
    original_termios: libc::termios,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        if !TerminalUi::is_available() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "interactive UI requires terminal stdin and stdout",
            ));
        }
        let mut original_termios = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &raw mut original_termios) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut terminal = original_termios;
        terminal.c_lflag &= !(libc::ICANON | libc::ECHO);
        terminal.c_cc[libc::VMIN] = 0;
        terminal.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw const terminal) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = Self { original_termios };
        let mut stdout = io::stdout().lock();
        stdout.write_all(b"\x1b[?1049h\x1b[2J\x1b[H\x1b[?25l")?;
        stdout.flush()?;
        drop(stdout);
        Ok(guard)
    }

    fn write_frame(frame: &str) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
        let _ = stdout.flush();
        unsafe {
            libc::tcsetattr(
                libc::STDIN_FILENO,
                libc::TCSANOW,
                &raw const self.original_termios,
            );
        }
    }
}

fn read_key() -> io::Result<Option<u8>> {
    let mut key = 0_u8;
    let result = unsafe { libc::read(libc::STDIN_FILENO, (&raw mut key).cast(), 1) };
    if result == 1 {
        return Ok(Some(key));
    }
    if result == 0 {
        return Ok(None);
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) {
        Ok(None)
    } else {
        Err(error)
    }
}

fn terminal_size() -> io::Result<(u16, u16)> {
    let mut size = unsafe { std::mem::zeroed::<libc::winsize>() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((size.ws_row.max(1), size.ws_col.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Decode;
    use crate::record::Observation;
    use crate::scan::ScanStats;

    fn event(hex: &str, artifact: bool, count: u64) -> ScanEvent {
        ScanEvent {
            report: Report {
                decode: Decode {
                    known: true,
                    length: 4,
                },
                instruction: hex.parse().unwrap(),
                observation: Observation {
                    valid: true,
                    length: 4,
                    signal: libc::SIGTRAP,
                    signal_code: 2,
                    fault_address: u64::MAX,
                },
            },
            rejection: None,
            artifact,
            distinct_artifact: artifact,
            stats: ScanStats {
                tested: count,
                distinct_anomalies: u64::from(artifact),
                ..ScanStats::default()
            },
            mode: SearchMode::Tunnel,
            evolution: None,
        }
    }

    #[test]
    fn frame_reproduces_original_bracket_geometry() {
        let mut model = UiModel::new(Architecture::Aarch64);
        model.update(&event("1f2003d5", false, 1));
        model.update(&event("00000000", true, 2));
        let canvas = compose_frame(&model, 120, 40).plain();
        let lines = canvas.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 40);
        assert_eq!(lines[2].chars().nth(10), Some('┌'));
        assert_eq!(lines[23].chars().nth(10), Some('└'));
        assert_eq!(lines[27].chars().nth(10), Some('┌'));
        assert_eq!(lines[38].chars().nth(10), Some('└'));
        assert_eq!(lines[7].chars().nth(8), Some('s'));
        assert_eq!(lines[10].chars().nth(8), Some('d'));
        assert_eq!(lines[17].chars().nth(8), Some('s'));
        assert_eq!(lines[22].chars().nth(8), Some('r'));
        assert_eq!(&lines[12][5..7], "v:");
        assert_eq!(&lines[15][5..7], "c:");
        assert_eq!(
            lines[22].chars().skip(68).take(8).collect::<String>(),
            "00000000"
        );
        assert_eq!(
            lines[28].chars().skip(12).take(8).collect::<String>(),
            "00000000"
        );
        assert!(canvas.contains("# 2"));
        assert!(canvas.contains("00000000"));
    }

    #[test]
    fn aarch64_disassembly_uses_rax_operands() {
        let instruction = "00040091".parse().unwrap();
        assert_eq!(
            display_disassembly(Architecture::Aarch64, instruction, true, None),
            ("add".to_owned(), "x0, x0, #0x1".to_owned())
        );
    }

    #[test]
    fn palette_matches_original_fifty_level_color_model() {
        let mut gray = String::new();
        push_style_escape(&mut gray, Style::Gray(44));
        assert_eq!(gray, "\x1b[0;38;2;228;228;228;48;2;0;0;0m");

        let mut blue = String::new();
        push_style_escape(&mut blue, Style::Blue);
        assert_eq!(blue, "\x1b[0;38;2;0;0;255;48;2;0;0;0m");

        let mut red = String::new();
        push_style_escape(&mut red, Style::Red);
        assert_eq!(red, "\x1b[0;38;2;255;0;0;48;2;0;0;0m");
    }

    #[test]
    fn incremental_frame_omits_unchanged_chrome() {
        let mut model = UiModel::new(Architecture::Aarch64);
        model.update(&event("1f2003d5", false, 1));
        let previous = compose_frame(&model, 120, 40);
        model.update(&event("00040091", false, 2));
        let current = compose_frame(&model, 120, 40);
        let full = current.ansi();
        let incremental = current.ansi_diff(Some(&previous));

        assert!(incremental.len() < full.len());
        assert!(!incremental.contains('┌'));
        assert!(incremental.contains("91"));
    }
}
