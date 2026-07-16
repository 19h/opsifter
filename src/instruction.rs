use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// Maximum instruction storage width, inherited from x86's architectural
/// maximum. Fixed-width ISAs use a prefix of this buffer and zero-fill the
/// remainder so the legacy sandsifter wire format remains stable.
pub const MAX_INSN_LEN: usize = 15;
const MAX_INSN_LEN_U8: u8 = 15;
pub const AARCH64_INSN_LEN: usize = 4;

/// Execution mode used by prefix classification and rax decoding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Architecture {
    X86,
    #[default]
    X86_64,
    Aarch64,
}

impl Architecture {
    #[must_use]
    pub const fn bitness(self) -> u8 {
        match self {
            Self::X86 => 32,
            Self::X86_64 | Self::Aarch64 => 64,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    #[must_use]
    pub const fn instruction_width(self) -> usize {
        match self {
            Self::X86 | Self::X86_64 => MAX_INSN_LEN,
            Self::Aarch64 => AARCH64_INSN_LEN,
        }
    }

    #[must_use]
    pub const fn is_x86(self) -> bool {
        matches!(self, Self::X86 | Self::X86_64)
    }

    #[must_use]
    pub const fn native() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            return Some(Self::X86_64);
        }
        #[cfg(target_arch = "aarch64")]
        {
            return Some(Self::Aarch64);
        }
        #[allow(unreachable_code)]
        None
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// A fixed-width instruction-space point.
///
/// Ordering is the unsigned, big-endian lexicographic ordering used by the
/// original injector's `memcmp` range checks. `specified_len` records how many
/// bytes the user supplied for range-start/tunnel initialization; all remaining
/// bytes are zero-filled.
#[derive(Clone, Copy)]
pub struct Instruction {
    bytes: [u8; MAX_INSN_LEN],
    specified_len: u8,
}

impl Instruction {
    pub const ZERO: Self = Self {
        bytes: [0; MAX_INSN_LEN],
        specified_len: 0,
    };

    pub const MAX: Self = Self {
        bytes: [u8::MAX; MAX_INSN_LEN],
        specified_len: 0,
    };

    #[must_use]
    pub const fn from_array(bytes: [u8; MAX_INSN_LEN]) -> Self {
        Self {
            bytes,
            specified_len: MAX_INSN_LEN_U8,
        }
    }

    #[must_use]
    pub const fn bytes(&self) -> &[u8; MAX_INSN_LEN] {
        &self.bytes
    }

    #[must_use]
    pub const fn specified_len(self) -> usize {
        self.specified_len as usize
    }

    /// Overrides the synthesis depth metadata without changing instruction
    /// bytes. The value is clamped to the architectural storage maximum.
    #[must_use]
    pub fn with_specified_len(mut self, length: usize) -> Self {
        self.specified_len = u8::try_from(length.min(MAX_INSN_LEN)).unwrap_or(MAX_INSN_LEN_U8);
        self
    }

    #[must_use]
    pub fn to_u128(self) -> u128 {
        self.bytes
            .into_iter()
            .fold(0_u128, |value, byte| (value << 8) | u128::from(byte))
    }

    #[must_use]
    pub fn from_u128(mut value: u128) -> Self {
        let mut bytes = [0_u8; MAX_INSN_LEN];
        for byte in bytes.iter_mut().rev() {
            *byte = value.to_le_bytes()[0];
            value >>= 8;
        }
        Self::from_array(bytes)
    }

    /// Interprets the first `width` bytes as an unsigned big-endian search
    /// coordinate. This ordering is independent of the ISA's instruction-word
    /// endianness and reproduces sandsifter's lexicographic byte traversal.
    #[must_use]
    pub fn prefix_value(self, width: usize) -> u128 {
        self.bytes[..width.min(MAX_INSN_LEN)]
            .iter()
            .fold(0_u128, |value, &byte| (value << 8) | u128::from(byte))
    }

    #[must_use]
    pub fn from_prefix_value(mut value: u128, width: usize) -> Self {
        let width = width.min(MAX_INSN_LEN);
        let mut bytes = [0_u8; MAX_INSN_LEN];
        for byte in bytes[..width].iter_mut().rev() {
            *byte = value.to_le_bytes()[0];
            value >>= 8;
        }
        Self {
            bytes,
            specified_len: u8::try_from(width).unwrap_or(MAX_INSN_LEN_U8),
        }
    }

    #[must_use]
    pub fn is_canonical_for(self, architecture: Architecture) -> bool {
        self.bytes[architecture.instruction_width()..]
            .iter()
            .all(|&byte| byte == 0)
    }

    #[must_use]
    pub fn prefix_count(self, architecture: Architecture) -> usize {
        prefix_tokens(&self.bytes, architecture).count()
    }

    #[must_use]
    pub fn prefix_byte_len(self, architecture: Architecture) -> usize {
        prefix_byte_len(&self.bytes, architecture)
    }

    #[must_use]
    pub fn has_duplicate_prefix(self, architecture: Architecture) -> bool {
        let mut seen = [false; 256];
        for byte in prefix_tokens(&self.bytes, architecture) {
            let slot = &mut seen[usize::from(byte)];
            if *slot {
                return true;
            }
            *slot = true;
        }
        false
    }

    #[must_use]
    pub fn opcode_bytes(&self, architecture: Architecture) -> &[u8] {
        &self.bytes[self.prefix_byte_len(architecture)..]
    }

    #[must_use]
    pub fn starts_with_opcode(&self, opcode: &[u8], architecture: Architecture) -> bool {
        !opcode.is_empty() && self.opcode_bytes(architecture).starts_with(opcode)
    }

    #[must_use]
    pub fn has_prefix(&self, prefix: u8, architecture: Architecture) -> bool {
        prefix_tokens(&self.bytes, architecture).any(|byte| byte == prefix)
    }

    #[must_use]
    pub fn hex(self) -> String {
        encode_hex(&self.bytes)
    }

    #[must_use]
    pub fn hex_for(self, architecture: Architecture) -> String {
        self.hex_prefix(architecture.instruction_width())
    }

    #[must_use]
    pub fn hex_prefix(self, length: usize) -> String {
        encode_hex(&self.bytes[..length.min(MAX_INSN_LEN)])
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; MAX_INSN_LEN] {
        &mut self.bytes
    }
}

impl Default for Instruction {
    fn default() -> Self {
        Self::ZERO
    }
}

// `specified_len` is synthesis metadata, not part of an instruction-space
// point's identity or ordering.
impl PartialEq for Instruction {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Instruction {}

impl PartialOrd for Instruction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Instruction {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl Hash for Instruction {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Debug for Instruction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Instruction")
            .field("bytes", &self.bytes)
            .field("hex", &self.hex())
            .field("specified_len", &self.specified_len)
            .finish()
    }
}

impl fmt::Display for Instruction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.hex())
    }
}

impl FromStr for Instruction {
    type Err = ParseInstructionError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        if input.is_empty() {
            return Ok(Self::ZERO);
        }
        if input.len() % 2 != 0 {
            return Err(ParseInstructionError::OddDigits(input.len()));
        }
        let byte_len = input.len() / 2;
        if byte_len > MAX_INSN_LEN {
            return Err(ParseInstructionError::TooLong(byte_len));
        }

        let mut bytes = [0_u8; MAX_INSN_LEN];
        for (index, pair) in input.as_bytes().chunks_exact(2).enumerate() {
            let high = hex_nibble(pair[0]).ok_or(ParseInstructionError::InvalidDigit {
                index: index * 2,
                byte: pair[0],
            })?;
            let low = hex_nibble(pair[1]).ok_or(ParseInstructionError::InvalidDigit {
                index: index * 2 + 1,
                byte: pair[1],
            })?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self {
            bytes,
            specified_len: u8::try_from(byte_len).expect("validated instruction length fits in u8"),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseInstructionError {
    OddDigits(usize),
    TooLong(usize),
    InvalidDigit { index: usize, byte: u8 },
}

impl fmt::Display for ParseInstructionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OddDigits(count) => {
                write!(formatter, "hex input has an odd digit count ({count})")
            }
            Self::TooLong(count) => write!(
                formatter,
                "instruction has {count} bytes; storage permits at most {MAX_INSN_LEN}"
            ),
            Self::InvalidDigit { index, byte } => write!(
                formatter,
                "invalid hexadecimal digit {:?} at byte-string offset {index}",
                char::from(byte)
            ),
        }
    }
}

impl std::error::Error for ParseInstructionError {}

/// Inclusive start and exclusive end, matching sandsifter's `-i`/`-e` model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstructionRange {
    pub start: Instruction,
    pub end: Instruction,
}

impl InstructionRange {
    /// Constructs an inclusive-start, exclusive-end range.
    ///
    /// # Errors
    ///
    /// Returns [`RangeError`] unless `start` is strictly less than `end`.
    pub fn new(start: Instruction, end: Instruction) -> Result<Self, RangeError> {
        if start >= end {
            return Err(RangeError { start, end });
        }
        Ok(Self { start, end })
    }

    #[must_use]
    pub fn contains(self, instruction: Instruction) -> bool {
        self.start <= instruction && instruction < self.end
    }

    #[must_use]
    pub fn contains_for(self, instruction: Instruction, architecture: Architecture) -> bool {
        if !instruction.is_canonical_for(architecture) {
            return false;
        }
        let width = architecture.instruction_width();
        let value = instruction.prefix_value(width);
        self.start.prefix_value(width) <= value && value < self.end.prefix_value(width)
    }

    #[must_use]
    pub fn width(self) -> u128 {
        self.end.to_u128() - self.start.to_u128()
    }

    #[must_use]
    pub fn width_for(self, architecture: Architecture) -> u128 {
        let width = architecture.instruction_width();
        self.end.prefix_value(width) - self.start.prefix_value(width)
    }

    /// Default byte-search range for an ISA. As in upstream sandsifter, the
    /// all-ones point is the exclusive sentinel and is therefore omitted.
    #[must_use]
    pub fn for_architecture(architecture: Architecture) -> Self {
        let width = architecture.instruction_width();
        let maximum = (1_u128 << (width * 8)) - 1;
        Self {
            start: Instruction::ZERO,
            end: Instruction::from_prefix_value(maximum, width),
        }
    }
}

impl Default for InstructionRange {
    fn default() -> Self {
        Self {
            start: Instruction::ZERO,
            end: Instruction::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeError {
    pub start: Instruction,
    pub end: Instruction,
}

impl fmt::Display for RangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "range start {} must be less than exclusive end {}",
            self.start, self.end
        )
    }
}

impl std::error::Error for RangeError {}

#[must_use]
pub const fn is_prefix(byte: u8, architecture: Architecture) -> bool {
    if !architecture.is_x86() {
        return false;
    }
    matches!(
        byte,
        0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
    ) || matches!(architecture, Architecture::X86_64)
        && (byte >= 0x40 && byte <= 0x4f || byte == 0xd5)
}

#[must_use]
pub fn prefix_byte_len(bytes: &[u8], architecture: Architecture) -> usize {
    if !architecture.is_x86() {
        return 0;
    }
    let mut offset = 0;
    while let Some(&byte) = bytes.get(offset) {
        if byte == 0xd5 && architecture == Architecture::X86_64 {
            return (offset + 2).min(bytes.len());
        }
        if !is_prefix(byte, architecture) {
            break;
        }
        offset += 1;
    }
    offset
}

fn prefix_tokens(bytes: &[u8], architecture: Architecture) -> impl Iterator<Item = u8> + '_ {
    let prefix_len = prefix_byte_len(bytes, architecture);
    bytes[..prefix_len]
        .iter()
        .copied()
        .enumerate()
        .filter_map(move |(index, byte)| {
            let is_rex2_payload =
                architecture == Architecture::X86_64 && index > 0 && bytes[index - 1] == 0xd5;
            (!is_rex2_payload).then_some(byte)
        })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_zero_pads_ranges() {
        let instruction: Instruction = "0f38ff".parse().unwrap();
        assert_eq!(&instruction.bytes()[..4], &[0x0f, 0x38, 0xff, 0]);
        assert_eq!(instruction.specified_len(), 3);
    }

    #[test]
    fn rejects_invalid_hex() {
        assert!(matches!(
            "0".parse::<Instruction>(),
            Err(ParseInstructionError::OddDigits(1))
        ));
        assert!(matches!(
            "0g".parse::<Instruction>(),
            Err(ParseInstructionError::InvalidDigit { index: 1, .. })
        ));
    }

    #[test]
    fn converts_full_120_bit_domain() {
        let value = (1_u128 << 120) - 2;
        assert_eq!(Instruction::from_u128(value).to_u128(), value);
    }

    #[test]
    fn classifies_rex_only_in_long_mode() {
        let instruction: Instruction = "484890".parse().unwrap();
        assert_eq!(instruction.prefix_count(Architecture::X86_64), 2);
        assert!(instruction.has_duplicate_prefix(Architecture::X86_64));
        assert_eq!(instruction.prefix_count(Architecture::X86), 0);
    }

    #[test]
    fn rex2_is_one_two_byte_prefix_token() {
        let instruction: Instruction = "d57f90".parse().unwrap();
        assert_eq!(instruction.prefix_count(Architecture::X86_64), 1);
        assert_eq!(instruction.prefix_byte_len(Architecture::X86_64), 2);
        assert_eq!(instruction.opcode_bytes(Architecture::X86_64)[0], 0x90);
        assert!(!instruction.has_prefix(0x7f, Architecture::X86_64));
        assert_eq!(instruction.prefix_count(Architecture::X86), 0);
    }

    #[test]
    fn range_end_is_exclusive() {
        let range = InstructionRange::new("10".parse().unwrap(), "11".parse().unwrap()).unwrap();
        assert!(range.contains("10".parse().unwrap()));
        assert!(!range.contains("11".parse().unwrap()));
    }

    #[test]
    fn aarch64_search_coordinates_ignore_zero_padding() {
        let architecture = Architecture::Aarch64;
        let range = InstructionRange::for_architecture(architecture);
        let instruction: Instruction = "1f2003d5".parse().unwrap();
        assert!(instruction.is_canonical_for(architecture));
        assert!(range.contains_for(instruction, architecture));
        assert_eq!(instruction.hex_for(architecture), "1f2003d5");
        assert_eq!(range.width_for(architecture), u128::from(u32::MAX));
    }
}
