use std::fmt;

use crate::decode::Decode;
use crate::instruction::{Instruction, MAX_INSN_LEN, encode_hex};

pub const LEGACY_WIRE_LEN: usize = 44;
pub const LEGACY_RAW_INSN_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Observation {
    pub valid: bool,
    pub length: usize,
    pub signal: i32,
    pub signal_code: i32,
    pub fault_address: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub decode: Decode,
    pub instruction: Instruction,
    pub observation: Observation,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct SearchCriteria {
    pub unknown: bool,
    pub length: bool,
    pub disassembly: bool,
    pub invalid: bool,
}

impl SearchCriteria {
    #[must_use]
    pub fn matches(self, report: &Report) -> bool {
        if !report.observation.valid {
            return false;
        }

        let known = report.decode.known;
        let length_differs = report.decode.length != report.observation.length;
        let is_illegal = report.observation.signal == libc::SIGILL;

        (self.unknown && !known && !is_illegal)
            || (self.length && known && length_differs)
            || (self.disassembly && known && length_differs && !is_illegal)
            || (self.invalid && known && is_illegal)
    }
}

impl Report {
    /// Encodes the original injector/sifter packed record layout:
    ///
    /// `disas_len:i32, disas_known:i32, raw[16], valid:i32, length:i32,
    /// signal:i32, si_code:i32, address_low32:i32`, all native-origin values
    /// emitted explicitly as little-endian bytes.
    #[must_use]
    pub fn to_legacy_wire(self) -> [u8; LEGACY_WIRE_LEN] {
        let mut wire = [0_u8; LEGACY_WIRE_LEN];
        put_i32(&mut wire, 0, saturating_i32(self.decode.length));
        put_i32(&mut wire, 4, i32::from(self.decode.known));
        wire[8..8 + MAX_INSN_LEN].copy_from_slice(self.instruction.bytes());
        // The C injector accidentally read one byte past its 15-byte array.
        // Define the legacy padding byte as zero instead of reproducing C UB.
        wire[8 + MAX_INSN_LEN] = 0;
        put_i32(&mut wire, 24, i32::from(self.observation.valid));
        put_i32(&mut wire, 28, saturating_i32(self.observation.length));
        put_i32(&mut wire, 32, self.observation.signal);
        put_i32(&mut wire, 36, self.observation.signal_code);
        wire[40..44].copy_from_slice(&self.observation.fault_address.to_le_bytes()[..4]);
        wire
    }

    /// Decodes one 44-byte sandsifter compatibility record.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] for an incorrect record width or an out-of-range
    /// decoded/observed length.
    pub fn from_legacy_wire(wire: &[u8]) -> Result<Self, WireError> {
        if wire.len() != LEGACY_WIRE_LEN {
            return Err(WireError::Length(wire.len()));
        }
        let decode_length = get_i32(wire, 0);
        let observed_length = get_i32(wire, 28);
        if !(0..=15).contains(&decode_length) {
            return Err(WireError::Field("decoded length"));
        }
        if !(0..=16).contains(&observed_length) {
            return Err(WireError::Field("observed length"));
        }
        let decode_length =
            usize::try_from(decode_length).map_err(|_| WireError::Field("decoded length"))?;
        let observed_length =
            usize::try_from(observed_length).map_err(|_| WireError::Field("observed length"))?;
        let mut bytes = [0_u8; MAX_INSN_LEN];
        bytes.copy_from_slice(&wire[8..8 + MAX_INSN_LEN]);
        let mut address = [0_u8; 4];
        address.copy_from_slice(&wire[40..44]);
        Ok(Self {
            decode: Decode {
                known: get_i32(wire, 4) != 0,
                length: decode_length,
            },
            instruction: Instruction::from_array(bytes),
            observation: Observation {
                valid: get_i32(wire, 24) != 0,
                length: observed_length,
                signal: get_i32(wire, 32),
                signal_code: get_i32(wire, 36),
                fault_address: u64::from(u32::from_le_bytes(address)),
            },
        })
    }

    #[must_use]
    pub fn log_line(self) -> String {
        let observed = self.observation.length.min(MAX_INSN_LEN);
        let mut raw = [0_u8; LEGACY_RAW_INSN_LEN];
        raw[..MAX_INSN_LEN].copy_from_slice(self.instruction.bytes());
        format!(
            "{} {} {} {} {} ({})",
            self.instruction.hex_prefix(observed),
            u8::from(self.observation.valid),
            self.observation.length,
            self.observation.signal,
            self.observation.signal_code,
            encode_hex(&raw)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Length(usize),
    Field(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Length(length) => write!(
                formatter,
                "legacy record is {length} bytes; expected {LEGACY_WIRE_LEN}"
            ),
            Self::Field(field) => write!(formatter, "legacy record contains invalid {field}"),
        }
    }
}

impl std::error::Error for WireError {}

fn put_i32(output: &mut [u8], offset: usize, value: i32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_i32(input: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(
        input[offset..offset + 4]
            .try_into()
            .expect("four-byte field"),
    )
}

fn saturating_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report {
            decode: Decode {
                known: true,
                length: 2,
            },
            instruction: "0f0b".parse().unwrap(),
            observation: Observation {
                valid: true,
                length: 2,
                signal: libc::SIGILL,
                signal_code: 1,
                fault_address: 0x1234_5678_9abc_def0,
            },
        }
    }

    #[test]
    fn wire_layout_round_trips_defined_fields() {
        let original = report();
        let wire = original.to_legacy_wire();
        assert_eq!(wire.len(), LEGACY_WIRE_LEN);
        let decoded = Report::from_legacy_wire(&wire).unwrap();
        assert_eq!(decoded.decode, original.decode);
        assert_eq!(decoded.instruction, original.instruction);
        assert_eq!(decoded.observation.fault_address, 0x9abc_def0);
    }

    #[test]
    fn criteria_reproduce_sifter_predicates() {
        let report = report();
        assert!(
            SearchCriteria {
                invalid: true,
                ..SearchCriteria::default()
            }
            .matches(&report)
        );
        assert!(
            !SearchCriteria {
                unknown: true,
                ..SearchCriteria::default()
            }
            .matches(&report)
        );
    }
}
