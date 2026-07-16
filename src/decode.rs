use std::fmt;

use rax::smir::{Aarch64Lifter, LiftContext, SmirLifter, SourceArch, X86_64Lifter};

use crate::instruction::{Architecture, Instruction};

/// Decoder-side classification for a candidate instruction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Decode {
    pub known: bool,
    pub length: usize,
}

pub trait Decoder {
    /// Classifies one candidate and returns its software-oracle length.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UnsupportedArchitecture`] when rax does not
    /// expose a faithful decoder for the requested execution mode.
    fn decode(
        &mut self,
        architecture: Architecture,
        instruction: &Instruction,
    ) -> Result<Decode, DecodeError>;
}

/// In-process adapter over Hex-Rays rax's strict x86-64 and `AArch64` SMIR
/// lifters.
///
/// Strict lifting makes rax coverage the software oracle: unsupported,
/// incomplete, and invalid encodings are all classified as unknown. Successful
/// lifts expose the exact number of bytes consumed without JSON serialization
/// or an external disassembler process.
pub struct RaxDecoder {
    x86_64: X86_64Lifter,
    aarch64: Aarch64Lifter,
}

impl Default for RaxDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RaxDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            x86_64: X86_64Lifter::strict(),
            aarch64: Aarch64Lifter::strict(),
        }
    }
}

impl Decoder for RaxDecoder {
    fn decode(
        &mut self,
        architecture: Architecture,
        instruction: &Instruction,
    ) -> Result<Decode, DecodeError> {
        let result = match architecture {
            Architecture::X86 => return Err(DecodeError::UnsupportedArchitecture(architecture)),
            Architecture::X86_64 => {
                let mut context = LiftContext::new(SourceArch::X86_64);
                self.x86_64
                    .lift_insn(0x1000, instruction.bytes(), &mut context)
            }
            Architecture::Aarch64 => {
                let mut context = LiftContext::new(SourceArch::Aarch64);
                self.aarch64
                    .lift_insn(0x1000, instruction.bytes(), &mut context)
            }
        };
        match result {
            Ok(result)
                if match architecture {
                    Architecture::X86_64 => {
                        (1..=architecture.instruction_width()).contains(&result.bytes_consumed)
                    }
                    Architecture::Aarch64 => {
                        result.bytes_consumed == architecture.instruction_width()
                    }
                    Architecture::X86 => false,
                } =>
            {
                Ok(Decode {
                    known: true,
                    length: result.bytes_consumed,
                })
            }
            Ok(_) | Err(_) => Ok(Decode {
                known: false,
                length: 0,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    UnsupportedArchitecture(Architecture),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedArchitecture(architecture) => write!(
                formatter,
                "rax currently exposes no strict {} decoder path required by opsifter",
                architecture.name()
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rax_reports_nop_and_mov_lengths() {
        let mut decoder = RaxDecoder::new();
        let nop: Instruction = "90".parse().unwrap();
        let mov: Instruction = "48b87856341200000000".parse().unwrap();
        assert_eq!(
            decoder.decode(Architecture::X86_64, &nop).unwrap(),
            Decode {
                known: true,
                length: 1
            }
        );
        assert_eq!(
            decoder.decode(Architecture::X86_64, &mov).unwrap(),
            Decode {
                known: true,
                length: 10
            }
        );
    }

    #[test]
    fn refuses_to_mislabel_32_bit_decode() {
        let mut decoder = RaxDecoder::new();
        let instruction: Instruction = "40".parse().unwrap();
        assert!(matches!(
            decoder.decode(Architecture::X86, &instruction),
            Err(DecodeError::UnsupportedArchitecture(Architecture::X86))
        ));
    }

    #[test]
    fn rax_reports_aarch64_fixed_width() {
        let mut decoder = RaxDecoder::new();
        // NOP (D503201F), represented in little-endian instruction memory.
        let nop: Instruction = "1f2003d5".parse().unwrap();
        assert_eq!(
            decoder.decode(Architecture::Aarch64, &nop).unwrap(),
            Decode {
                known: true,
                length: 4
            }
        );
    }
}
