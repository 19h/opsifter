use std::fmt;

use crate::evolution::{
    EvolutionCheckpointError, EvolutionConfig, EvolutionEngine, EvolutionFeedback, EvolutionStats,
};
use crate::filter::{CandidateFilter, Rejection};
#[cfg(test)]
use crate::instruction::MAX_INSN_LEN;
use crate::instruction::{Architecture, Instruction, InstructionRange};
use crate::rng::SplitMix64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SearchMode {
    Brute,
    Random,
    #[default]
    Tunnel,
    Driven,
    Directed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Feedback {
    pub decode_known: bool,
    pub decoded_length: usize,
    pub length: usize,
    pub signal: i32,
    pub signal_code: i32,
    pub fault_address: u64,
}

impl Feedback {
    fn evolution(self) -> EvolutionFeedback {
        EvolutionFeedback {
            decode_known: self.decode_known,
            decoded_length: self.decoded_length,
            observed_length: self.length,
            signal: self.signal,
            signal_code: self.signal_code,
            fault_address: self.fault_address,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SynthConfig {
    pub mode: SearchMode,
    pub range: InstructionRange,
    pub brute_depth: usize,
    pub seed: u64,
    pub filter: CandidateFilter,
    pub evolution: EvolutionConfig,
}

impl Default for SynthConfig {
    fn default() -> Self {
        Self {
            mode: SearchMode::Tunnel,
            range: InstructionRange::default(),
            brute_depth: 4,
            seed: 0,
            filter: CandidateFilter::default(),
            evolution: EvolutionConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub instruction: Instruction,
    pub rejection: Option<Rejection>,
}

#[derive(Debug)]
pub struct Synthesizer {
    config: SynthConfig,
    rng: SplitMix64,
    current: Instruction,
    index: Option<usize>,
    last_length: Option<usize>,
    last_signal: Option<i32>,
    started: bool,
    evolution: Option<EvolutionEngine>,
}

impl Synthesizer {
    /// Creates a synthesizer with validated brute-force depth.
    ///
    /// # Errors
    ///
    /// Returns [`SynthesisError::InvalidBruteDepth`] for depths outside the
    /// architectural instruction-width interval.
    pub fn new(config: SynthConfig) -> Result<Self, SynthesisError> {
        let architecture = config.filter.architecture;
        let width = architecture.instruction_width();
        if config.brute_depth == 0 || config.brute_depth > width {
            return Err(SynthesisError::InvalidBruteDepth {
                depth: config.brute_depth,
                maximum: width,
            });
        }
        if !config.range.start.is_canonical_for(architecture)
            || !config.range.end.is_canonical_for(architecture)
        {
            return Err(SynthesisError::NonCanonicalRange(architecture));
        }
        if config.range.start.prefix_value(width) >= config.range.end.prefix_value(width) {
            return Err(SynthesisError::EmptyRange(architecture));
        }
        config
            .evolution
            .validate()
            .map_err(SynthesisError::EvolutionConfiguration)?;
        let evolution = (config.mode == SearchMode::Driven).then(|| {
            EvolutionEngine::new(
                architecture,
                config.range,
                config.seed,
                config.evolution.clone(),
            )
        });
        Ok(Self {
            rng: SplitMix64::new(config.seed),
            current: config.range.start,
            index: None,
            last_length: None,
            last_signal: None,
            started: false,
            evolution,
            config,
        })
    }

    #[must_use]
    pub const fn mode(&self) -> SearchMode {
        self.config.mode
    }

    #[must_use]
    pub fn evolution_stats(&self) -> Option<EvolutionStats> {
        self.evolution.as_ref().map(EvolutionEngine::stats)
    }

    #[must_use]
    pub fn evolution_checkpoint(&self) -> Option<Vec<u8>> {
        self.evolution.as_ref().map(EvolutionEngine::checkpoint)
    }

    /// Restores a driven-mode evolutionary checkpoint for the configured ISA
    /// and instruction range.
    ///
    /// # Errors
    ///
    /// Returns [`EvolutionCheckpointError`] for malformed state or a domain
    /// mismatch.
    pub fn restore_evolution_checkpoint(
        &mut self,
        checkpoint: &[u8],
    ) -> Result<(), EvolutionCheckpointError> {
        if self.config.mode != SearchMode::Driven {
            return Err(EvolutionCheckpointError::Field("non-driven synthesis mode"));
        }
        let engine = EvolutionEngine::from_checkpoint(checkpoint)?;
        if engine.domain() != (self.config.filter.architecture, self.config.range) {
            return Err(EvolutionCheckpointError::Field(
                "architecture or instruction range",
            ));
        }
        self.evolution = Some(engine);
        Ok(())
    }

    pub fn observe_evolution(&mut self, feedback: Feedback) {
        if let Some(engine) = &mut self.evolution {
            engine.observe(feedback.evolution());
        }
    }

    /// Produces the next candidate and its optional rejection classification.
    ///
    /// # Errors
    ///
    /// Tunnel mode returns [`SynthesisError::MissingFeedback`] when a caller
    /// requests a successor after the initial candidate without supplying the
    /// preceding hardware observation.
    pub fn next(
        &mut self,
        feedback: Option<Feedback>,
        driven: Option<Instruction>,
    ) -> Result<Option<Candidate>, SynthesisError> {
        let instruction = match self.config.mode {
            SearchMode::Random => Some(self.next_random()),
            SearchMode::Brute => self.next_brute(),
            SearchMode::Tunnel => self.next_tunnel(feedback)?,
            SearchMode::Driven => self
                .evolution
                .as_mut()
                .map(|engine| engine.next(feedback.map(Feedback::evolution))),
            SearchMode::Directed => driven,
        };
        let Some(instruction) = instruction else {
            return Ok(None);
        };
        if !self
            .config
            .range
            .contains_for(instruction, self.config.filter.architecture)
        {
            return Ok(None);
        }
        let rejection = self.config.filter.evaluate(&instruction);
        Ok(Some(Candidate {
            instruction,
            rejection,
        }))
    }

    fn next_random(&mut self) -> Instruction {
        let architecture = self.config.filter.architecture;
        let width = architecture.instruction_width();
        let offset = self.rng.below(self.config.range.width_for(architecture));
        Instruction::from_prefix_value(self.config.range.start.prefix_value(width) + offset, width)
    }

    fn next_brute(&mut self) -> Option<Instruction> {
        if !self.started {
            self.started = true;
            self.current = self.config.range.start;
            self.index = Some(self.config.brute_depth - 1);
            return Some(self.current);
        }

        let bytes = self.current.bytes_mut();
        let mut index = self.config.brute_depth;
        loop {
            if index == 0 {
                self.index = None;
                return None;
            }
            index -= 1;
            bytes[index] = bytes[index].wrapping_add(1);
            if bytes[index] != 0 {
                self.index = Some(index);
                return Some(self.current);
            }
        }
    }

    fn next_tunnel(
        &mut self,
        feedback: Option<Feedback>,
    ) -> Result<Option<Instruction>, SynthesisError> {
        if !self.started {
            self.started = true;
            self.current = self.config.range.start;
            let start_index = self.config.range.start.specified_len();
            let width = self.config.filter.architecture.instruction_width();
            self.index = (start_index < width).then_some(start_index);
            return Ok(Some(self.current));
        }

        let feedback = feedback.ok_or(SynthesisError::MissingFeedback)?;
        let Some(mut index) = self.index else {
            return Ok(None);
        };

        if (self.last_length != Some(feedback.length) || self.last_signal != Some(feedback.signal))
            && index < feedback.length.saturating_sub(1)
            && index + 1 < self.config.filter.architecture.instruction_width()
        {
            index += 1;
        }
        self.last_length = Some(feedback.length);
        self.last_signal = Some(feedback.signal);

        loop {
            let byte = &mut self.current.bytes_mut()[index];
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                self.index = Some(index);
                return Ok(Some(self.current));
            }
            self.last_length = None;
            self.last_signal = None;
            if index == 0 {
                self.index = None;
                return Ok(None);
            }
            index -= 1;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SynthesisError {
    InvalidBruteDepth { depth: usize, maximum: usize },
    NonCanonicalRange(Architecture),
    EmptyRange(Architecture),
    EvolutionConfiguration(&'static str),
    MissingFeedback,
}

impl fmt::Display for SynthesisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidBruteDepth { depth, maximum } => write!(
                formatter,
                "brute-force depth must be in 1..={maximum}, got {depth}"
            ),
            Self::NonCanonicalRange(architecture) => write!(
                formatter,
                "{} ranges must zero-fill bytes after the {}-byte encoding",
                architecture,
                architecture.instruction_width()
            ),
            Self::EmptyRange(architecture) => write!(
                formatter,
                "{architecture} range start must precede its exclusive end within the active encoding width"
            ),
            Self::EvolutionConfiguration(message) => formatter.write_str(message),
            Self::MissingFeedback => {
                formatter.write_str("tunnel synthesis requires feedback after its first candidate")
            }
        }
    }
}

impl std::error::Error for SynthesisError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn unfiltered() -> CandidateFilter {
        let mut filter = CandidateFilter::default();
        filter.maximum_prefixes = MAX_INSN_LEN;
        filter.allow_duplicate_prefixes = true;
        filter
    }

    #[test]
    fn brute_force_is_big_endian_and_bounded() {
        let config = SynthConfig {
            mode: SearchMode::Brute,
            range: InstructionRange::new("00fe".parse().unwrap(), "0101".parse().unwrap()).unwrap(),
            brute_depth: 2,
            filter: unfiltered(),
            ..SynthConfig::default()
        };
        let mut synth = Synthesizer::new(config).unwrap();
        let mut got = Vec::new();
        while let Some(candidate) = synth.next(None, None).unwrap() {
            got.push(candidate.instruction.hex_prefix(2));
        }
        assert_eq!(got, ["00fe", "00ff", "0100"]);
    }

    #[test]
    fn random_search_is_reproducible_and_in_range() {
        let config = SynthConfig {
            mode: SearchMode::Random,
            range: InstructionRange::new("1020".parse().unwrap(), "1021".parse().unwrap()).unwrap(),
            seed: 42,
            filter: unfiltered(),
            ..SynthConfig::default()
        };
        let mut first = Synthesizer::new(config.clone()).unwrap();
        let mut second = Synthesizer::new(config).unwrap();
        for _ in 0..100 {
            let a = first.next(None, None).unwrap().unwrap().instruction;
            let b = second.next(None, None).unwrap().unwrap().instruction;
            assert_eq!(a, b);
            assert!(a.hex().starts_with("1020"));
        }
    }

    #[test]
    fn tunnel_descends_when_observed_length_changes() {
        let config = SynthConfig {
            mode: SearchMode::Tunnel,
            range: InstructionRange::new("90".parse().unwrap(), "91".parse().unwrap()).unwrap(),
            filter: unfiltered(),
            ..SynthConfig::default()
        };
        let mut synth = Synthesizer::new(config).unwrap();
        assert_eq!(
            synth
                .next(None, None)
                .unwrap()
                .unwrap()
                .instruction
                .hex_prefix(3),
            "900000"
        );
        assert_eq!(
            synth
                .next(
                    Some(Feedback {
                        decode_known: true,
                        decoded_length: 3,
                        length: 3,
                        signal: 5,
                        signal_code: 0,
                        fault_address: u64::MAX,
                    }),
                    None
                )
                .unwrap()
                .unwrap()
                .instruction
                .hex_prefix(3),
            "900001"
        );
    }

    #[test]
    fn tunnel_descends_when_the_signal_changes() {
        let config = SynthConfig {
            mode: SearchMode::Tunnel,
            range: InstructionRange::new("90".parse().unwrap(), "91".parse().unwrap()).unwrap(),
            filter: unfiltered(),
            ..SynthConfig::default()
        };
        let mut synth = Synthesizer::new(config).unwrap();
        synth.next(None, None).unwrap().unwrap();
        let feedback = |signal| Feedback {
            decode_known: true,
            decoded_length: 4,
            length: 4,
            signal,
            signal_code: 0,
            fault_address: u64::MAX,
        };
        let first = synth
            .next(Some(feedback(libc::SIGTRAP)), None)
            .unwrap()
            .unwrap()
            .instruction;
        let second = synth
            .next(Some(feedback(libc::SIGSEGV)), None)
            .unwrap()
            .unwrap()
            .instruction;

        assert_eq!(first.hex_prefix(4), "90000100");
        assert_eq!(second.hex_prefix(4), "90000101");
    }

    #[test]
    fn aarch64_random_search_mutates_only_the_encoding_word() {
        let architecture = Architecture::Aarch64;
        let mut filter = CandidateFilter::new(architecture);
        filter.allow_duplicate_prefixes = true;
        let config = SynthConfig {
            mode: SearchMode::Random,
            range: InstructionRange::new("00000000".parse().unwrap(), "ffffffff".parse().unwrap())
                .unwrap(),
            brute_depth: 4,
            seed: 0x1234,
            filter,
            evolution: EvolutionConfig::default(),
        };
        let mut synth = Synthesizer::new(config).unwrap();
        for _ in 0..1_000 {
            let instruction = synth.next(None, None).unwrap().unwrap().instruction;
            assert!(instruction.is_canonical_for(architecture));
        }
    }
}
