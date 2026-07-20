//! Core library for `opsifter`, a Rust port of sandsifter.
//!
//! The portable synthesis, filtering, decoding, protocol, and summarization
//! layers are separated from the Linux/x86-64, Linux/AArch64, and
//! macOS/AArch64 native execution backends. This keeps search algorithms
//! deterministic and host-independent.

pub mod decode;
pub mod evolution;
pub mod executor;
pub mod filter;
pub mod instruction;
pub mod record;
pub mod rng;
pub mod scan;
pub mod summary;
pub mod synth;
pub mod ui;

pub use decode::{Decode, Decoder, RaxDecoder};
pub use evolution::{EvolutionCheckpointError, EvolutionConfig, EvolutionFeedback, EvolutionStats};
pub use executor::{ExecuteError, NativeExecutor};
pub use filter::{CandidateFilter, Rejection};
pub use instruction::{Architecture, Instruction, InstructionRange, MAX_INSN_LEN};
pub use record::{Observation, Report, SearchCriteria};
pub use scan::{
    ScanConfig, ScanDirective, ScanError, ScanEvent, ScanObserver, ScanStats, run_scan,
    run_scan_observed,
};
pub use summary::{CondensedInstruction, Log, LogEntry, Summary};
pub use synth::{Feedback, SearchMode, SynthConfig, Synthesizer};
pub use ui::TerminalUi;
