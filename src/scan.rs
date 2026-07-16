use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::decode::{DecodeError, Decoder, RaxDecoder};
use crate::evolution::EvolutionCheckpointError;
use crate::executor::{ExecuteError, NativeExecutor};
use crate::instruction::{Architecture, Instruction, MAX_INSN_LEN};
use crate::record::{Report, SearchCriteria};
use crate::synth::{Feedback, SearchMode, SynthConfig, SynthesisError, Synthesizer};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScanConfig {
    pub architecture: Architecture,
    pub synthesis: SynthConfig,
    pub criteria: SearchCriteria,
    pub allow_null_access: bool,
    pub nx_supported: bool,
    pub cpu_core: Option<usize>,
    pub instruction_limit: Option<u64>,
    pub log_path: PathBuf,
    pub tick_path: Option<PathBuf>,
    pub save_path: Option<PathBuf>,
    pub evolution_load_path: Option<PathBuf>,
    pub evolution_save_path: Option<PathBuf>,
    pub tick_interval: u64,
    pub sync_log: bool,
    pub low_memory: bool,
    pub command_line: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanStats {
    pub tested: u64,
    pub rejected: u64,
    pub anomalies: u64,
    pub distinct_anomalies: u64,
    pub elapsed: Duration,
    pub last_instruction: Option<Instruction>,
    pub interrupted: bool,
}

#[derive(Clone, Debug)]
pub struct ScanEvent {
    pub report: Report,
    pub rejection: Option<crate::filter::Rejection>,
    pub artifact: bool,
    pub distinct_artifact: bool,
    pub stats: ScanStats,
    pub mode: SearchMode,
    pub evolution: Option<crate::evolution::EvolutionStats>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScanDirective {
    #[default]
    Continue,
    Stop,
    ChangeMode(SearchMode),
}

pub trait ScanObserver {
    /// Receives one candidate event and may control the active scan.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when presentation or input handling fails.
    fn on_event(&mut self, event: &ScanEvent) -> io::Result<ScanDirective>;
}

struct NoopObserver;

impl ScanObserver for NoopObserver {
    fn on_event(&mut self, _event: &ScanEvent) -> io::Result<ScanDirective> {
        Ok(ScanDirective::Continue)
    }
}

/// Runs a single-process hardware/rax differential scan.
///
/// Directed mode consumes fixed architecture-width candidates from
/// `directed_input`. Other modes do not read it. Progress ticks are written to
/// `progress`.
///
/// # Errors
///
/// Returns [`ScanError`] for invalid architecture/criteria, synthesis failure,
/// rax failure, native-executor initialization, input truncation, or output I/O
/// failure. A user interrupt is a successful, explicitly reported termination.
#[allow(clippy::too_many_lines)]
pub fn run_scan(
    config: &ScanConfig,
    directed_input: &mut dyn Read,
    progress: &mut dyn Write,
) -> Result<ScanStats, ScanError> {
    run_scan_observed(config, directed_input, progress, &mut NoopObserver)
}

/// Runs a scan while streaming every candidate to an observer.
///
/// # Errors
///
/// Returns [`ScanError`] for scan failures or observer I/O errors.
#[allow(clippy::too_many_lines)]
pub fn run_scan_observed(
    config: &ScanConfig,
    directed_input: &mut dyn Read,
    progress: &mut dyn Write,
    observer: &mut dyn ScanObserver,
) -> Result<ScanStats, ScanError> {
    if config.architecture == Architecture::X86 {
        return Err(ScanError::Configuration(
            "native 32-bit x86 scanning is not implemented".to_owned(),
        ));
    }
    if Architecture::native() != Some(config.architecture) {
        return Err(ScanError::Configuration(format!(
            "requested {} scan does not match the {} build host ISA",
            config.architecture,
            Architecture::native().map_or("unsupported", Architecture::name)
        )));
    }
    if config.criteria == SearchCriteria::default() {
        return Err(ScanError::Configuration(
            "at least one anomaly criterion is required".to_owned(),
        ));
    }
    if config.tick_interval == 0 {
        return Err(ScanError::Configuration(
            "tick interval must be nonzero".to_owned(),
        ));
    }
    if let Some(core) = config.cpu_core {
        pin_to_core(core)?;
    }

    ensure_parent(&config.log_path)?;
    if let Some(path) = &config.tick_path {
        ensure_parent(path)?;
    }
    if let Some(path) = &config.save_path {
        ensure_parent(path)?;
    }
    if let Some(path) = &config.evolution_save_path {
        ensure_parent(path)?;
    }

    let mut synthesis_config = config.synthesis.clone();
    let mut synthesizer = Synthesizer::new(synthesis_config.clone())?;
    if let Some(path) = &config.evolution_load_path {
        let checkpoint = fs::read(path).map_err(|source| ScanError::Io {
            operation: "read evolutionary checkpoint",
            path: Some(path.clone()),
            source,
        })?;
        synthesizer.restore_evolution_checkpoint(&checkpoint)?;
    }
    let mut decoder = RaxDecoder::new();
    let mut executor = NativeExecutor::new(config.allow_null_access, config.nx_supported)?;
    let log_file = File::create(&config.log_path).map_err(|source| ScanError::Io {
        operation: "create scan log",
        path: Some(config.log_path.clone()),
        source,
    })?;
    let mut log = BufWriter::with_capacity(256 * 1024, log_file);
    write_header(&mut log, config)?;
    if config.sync_log {
        log.flush().map_err(|source| ScanError::Io {
            operation: "flush scan header",
            path: Some(config.log_path.clone()),
            source,
        })?;
    }

    let _interrupt = InterruptGuard::install()?;
    STOP_REQUESTED.store(false, Ordering::Release);
    let start_time = Instant::now();
    let mut stats = ScanStats::default();
    let mut feedback = None;
    let mut seen = HashSet::<ArtifactKey>::new();

    loop {
        if STOP_REQUESTED.load(Ordering::Acquire) {
            stats.interrupted = true;
            break;
        }
        if config
            .instruction_limit
            .is_some_and(|limit| stats.tested >= limit)
        {
            break;
        }

        let directed = if synthesizer.mode() == SearchMode::Directed {
            read_directed(directed_input, config.architecture.instruction_width())?
        } else {
            None
        };
        if synthesizer.mode() == SearchMode::Directed && directed.is_none() {
            break;
        }
        let Some(candidate) = synthesizer.next(feedback, directed)? else {
            break;
        };
        stats.last_instruction = Some(candidate.instruction);
        if let Some(rejection) = candidate.rejection {
            stats.rejected = stats.rejected.saturating_add(1);
            if synthesizer.mode() == SearchMode::Driven {
                feedback = None;
            }
            let directive = observer
                .on_event(&ScanEvent {
                    report: Report {
                        decode: crate::decode::Decode::default(),
                        instruction: candidate.instruction,
                        observation: crate::record::Observation::default(),
                    },
                    rejection: Some(rejection),
                    artifact: false,
                    distinct_artifact: false,
                    stats,
                    mode: synthesizer.mode(),
                    evolution: synthesizer.evolution_stats(),
                })
                .map_err(observer_error)?;
            if apply_directive(
                directive,
                &mut synthesis_config,
                &mut synthesizer,
                &mut feedback,
            )? {
                stats.interrupted = true;
                break;
            }
            continue;
        }

        let decode = decoder.decode(config.architecture, &candidate.instruction)?;
        let observation = executor.execute(&candidate.instruction)?;
        stats.tested = stats.tested.saturating_add(1);
        feedback = Some(Feedback {
            decode_known: decode.known,
            decoded_length: decode.length,
            length: observation.length,
            signal: observation.signal,
            signal_code: observation.signal_code,
            fault_address: observation.fault_address,
        });
        let report = Report {
            decode,
            instruction: candidate.instruction,
            observation,
        };

        let artifact = config.criteria.matches(&report);
        let mut distinct_artifact = false;
        if artifact {
            stats.anomalies = stats.anomalies.saturating_add(1);
            let key = ArtifactKey::new(&report);
            let is_distinct = config.low_memory || seen.insert(key);
            if is_distinct {
                distinct_artifact = true;
                stats.distinct_anomalies = stats.distinct_anomalies.saturating_add(1);
                writeln!(log, "{}", report.log_line()).map_err(|source| ScanError::Io {
                    operation: "write scan artifact",
                    path: Some(config.log_path.clone()),
                    source,
                })?;
                if config.sync_log {
                    log.flush().map_err(|source| ScanError::Io {
                        operation: "synchronize scan artifact",
                        path: Some(config.log_path.clone()),
                        source,
                    })?;
                }
            }
        }

        let directive = observer
            .on_event(&ScanEvent {
                report,
                rejection: None,
                artifact,
                distinct_artifact,
                stats,
                mode: synthesizer.mode(),
                evolution: synthesizer.evolution_stats(),
            })
            .map_err(observer_error)?;
        if apply_directive(
            directive,
            &mut synthesis_config,
            &mut synthesizer,
            &mut feedback,
        )? {
            stats.interrupted = true;
            break;
        }

        if stats.tested % config.tick_interval == 0 {
            if let Some(path) = &config.tick_path {
                fs::write(path, candidate.instruction.hex()).map_err(|source| ScanError::Io {
                    operation: "write progress tick",
                    path: Some(path.clone()),
                    source,
                })?;
            }
            writeln!(
                progress,
                "tested={} rejected={} anomalies={} distinct={} current={}",
                stats.tested,
                stats.rejected,
                stats.anomalies,
                stats.distinct_anomalies,
                candidate.instruction.hex_prefix(
                    observation
                        .length
                        .min(config.architecture.instruction_width()),
                ),
            )
            .map_err(|source| ScanError::Io {
                operation: "write progress output",
                path: None,
                source,
            })?;
            progress.flush().map_err(|source| ScanError::Io {
                operation: "flush progress output",
                path: None,
                source,
            })?;
        }
    }

    stats.elapsed = start_time.elapsed();
    if let (Some(path), Some(instruction)) = (&config.save_path, stats.last_instruction) {
        fs::write(path, instruction.hex()).map_err(|source| ScanError::Io {
            operation: "save scan state",
            path: Some(path.clone()),
            source,
        })?;
    }
    if synthesizer.mode() == SearchMode::Driven {
        if let Some(final_feedback) = feedback {
            synthesizer.observe_evolution(final_feedback);
        }
        if let Some(path) = &config.evolution_save_path {
            let checkpoint = synthesizer.evolution_checkpoint().ok_or_else(|| {
                ScanError::Configuration(
                    "evolution checkpoint requested outside driven mode".to_owned(),
                )
            })?;
            fs::write(path, checkpoint).map_err(|source| ScanError::Io {
                operation: "write evolutionary checkpoint",
                path: Some(path.clone()),
                source,
            })?;
        }
    }
    writeln!(
        log,
        "# final: tested={} rejected={} anomalies={} distinct={} elapsed_ms={} interrupted={}",
        stats.tested,
        stats.rejected,
        stats.anomalies,
        stats.distinct_anomalies,
        stats.elapsed.as_millis(),
        stats.interrupted,
    )
    .map_err(|source| ScanError::Io {
        operation: "write scan footer",
        path: Some(config.log_path.clone()),
        source,
    })?;
    log.flush().map_err(|source| ScanError::Io {
        operation: "flush scan log",
        path: Some(config.log_path.clone()),
        source,
    })?;
    Ok(stats)
}

fn apply_directive(
    directive: ScanDirective,
    synthesis_config: &mut SynthConfig,
    synthesizer: &mut Synthesizer,
    feedback: &mut Option<Feedback>,
) -> Result<bool, ScanError> {
    match directive {
        ScanDirective::Continue => Ok(false),
        ScanDirective::Stop => Ok(true),
        ScanDirective::ChangeMode(mode) => {
            synthesis_config.mode = mode;
            *synthesizer = Synthesizer::new(synthesis_config.clone())?;
            *feedback = None;
            Ok(false)
        }
    }
}

fn observer_error(source: io::Error) -> ScanError {
    ScanError::Io {
        operation: "update scan observer",
        path: None,
        source,
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ArtifactKey {
    bytes: [u8; MAX_INSN_LEN],
    length: u8,
}

impl ArtifactKey {
    fn new(report: &Report) -> Self {
        let length = report.observation.length.min(MAX_INSN_LEN);
        let mut bytes = *report.instruction.bytes();
        bytes[length..].fill(0);
        Self {
            bytes,
            length: u8::try_from(report.observation.length).unwrap_or(u8::MAX),
        }
    }
}

fn read_directed(input: &mut dyn Read, width: usize) -> Result<Option<Instruction>, ScanError> {
    let mut bytes = [0_u8; MAX_INSN_LEN];
    let mut offset = 0;
    while offset < width {
        match input.read(&mut bytes[offset..width]) {
            Ok(0) if offset == 0 => return Ok(None),
            Ok(0) => {
                return Err(ScanError::Configuration(format!(
                    "directed input ended after {offset} of {width} candidate bytes"
                )));
            }
            Ok(read) => offset += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(source) => {
                return Err(ScanError::Io {
                    operation: "read directed candidate",
                    path: None,
                    source,
                });
            }
        }
    }
    Ok(Some(Instruction::from_array(bytes)))
}

fn write_header(output: &mut dyn Write, config: &ScanConfig) -> Result<(), ScanError> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    writeln!(output, "#")?;
    writeln!(output, "# command: {}", config.command_line)?;
    writeln!(output, "# arch: {}", config.architecture.name())?;
    writeln!(output, "# seed: {}", config.synthesis.seed)?;
    writeln!(output, "# unix_time_s: {unix_seconds}")?;
    writeln!(output, "# rax_path=vendor/rax")?;
    for field in include_str!("../vendor/rax.revision").lines() {
        writeln!(output, "# rax_{field}")?;
    }
    if let Ok(cpu_info) = fs::read_to_string("/proc/cpuinfo") {
        writeln!(output, "# cpu:")?;
        for line in cpu_info.lines().take(8) {
            writeln!(output, "# {line}")?;
        }
    }
    writeln!(
        output,
        "# instruction valid length signal signal_code (full_raw)"
    )?;
    Ok(())
}

fn ensure_parent(path: &Path) -> Result<(), ScanError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| ScanError::Io {
            operation: "create output directory",
            path: Some(parent.to_owned()),
            source,
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn pin_to_core(core: usize) -> Result<(), ScanError> {
    if core >= libc::CPU_SETSIZE as usize {
        return Err(ScanError::Configuration(format!(
            "CPU core {core} exceeds CPU_SETSIZE {}",
            libc::CPU_SETSIZE
        )));
    }
    let mut set = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    unsafe {
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core, &mut set);
    }
    if unsafe { libc::sched_setaffinity(0, std::mem::size_of_val(&set), &raw const set) } != 0 {
        return Err(ScanError::Io {
            operation: "set CPU affinity",
            path: None,
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn pin_to_core(core: usize) -> Result<(), ScanError> {
    Err(ScanError::Configuration(format!(
        "CPU affinity for core {core} requires Linux"
    )))
}

struct InterruptGuard {
    previous: libc::sigaction,
}

impl InterruptGuard {
    fn install() -> Result<Self, ScanError> {
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = interrupt_handler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_ONSTACK;
        unsafe {
            libc::sigemptyset(&raw mut action.sa_mask);
        }
        let mut previous = unsafe { std::mem::zeroed::<libc::sigaction>() };
        if unsafe { libc::sigaction(libc::SIGINT, &raw const action, &raw mut previous) } != 0 {
            return Err(ScanError::Io {
                operation: "install SIGINT handler",
                path: None,
                source: io::Error::last_os_error(),
            });
        }
        Ok(Self { previous })
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGINT, &raw const self.previous, std::ptr::null_mut());
        }
    }
}

extern "C" fn interrupt_handler(_signal: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

#[derive(Debug)]
pub enum ScanError {
    Configuration(String),
    Synthesis(SynthesisError),
    Decode(DecodeError),
    Execute(ExecuteError),
    EvolutionCheckpoint(EvolutionCheckpointError),
    Io {
        operation: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
}

impl fmt::Display for ScanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(message) => formatter.write_str(message),
            Self::Synthesis(error) => write!(formatter, "synthesis failed: {error}"),
            Self::Decode(error) => write!(formatter, "rax decode failed: {error}"),
            Self::Execute(error) => write!(formatter, "native execution failed: {error}"),
            Self::EvolutionCheckpoint(error) => {
                write!(formatter, "evolution checkpoint failed: {error}")
            }
            Self::Io {
                operation,
                path,
                source,
            } => {
                if let Some(path) = path {
                    write!(
                        formatter,
                        "{operation} for {} failed: {source}",
                        path.display()
                    )
                } else {
                    write!(formatter, "{operation} failed: {source}")
                }
            }
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Synthesis(error) => Some(error),
            Self::Decode(error) => Some(error),
            Self::Execute(error) => Some(error),
            Self::EvolutionCheckpoint(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::Configuration(_) => None,
        }
    }
}

impl From<SynthesisError> for ScanError {
    fn from(error: SynthesisError) -> Self {
        Self::Synthesis(error)
    }
}

impl From<DecodeError> for ScanError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<ExecuteError> for ScanError {
    fn from(error: ExecuteError) -> Self {
        Self::Execute(error)
    }
}

impl From<EvolutionCheckpointError> for ScanError {
    fn from(error: EvolutionCheckpointError) -> Self {
        Self::EvolutionCheckpoint(error)
    }
}

impl From<io::Error> for ScanError {
    fn from(source: io::Error) -> Self {
        Self::Io {
            operation: "write scan metadata",
            path: None,
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::decode::Decode;
    use crate::record::Observation;

    #[test]
    fn directed_reader_requires_exact_records() {
        assert!(
            read_directed(&mut Cursor::new([]), MAX_INSN_LEN)
                .unwrap()
                .is_none()
        );
        let error = read_directed(&mut Cursor::new([0x90]), MAX_INSN_LEN).unwrap_err();
        assert!(error.to_string().contains("1 of 15"));

        let aarch64 = read_directed(
            &mut Cursor::new([0x1f, 0x20, 0x03, 0xd5]),
            Architecture::Aarch64.instruction_width(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(aarch64.hex_for(Architecture::Aarch64), "1f2003d5");
    }

    #[test]
    fn artifact_key_includes_observed_length() {
        let instruction = "90".parse().unwrap();
        let report = |length| Report {
            decode: Decode::default(),
            instruction,
            observation: Observation {
                length,
                ..Observation::default()
            },
        };
        assert_ne!(ArtifactKey::new(&report(1)), ArtifactKey::new(&report(2)));
    }

    #[test]
    fn artifact_key_ignores_unexecuted_suffix_bytes() {
        let report = |instruction: &str| Report {
            decode: Decode::default(),
            instruction: instruction.parse().unwrap(),
            observation: Observation {
                length: 1,
                ..Observation::default()
            },
        };
        assert_eq!(
            ArtifactKey::new(&report("901122")),
            ArtifactKey::new(&report("90aabb"))
        );
    }
}
