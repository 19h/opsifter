use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use opsifter::{
    Architecture, CandidateFilter, Decoder, EvolutionConfig, Feedback, Instruction,
    InstructionRange, Log, MAX_INSN_LEN, NativeExecutor, RaxDecoder, Report, ScanConfig,
    SearchCriteria, SearchMode, Summary, SynthConfig, Synthesizer, TerminalUi, run_scan,
    run_scan_observed,
};

const MAX_PARALLEL_JOBS: usize = 256;
#[cfg(any(target_os = "linux", target_os = "macos"))]
static PARALLEL_INTERRUPT: AtomicBool = AtomicBool::new(false);

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(std::io::stderr().lock(), "opsifter: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<std::ffi::OsString>) -> Result<(), String> {
    let mut args = Args::new(args)?;
    let Some(command) = args.next() else {
        print_help();
        return Ok(());
    };
    match command.as_str() {
        "help" | "-h" | "--help" => {
            print_help();
            Ok(())
        }
        "decode" => decode_command(args),
        "generate" => generate_command(args),
        "inject" => inject_command(args),
        "scan" | "sift" => scan_command(args),
        "summarize" | "summary" => summarize_command(args),
        unknown => Err(format!("unknown command {unknown:?}; run `opsifter help`")),
    }
}

fn inject_command(mut args: Args) -> Result<(), String> {
    let mut architecture = default_architecture();
    let mut instruction = None;
    let mut allow_null_access = false;
    let mut nx_supported = true;
    let mut raw_output = false;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--arch" | "--bits" => architecture = parse_architecture(&args.value(&argument)?)?,
            "--allow-null" | "-0" => allow_null_access = true,
            "--no-nx" | "-N" => nx_supported = false,
            "--raw" | "-R" => raw_output = true,
            "-h" | "--help" => {
                println!(
                    "usage: opsifter inject [--arch x86_64|aarch64] [--allow-null] [--no-nx] [--raw] HEX"
                );
                return Ok(());
            }
            option if option.starts_with('-') => {
                return Err(format!("unknown inject option {option:?}"));
            }
            value if instruction.is_none() => {
                instruction = Some(value.parse::<Instruction>().map_err(|e| e.to_string())?);
            }
            extra => return Err(format!("unexpected inject argument {extra:?}")),
        }
    }
    if architecture == Architecture::X86 {
        return Err("native 32-bit x86 injection is not implemented".to_owned());
    }
    if Architecture::native() != Some(architecture) {
        return Err(format!(
            "requested {architecture} instruction does not match this build's host ISA"
        ));
    }
    let instruction = instruction.ok_or("inject requires an instruction byte string")?;
    validate_instruction(architecture, instruction)?;

    let mut filter = CandidateFilter::new(architecture);
    filter.maximum_prefixes = MAX_INSN_LEN;
    filter.allow_duplicate_prefixes = true;
    if let Some(rejection) = filter.evaluate(&instruction) {
        return Err(format!(
            "instruction rejected by the safety filter: {rejection}"
        ));
    }

    let decode = RaxDecoder::new()
        .decode(architecture, &instruction)
        .map_err(|error| error.to_string())?;
    let observation = NativeExecutor::new(allow_null_access, nx_supported)
        .map_err(|error| error.to_string())?
        .execute(&instruction)
        .map_err(|error| error.to_string())?;
    let report = Report {
        decode,
        instruction,
        observation,
    };
    if raw_output {
        std::io::stdout()
            .lock()
            .write_all(&report.to_legacy_wire())
            .map_err(|error| format!("failed writing raw report: {error}"))?;
    } else {
        println!(
            "{} rax_known={} rax_length={} observed_length={} signal={} signal_code={} fault_address={:#x}",
            instruction.hex_for(architecture),
            decode.known,
            decode.length,
            observation.length,
            observation.signal,
            observation.signal_code,
            observation.fault_address,
        );
    }
    Ok(())
}

fn decode_command(mut args: Args) -> Result<(), String> {
    let mut architecture = default_architecture();
    let mut instruction = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--arch" | "--bits" => architecture = parse_architecture(&args.value(&argument)?)?,
            "-h" | "--help" => {
                println!("usage: opsifter decode [--arch x86_64|aarch64] HEX");
                return Ok(());
            }
            option if option.starts_with('-') => {
                return Err(format!("unknown decode option {option:?}"));
            }
            value if instruction.is_none() => {
                instruction = Some(value.parse::<Instruction>().map_err(|e| e.to_string())?);
            }
            extra => return Err(format!("unexpected decode argument {extra:?}")),
        }
    }
    let instruction = instruction.ok_or("decode requires an instruction byte string")?;
    validate_instruction(architecture, instruction)?;
    let decoded = RaxDecoder::new()
        .decode(architecture, &instruction)
        .map_err(|error| error.to_string())?;
    println!(
        "{} known={} length={}",
        instruction.hex_for(architecture),
        decoded.known,
        decoded.length
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn generate_command(mut args: Args) -> Result<(), String> {
    let mut architecture = default_architecture();
    let mut mode = SearchMode::Tunnel;
    let mut start = None;
    let mut end = None;
    let mut count = 16_usize;
    let mut seed = 0_u64;
    let mut brute_depth = 4_usize;
    let mut maximum_prefixes = 0_usize;
    let mut allow_duplicate_prefixes = false;
    let mut user_blacklist = Vec::new();

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--arch" | "--bits" => architecture = parse_architecture(&args.value(&argument)?)?,
            "--mode" => mode = parse_mode(&args.value("--mode")?)?,
            "--start" | "-i" => {
                start = Some(
                    args.value(&argument)?
                        .parse::<Instruction>()
                        .map_err(|error| error.to_string())?,
                );
            }
            "--end" | "-e" => {
                end = Some(
                    args.value(&argument)?
                        .parse::<Instruction>()
                        .map_err(|error| error.to_string())?,
                );
            }
            "--count" | "-n" => count = parse_usize(&args.value(&argument)?, "count")?,
            "--seed" | "-s" => seed = parse_u64(&args.value(&argument)?, "seed")?,
            "--brute-depth" | "-B" => {
                brute_depth = parse_usize(&args.value(&argument)?, "brute depth")?;
            }
            "--max-prefix" | "-P" => {
                maximum_prefixes = parse_usize(&args.value(&argument)?, "maximum prefix count")?;
            }
            "--allow-duplicate-prefixes" | "-D" => allow_duplicate_prefixes = true,
            "--blacklist" | "-X" => {
                let opcode = args
                    .value(&argument)?
                    .parse::<Instruction>()
                    .map_err(|error| error.to_string())?;
                let length = opcode.specified_len();
                user_blacklist.push(opcode.bytes()[..length].to_vec());
            }
            "-h" | "--help" => {
                print_generate_help();
                return Ok(());
            }
            unknown => return Err(format!("unknown generate option {unknown:?}")),
        }
    }

    let mut filter = CandidateFilter::new(architecture);
    filter.maximum_prefixes = maximum_prefixes;
    filter.allow_duplicate_prefixes = allow_duplicate_prefixes;
    for opcode in user_blacklist {
        filter.blacklist_opcode(opcode).map_err(ToOwned::to_owned)?;
    }
    let defaults = InstructionRange::for_architecture(architecture);
    let range = InstructionRange::new(start.unwrap_or(defaults.start), end.unwrap_or(defaults.end))
        .map_err(|error| error.to_string())?;
    let mut synthesizer = Synthesizer::new(SynthConfig {
        mode,
        range,
        brute_depth,
        seed,
        filter,
        evolution: EvolutionConfig::default(),
    })
    .map_err(|error| error.to_string())?;
    let mut decoder = RaxDecoder::new();
    let mut feedback = None;

    for _ in 0..count {
        let Some(candidate) = synthesizer
            .next(feedback, None)
            .map_err(|error| error.to_string())?
        else {
            break;
        };
        if let Some(rejection) = candidate.rejection {
            println!(
                "{} rejected={rejection}",
                candidate.instruction.hex_for(architecture)
            );
            if synthesizer.mode() == SearchMode::Driven {
                feedback = None;
            }
            continue;
        }
        let classification = decoder
            .decode(architecture, &candidate.instruction)
            .map_err(|error| error.to_string())?;
        println!(
            "{} known={} length={}",
            candidate.instruction.hex_for(architecture),
            classification.known,
            classification.length
        );
        // Preview mode has no hardware observation. Rax length is the only
        // available structural feedback; an unknown encoding uses one byte so
        // tunneling continues at the current level.
        feedback = Some(Feedback {
            decode_known: classification.known,
            decoded_length: classification.length,
            length: classification.length.max(1),
            signal: 0,
            signal_code: 0,
            fault_address: u64::MAX,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn scan_command(mut args: Args) -> Result<(), String> {
    let mut architecture = default_architecture();
    let mut mode = SearchMode::Tunnel;
    let mut start = None;
    let mut end = None;
    let mut seed = default_seed();
    let mut brute_depth = 4_usize;
    let mut maximum_prefixes = 0_usize;
    let mut allow_duplicate_prefixes = false;
    let mut user_blacklist = Vec::new();
    let mut criteria = SearchCriteria::default();
    let mut allow_null_access = false;
    let mut nx_supported = true;
    let mut cpu_core = None;
    let mut instruction_limit = None;
    let mut log_path = PathBuf::from("data/log");
    let mut tick_path = None;
    let mut save_path = None;
    let mut resume_path = None;
    let mut tick_interval = 256_u64;
    let mut sync_log = false;
    let mut low_memory = false;
    let mut evolution = EvolutionConfig::default();
    let mut corpus_path = None;
    let mut evolution_load_path = None;
    let mut evolution_save_path = None;
    let mut ui = None;
    let mut jobs = 1_usize;
    let mut range_bytes = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--arch" | "--bits" => architecture = parse_architecture(&args.value(&argument)?)?,
            "--mode" => mode = parse_mode(&args.value("--mode")?)?,
            "-b" => mode = SearchMode::Brute,
            "-r" => mode = SearchMode::Random,
            "-t" => mode = SearchMode::Tunnel,
            "-d" => mode = SearchMode::Driven,
            "--directed" => mode = SearchMode::Directed,
            "--start" | "-i" => {
                start = Some(
                    args.value(&argument)?
                        .parse::<Instruction>()
                        .map_err(|error| error.to_string())?,
                );
            }
            "--end" | "-e" => {
                end = Some(
                    args.value(&argument)?
                        .parse::<Instruction>()
                        .map_err(|error| error.to_string())?,
                );
            }
            "--seed" | "-s" => seed = parse_u64(&args.value(&argument)?, "seed")?,
            "--brute-depth" | "-B" => {
                brute_depth = parse_usize(&args.value(&argument)?, "brute depth")?;
            }
            "--max-prefix" | "-P" => {
                maximum_prefixes = parse_usize(&args.value(&argument)?, "maximum prefix count")?;
            }
            "--allow-duplicate-prefixes" | "-D" => allow_duplicate_prefixes = true,
            "--blacklist" | "-X" => {
                let opcode = args
                    .value(&argument)?
                    .parse::<Instruction>()
                    .map_err(|error| error.to_string())?;
                user_blacklist.push(opcode.bytes()[..opcode.specified_len()].to_vec());
            }
            "--unk" => criteria.unknown = true,
            "--len" => criteria.length = true,
            "--dis" => criteria.disassembly = true,
            "--ill" => criteria.invalid = true,
            "--allow-null" | "-0" => allow_null_access = true,
            "--no-nx" | "-N" => nx_supported = false,
            "--core" | "-c" => {
                cpu_core = Some(parse_usize(&args.value(&argument)?, "CPU core")?);
            }
            "--limit" | "-n" => {
                instruction_limit = Some(parse_u64(&args.value(&argument)?, "instruction limit")?);
            }
            "--output" | "--log" | "-o" => log_path = PathBuf::from(args.value(&argument)?),
            "--tick" => tick_path = Some(PathBuf::from("data/tick")),
            "--tick-path" => tick_path = Some(PathBuf::from(args.value("--tick-path")?)),
            "--tick-interval" => {
                tick_interval = parse_u64(&args.value("--tick-interval")?, "tick interval")?;
            }
            "--save" => save_path = Some(PathBuf::from("data/last")),
            "--save-path" => save_path = Some(PathBuf::from(args.value("--save-path")?)),
            "--resume" => resume_path = Some(PathBuf::from("data/last")),
            "--resume-path" => resume_path = Some(PathBuf::from(args.value("--resume-path")?)),
            "--sync" => sync_log = true,
            "--low-mem" => low_memory = true,
            "--population" => {
                evolution.population_size =
                    parse_usize(&args.value("--population")?, "population size")?;
            }
            "--elites" => {
                evolution.elite_count = parse_usize(&args.value("--elites")?, "elite count")?;
            }
            "--tournament" => {
                evolution.tournament_size =
                    parse_usize(&args.value("--tournament")?, "tournament size")?;
            }
            "--crossover-per-mille" => {
                evolution.crossover_per_mille =
                    parse_u16(&args.value("--crossover-per-mille")?, "crossover rate")?;
            }
            "--mutations" => {
                evolution.maximum_mutations =
                    parse_usize(&args.value("--mutations")?, "maximum mutations")?;
            }
            "--duplicate-window" => {
                evolution.duplicate_window =
                    parse_usize(&args.value("--duplicate-window")?, "duplicate window")?;
            }
            "--corpus" => corpus_path = Some(PathBuf::from(args.value("--corpus")?)),
            "--evolution-load" => {
                evolution_load_path = Some(PathBuf::from(args.value("--evolution-load")?));
            }
            "--evolution-save" => {
                evolution_save_path = Some(PathBuf::from(args.value("--evolution-save")?));
            }
            "--ui" => ui = Some(true),
            "--no-ui" => ui = Some(false),
            "--jobs" | "-j" => {
                jobs = parse_usize(&args.value(&argument)?, "job count")?;
            }
            "--range-bytes" | "-l" => {
                range_bytes = Some(parse_usize(&args.value(&argument)?, "range byte count")?);
            }
            "-h" | "--help" => {
                print_scan_help();
                return Ok(());
            }
            unknown => return Err(format!("unknown scan option {unknown:?}")),
        }
    }

    if criteria == SearchCriteria::default() {
        return Err("scan requires at least one of --unk, --len, --dis, or --ill".to_owned());
    }
    if start.is_some() && resume_path.is_some() {
        return Err("--resume is incompatible with --start/-i".to_owned());
    }
    if let Some(path) = resume_path {
        let value = fs::read_to_string(&path)
            .map_err(|error| format!("failed reading resume state {}: {error}", path.display()))?;
        start = Some(
            value
                .trim()
                .parse::<Instruction>()
                .map_err(|error| format!("invalid resume state {}: {error}", path.display()))?,
        );
    }
    if let Some(path) = corpus_path {
        evolution.corpus = read_corpus(&path, architecture)?;
    }

    let defaults = InstructionRange::for_architecture(architecture);
    let mut range =
        InstructionRange::new(start.unwrap_or(defaults.start), end.unwrap_or(defaults.end))
            .map_err(|error| error.to_string())?;
    if let Some(depth) = range_bytes {
        if depth > architecture.instruction_width() {
            return Err(format!(
                "range byte count must be in 0..={}, got {depth}",
                architecture.instruction_width()
            ));
        }
        range.start = range.start.with_specified_len(depth);
    }
    if jobs == 0 || jobs > MAX_PARALLEL_JOBS {
        return Err(format!(
            "job count must be in 1..={MAX_PARALLEL_JOBS}, got {jobs}"
        ));
    }
    let mut filter = CandidateFilter::new(architecture);
    filter.maximum_prefixes = maximum_prefixes;
    filter.allow_duplicate_prefixes = allow_duplicate_prefixes;
    for opcode in user_blacklist {
        filter.blacklist_opcode(opcode).map_err(ToOwned::to_owned)?;
    }
    let config = ScanConfig {
        architecture,
        synthesis: SynthConfig {
            mode,
            range,
            brute_depth,
            seed,
            filter,
            evolution,
        },
        criteria,
        allow_null_access,
        nx_supported,
        cpu_core,
        instruction_limit,
        log_path,
        tick_path,
        save_path,
        evolution_load_path,
        evolution_save_path,
        tick_interval,
        sync_log,
        low_memory,
        command_line: env::args().collect::<Vec<_>>().join(" "),
    };

    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stderr = std::io::stderr();
    let mut progress = stderr.lock();
    let interactive = ui.unwrap_or_else(TerminalUi::is_available);
    if interactive && mode == SearchMode::Directed {
        return Err("interactive UI cannot share stdin with directed binary input".to_owned());
    }
    if interactive && jobs > 1 {
        return Err("interactive UI requires --jobs 1".to_owned());
    }
    if mode == SearchMode::Directed && jobs > 1 {
        return Err("directed binary input requires --jobs 1".to_owned());
    }
    let stats = if jobs > 1 {
        run_parallel_scan(&config, jobs, &mut progress)?
    } else if interactive {
        let mut ui = TerminalUi::new(architecture)
            .map_err(|error| format!("failed initializing interactive UI: {error}"))?;
        let mut sink = std::io::sink();
        run_scan_observed(&config, &mut input, &mut sink, &mut ui)
            .map_err(|error| error.to_string())?
    } else {
        run_scan(&config, &mut input, &mut progress).map_err(|error| error.to_string())?
    };
    writeln!(
        progress,
        "complete tested={} rejected={} anomalies={} distinct={} elapsed_ms={} interrupted={}",
        stats.tested,
        stats.rejected,
        stats.anomalies,
        stats.distinct_anomalies,
        stats.elapsed.as_millis(),
        stats.interrupted,
    )
    .map_err(|error| format!("failed writing scan summary: {error}"))?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::too_many_lines)]
fn run_parallel_scan(
    config: &ScanConfig,
    requested_jobs: usize,
    progress: &mut dyn Write,
) -> Result<opsifter::ScanStats, String> {
    let architecture = config.architecture;
    let width = config.synthesis.range.width_for(architecture);
    let active_jobs =
        usize::try_from(width).map_or(requested_jobs, |width| width.min(requested_jobs));
    let started = Instant::now();
    PARALLEL_INTERRUPT.store(false, Ordering::Release);
    let _interrupt = ParallelInterruptGuard::install()?;
    let parent_pid = unsafe { libc::getpid() };
    let mut children = Vec::with_capacity(active_jobs);
    let mut part_paths = Vec::with_capacity(active_jobs);

    for index in 0..active_jobs {
        let mut child = config.clone();
        child.synthesis.range =
            partition_range(config.synthesis.range, architecture, index, active_jobs);
        child.synthesis.seed ^= u64::try_from(index)
            .unwrap_or(u64::MAX)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        child.instruction_limit = config.instruction_limit.map(|limit| {
            let jobs = u64::try_from(active_jobs).unwrap_or(u64::MAX);
            let index = u64::try_from(index).unwrap_or(u64::MAX);
            limit / jobs + u64::from(index < limit % jobs)
        });
        let part_path = temporary_job_path(&config.log_path, parent_pid, index);
        child.log_path.clone_from(&part_path);
        child.tick_path = config
            .tick_path
            .as_deref()
            .map(|path| indexed_path(path, index));
        child.save_path = config
            .save_path
            .as_deref()
            .map(|path| indexed_path(path, index));
        child.evolution_load_path = config
            .evolution_load_path
            .as_deref()
            .map(|path| indexed_path(path, index));
        child.evolution_save_path = config
            .evolution_save_path
            .as_deref()
            .map(|path| indexed_path(path, index));
        child.command_line = format!(
            "{} [parallel job {}/{}]",
            config.command_line,
            index + 1,
            active_jobs
        );

        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let mut input = std::io::empty();
            let stderr = std::io::stderr();
            let mut child_progress = stderr.lock();
            let status = match run_scan(&child, &mut input, &mut child_progress) {
                Ok(_) => 0,
                Err(error) => {
                    let _ = writeln!(
                        child_progress,
                        "opsifter parallel job {} failed: {error}",
                        index + 1
                    );
                    2
                }
            };
            let _ = child_progress.flush();
            unsafe { libc::_exit(status) };
        }
        if pid < 0 {
            terminate_children(&children);
            return Err(format!(
                "failed to fork parallel job {}: {}",
                index + 1,
                std::io::Error::last_os_error()
            ));
        }
        children.push(pid);
        part_paths.push(part_path);
    }

    let mut failed = None;
    let mut interrupt_forwarded = false;
    for (index, pid) in children.iter().copied().enumerate() {
        let mut status = 0;
        loop {
            // A group-directed SIGINT can interrupt Darwin's wait for a
            // ptraced grandchild after that stop has become pending. A second,
            // process-directed delivery makes waitpid report the stop. Keep
            // Linux's established group-only behavior unchanged.
            if cfg!(target_os = "macos")
                && PARALLEL_INTERRUPT.load(Ordering::Acquire)
                && !interrupt_forwarded
            {
                for &child_pid in &children {
                    unsafe {
                        libc::kill(child_pid, libc::SIGINT);
                    }
                }
                interrupt_forwarded = true;
            }
            let result = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if result == pid {
                break;
            }
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            failed.get_or_insert_with(|| {
                format!(
                    "failed waiting for parallel job {}: {}",
                    index + 1,
                    std::io::Error::last_os_error()
                )
            });
            break;
        }
        if failed.is_none() && (!libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0) {
            failed = Some(format!(
                "parallel job {} terminated with status {status:#x}",
                index + 1
            ));
        }
    }
    if let Some(error) = failed {
        return Err(error);
    }

    let mut aggregate = opsifter::ScanStats {
        elapsed: started.elapsed(),
        interrupted: PARALLEL_INTERRUPT.load(Ordering::Acquire),
        ..opsifter::ScanStats::default()
    };
    let mut parts = Vec::with_capacity(part_paths.len());
    for path in &part_paths {
        let (contents, stats) = read_job_log(path)?;
        aggregate.tested = aggregate.tested.saturating_add(stats.tested);
        aggregate.rejected = aggregate.rejected.saturating_add(stats.rejected);
        aggregate.anomalies = aggregate.anomalies.saturating_add(stats.anomalies);
        aggregate.distinct_anomalies = aggregate
            .distinct_anomalies
            .saturating_add(stats.distinct_anomalies);
        aggregate.interrupted |= stats.interrupted;
        parts.push(contents);
    }
    merge_job_logs(&config.log_path, &parts, aggregate)?;
    for path in part_paths {
        fs::remove_file(&path)
            .map_err(|error| format!("failed removing {}: {error}", path.display()))?;
    }
    writeln!(
        progress,
        "parallel jobs={} tested={} rejected={} anomalies={} distinct={}",
        active_jobs,
        aggregate.tested,
        aggregate.rejected,
        aggregate.anomalies,
        aggregate.distinct_anomalies
    )
    .map_err(|error| format!("failed writing parallel progress: {error}"))?;
    Ok(aggregate)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_parallel_scan(
    _config: &ScanConfig,
    _requested_jobs: usize,
    _progress: &mut dyn Write,
) -> Result<opsifter::ScanStats, String> {
    Err("parallel native scans require Linux or macOS".to_owned())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn partition_range(
    range: InstructionRange,
    architecture: Architecture,
    index: usize,
    jobs: usize,
) -> InstructionRange {
    let width = architecture.instruction_width();
    let total = range.width_for(architecture);
    let jobs = jobs as u128;
    let index = index as u128;
    let quotient = total / jobs;
    let remainder = total % jobs;
    let offset = quotient * index + index.min(remainder);
    let part_width = quotient + u128::from(index < remainder);
    let start_value = range.start.prefix_value(width) + offset;
    let depth = range.start.specified_len();
    InstructionRange {
        start: Instruction::from_prefix_value(start_value, width).with_specified_len(depth),
        end: Instruction::from_prefix_value(start_value + part_width, width),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn indexed_path(path: &Path, index: usize) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(format!(".job-{index}"));
    PathBuf::from(value)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn temporary_job_path(path: &Path, parent_pid: libc::pid_t, index: usize) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(format!(".part-{parent_pid}-{index}"));
    PathBuf::from(value)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn terminate_children(children: &[libc::pid_t]) {
    for &pid in children {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    for &pid in children {
        unsafe {
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_job_log(path: &Path) -> Result<(String, opsifter::ScanStats), String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| format!("failed reading {}: {error}", path.display()))?;
    let footer = contents
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("# final: "))
        .ok_or_else(|| format!("parallel job log {} has no final footer", path.display()))?;
    let mut stats = opsifter::ScanStats::default();
    let mut fields = 0_u8;
    for field in footer.split_whitespace() {
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        match name {
            "tested" => {
                stats.tested = parse_u64(value, "job tested count")?;
                fields |= 1;
            }
            "rejected" => {
                stats.rejected = parse_u64(value, "job rejected count")?;
                fields |= 2;
            }
            "anomalies" => {
                stats.anomalies = parse_u64(value, "job anomaly count")?;
                fields |= 4;
            }
            "distinct" => {
                stats.distinct_anomalies = parse_u64(value, "job distinct count")?;
                fields |= 8;
            }
            "elapsed_ms" => {
                stats.elapsed = Duration::from_millis(parse_u64(value, "job elapsed time")?);
                fields |= 16;
            }
            "interrupted" => {
                stats.interrupted = value
                    .parse::<bool>()
                    .map_err(|error| format!("invalid job interrupt field {value:?}: {error}"))?;
                fields |= 32;
            }
            _ => {}
        }
    }
    if fields != 0x3f {
        return Err(format!(
            "parallel job log {} has an incomplete final footer",
            path.display()
        ));
    }
    Ok((contents, stats))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn merge_job_logs(
    destination: &Path,
    parts: &[String],
    stats: opsifter::ScanStats,
) -> Result<(), String> {
    let mut output = File::create(destination)
        .map_err(|error| format!("failed creating {}: {error}", destination.display()))?;
    for (index, part) in parts.iter().enumerate() {
        for line in part.lines() {
            if line.starts_with("# final:") {
                continue;
            }
            if line.starts_with('#') && index != 0 {
                continue;
            }
            if !line.is_empty() {
                writeln!(output, "{line}").map_err(|error| {
                    format!(
                        "failed merging parallel log {}: {error}",
                        destination.display()
                    )
                })?;
            }
        }
    }
    writeln!(
        output,
        "# final: tested={} rejected={} anomalies={} distinct={} elapsed_ms={} interrupted={}",
        stats.tested,
        stats.rejected,
        stats.anomalies,
        stats.distinct_anomalies,
        stats.elapsed.as_millis(),
        stats.interrupted
    )
    .map_err(|error| format!("failed finalizing {}: {error}", destination.display()))?;
    output
        .flush()
        .map_err(|error| format!("failed flushing {}: {error}", destination.display()))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ParallelInterruptGuard {
    previous: libc::sigaction,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ParallelInterruptGuard {
    fn install() -> Result<Self, String> {
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = parallel_interrupt_handler as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_ONSTACK;
        unsafe {
            libc::sigemptyset(&raw mut action.sa_mask);
        }
        let mut previous = unsafe { std::mem::zeroed::<libc::sigaction>() };
        if unsafe { libc::sigaction(libc::SIGINT, &raw const action, &raw mut previous) } != 0 {
            return Err(format!(
                "failed installing parallel interrupt handler: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { previous })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for ParallelInterruptGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGINT, &raw const self.previous, std::ptr::null_mut());
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
extern "C" fn parallel_interrupt_handler(_signal: libc::c_int) {
    PARALLEL_INTERRUPT.store(true, Ordering::Release);
}

fn read_corpus(path: &Path, architecture: Architecture) -> Result<Vec<Instruction>, String> {
    let file = File::open(path)
        .map_err(|error| format!("failed opening corpus {}: {error}", path.display()))?;
    let mut corpus = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| {
            format!(
                "failed reading corpus {} line {}: {error}",
                path.display(),
                index + 1
            )
        })?;
        let value = line.split('#').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }
        let instruction = value.parse::<Instruction>().map_err(|error| {
            format!(
                "invalid corpus instruction at {}:{}: {error}",
                path.display(),
                index + 1
            )
        })?;
        validate_instruction(architecture, instruction)?;
        corpus.push(instruction);
    }
    Ok(corpus)
}

fn summarize_command(mut args: Args) -> Result<(), String> {
    let mut input = None;
    let mut group_depth = 1_usize;
    let mut examples = 3_usize;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--group-depth" => {
                group_depth = parse_usize(&args.value("--group-depth")?, "group depth")?;
                if group_depth == 0 {
                    return Err("group depth must be at least one".to_owned());
                }
            }
            "--examples" => {
                examples = parse_usize(&args.value("--examples")?, "example count")?;
            }
            "-h" | "--help" => {
                println!("usage: opsifter summarize LOG [--group-depth N] [--examples N]");
                return Ok(());
            }
            option if option.starts_with('-') => {
                return Err(format!("unknown summarize option {option:?}"));
            }
            path if input.is_none() => input = Some(PathBuf::from(path)),
            extra => return Err(format!("unexpected summarize argument {extra:?}")),
        }
    }
    let path = input.ok_or("summarize requires a log path")?;
    let file =
        File::open(&path).map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    let log = Log::parse(BufReader::new(file)).map_err(|error| error.to_string())?;
    print!("{}", Summary::from_log(&log).render(group_depth, examples));
    Ok(())
}

fn parse_architecture(value: &str) -> Result<Architecture, String> {
    match value.to_ascii_lowercase().as_str() {
        "32" | "x86" => Ok(Architecture::X86),
        "64" | "x86_64" | "x86-64" => Ok(Architecture::X86_64),
        "aarch64" | "arm64" | "armv8" => Ok(Architecture::Aarch64),
        _ => Err(format!(
            "unsupported architecture {value:?}; expected x86, x86_64, or aarch64"
        )),
    }
}

fn parse_mode(value: &str) -> Result<SearchMode, String> {
    match value {
        "brute" | "b" => Ok(SearchMode::Brute),
        "random" | "r" => Ok(SearchMode::Random),
        "tunnel" | "t" => Ok(SearchMode::Tunnel),
        "driven" | "d" => Ok(SearchMode::Driven),
        "directed" => Ok(SearchMode::Directed),
        _ => Err(format!(
            "unknown synthesis mode {value:?}; expected brute, random, tunnel, driven, or directed"
        )),
    }
}

fn parse_usize(value: &str, name: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|error| format!("invalid {name} {value:?}: {error}"))
}

fn parse_u64(value: &str, name: &str) -> Result<u64, String> {
    let parsed = value
        .strip_prefix("0x")
        .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16));
    parsed.map_err(|error| format!("invalid {name} {value:?}: {error}"))
}

fn parse_u16(value: &str, name: &str) -> Result<u16, String> {
    value
        .parse()
        .map_err(|error| format!("invalid {name} {value:?}: {error}"))
}

fn default_architecture() -> Architecture {
    Architecture::native().unwrap_or(Architecture::X86_64)
}

fn default_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_instruction(
    architecture: Architecture,
    instruction: Instruction,
) -> Result<(), String> {
    let length = instruction.specified_len();
    if length == 0 {
        return Err("instruction must contain at least one byte".to_owned());
    }
    if architecture == Architecture::Aarch64 && length != architecture.instruction_width() {
        return Err(format!(
            "AArch64 instructions contain exactly {} bytes; received {length}",
            architecture.instruction_width()
        ));
    }
    Ok(())
}

struct Args {
    values: std::vec::IntoIter<String>,
}

impl Args {
    fn new(values: Vec<std::ffi::OsString>) -> Result<Self, String> {
        let values = values
            .into_iter()
            .map(|value| {
                value
                    .into_string()
                    .map_err(|value| format!("argument is not valid UTF-8: {value:?}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            values: values.into_iter(),
        })
    }

    fn next(&mut self) -> Option<String> {
        self.values.next()
    }

    fn value(&mut self, option: &str) -> Result<String, String> {
        self.next()
            .ok_or_else(|| format!("{option} requires a value"))
    }
}

fn print_help() {
    println!(
        "\
opsifter — multi-ISA processor and rax differential instruction-space sifter

usage: opsifter COMMAND [OPTIONS]

commands:
  decode      classify one instruction with the pinned rax submodule
  generate    preview brute, random, tunnel, or driven synthesis
  inject      execute one filtered instruction on supported native hardware
  scan        run a hardware/rax differential instruction-space scan
  summarize   condense and report a sandsifter-compatible log
  help        show this help

Native scanning supports Linux/x86-64, Linux/AArch64, and macOS/AArch64."
    );
}

fn print_generate_help() {
    println!(
        "\
usage: opsifter generate [OPTIONS]

  --arch ISA                  x86_64 or aarch64
  --mode MODE                 brute, random, tunnel, driven, or directed
  --start HEX, -i HEX         inclusive range start
  --end HEX, -e HEX           exclusive range end
  --count N, -n N             candidates to print (default: 16)
  --seed N, -s N              deterministic random seed
  --brute-depth N, -B N       brute-force byte depth (default: 4)
  --max-prefix N, -P N        maximum prefix bytes (default: 0)
  --allow-duplicate-prefixes  allow repeated identical prefixes
  --blacklist HEX, -X HEX     add an opcode blacklist entry"
    );
}

fn print_scan_help() {
    println!(
        "\
usage: opsifter scan [SEARCH CRITERIA] [OPTIONS]

search criteria (one or more required):
  --unk                       hardware-valid encodings unknown to rax
  --len                       any known decode/observed-length mismatch
  --dis                       valid known length mismatch
  --ill                       rax-known encoding that raises SIGILL

synthesis:
  --arch ISA                  x86_64 or aarch64 (default: native ISA)
  --mode MODE                 brute, random, tunnel, driven, or directed
  -b, -r, -t, -d              select brute/random/tunnel/evolutionary-driven
  --directed                  consume fixed-width binary candidates from stdin
  --start HEX, -i HEX         inclusive byte-space start
  --end HEX, -e HEX           exclusive byte-space end
  --seed N, -s N              deterministic seed
  --brute-depth N, -B N       brute-force byte depth
  --max-prefix N, -P N        x86 maximum prefix count
  --blacklist HEX, -X HEX     reject an opcode sequence

evolutionary driven mode:
  --population N              live population (default: 256)
  --elites N                  unconditional elite count (default: 32)
  --tournament N              tournament selection size (default: 4)
  --crossover-per-mille N     crossover probability in 0..=1000
  --mutations N               maximum mutations per offspring
  --duplicate-window N        recent-genome suppression window
  --corpus PATH               newline-delimited hexadecimal seed corpus
  --evolution-load PATH       restore complete evolutionary state
  --evolution-save PATH       save complete evolutionary state on exit

execution/output:
  --jobs N, -j N              disjoint process workers (default: 1)
  --range-bytes N, -l N       initial tunnel depth for partition starts
  --limit N, -n N             stop after N executed candidates
  --output PATH, -o PATH      artifact log (default: data/log)
  --tick                      write data/tick periodically
  --tick-path PATH            custom tick file
  --tick-interval N           executed candidates per tick (default: 256)
  --save                      save the last candidate to data/last
  --save-path PATH            custom save file
  --resume                    resume from data/last
  --resume-path PATH          custom resume file
  --sync                      flush every distinct artifact
  --low-mem                   do not retain artifact deduplication state
  --ui                        require the original full-screen interface
  --no-ui                     disable automatic UI use on a terminal
  --allow-null, -0            map address zero in the executor when supported
  --no-nx, -N                 use the legacy non-NX x86 boundary strategy
  --core N, -c N              pin the scanner and executor to Linux CPU N"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<std::ffi::OsString> {
        values.iter().map(std::ffi::OsString::from).collect()
    }

    #[test]
    fn rejects_unknown_command() {
        assert!(run(args(&["wat"])).unwrap_err().contains("unknown command"));
    }

    #[test]
    fn parses_hexadecimal_seed() {
        assert_eq!(parse_u64("0x10", "seed").unwrap(), 16);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn parallel_partitions_are_exact_contiguous_and_preserve_depth() {
        let architecture = Architecture::Aarch64;
        let range = InstructionRange::new(
            Instruction::from_prefix_value(3, 4).with_specified_len(2),
            Instruction::from_prefix_value(14, 4),
        )
        .unwrap();
        let parts = (0..3)
            .map(|index| partition_range(range, architecture, index, 3))
            .collect::<Vec<_>>();

        assert_eq!(parts[0].start.prefix_value(4), 3);
        assert_eq!(parts[2].end.prefix_value(4), 14);
        assert_eq!(
            parts
                .iter()
                .map(|part| part.width_for(architecture))
                .sum::<u128>(),
            11
        );
        assert_eq!(parts[0].width_for(architecture), 4);
        assert_eq!(parts[1].width_for(architecture), 4);
        assert_eq!(parts[2].width_for(architecture), 3);
        assert!(parts.windows(2).all(|pair| pair[0].end == pair[1].start));
        assert!(parts.iter().all(|part| part.start.specified_len() == 2));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn parallel_partitions_cover_ranges_smaller_than_the_requested_job_count() {
        let architecture = Architecture::Aarch64;
        let range = InstructionRange::new(
            Instruction::from_prefix_value(7, 4),
            Instruction::from_prefix_value(9, 4),
        )
        .unwrap();

        let active_jobs = usize::try_from(range.width_for(architecture))
            .unwrap()
            .min(8);
        assert_eq!(active_jobs, 2);
        let parts = (0..active_jobs)
            .map(|index| partition_range(range, architecture, index, active_jobs))
            .collect::<Vec<_>>();
        assert_eq!(parts[0].start.prefix_value(4), 7);
        assert_eq!(parts[0].end.prefix_value(4), 8);
        assert_eq!(parts[1].start.prefix_value(4), 8);
        assert_eq!(parts[1].end.prefix_value(4), 9);
    }
}
