use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use crate::instruction::{Architecture, Instruction, InstructionRange, MAX_INSN_LEN};
use crate::rng::SplitMix64;

const OPERATOR_COUNT: usize = 14;
const MAX_GENERATION_ATTEMPTS: usize = 256;
const MAX_CHECKPOINT_ITEMS: usize = 1_000_000;
const MAX_MUTATIONS_PER_CANDIDATE: usize = 64;
const CHECKPOINT_MAGIC: &[u8; 8] = b"OPSEVO\0\x02";

#[derive(Clone, Debug)]
pub struct EvolutionConfig {
    pub population_size: usize,
    pub elite_count: usize,
    pub tournament_size: usize,
    pub crossover_per_mille: u16,
    pub maximum_mutations: usize,
    pub duplicate_window: usize,
    pub corpus: Vec<Instruction>,
}

impl Default for EvolutionConfig {
    fn default() -> Self {
        Self {
            population_size: 256,
            elite_count: 32,
            tournament_size: 4,
            crossover_per_mille: 350,
            maximum_mutations: 4,
            duplicate_window: 65_536,
            corpus: Vec::new(),
        }
    }
}

impl EvolutionConfig {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.population_size < 2 {
            return Err("evolution population size must be at least two");
        }
        if self.population_size > MAX_CHECKPOINT_ITEMS {
            return Err("evolution population size exceeds the supported maximum");
        }
        if self.elite_count == 0 || self.elite_count > self.population_size {
            return Err("evolution elite count must be in 1..=population size");
        }
        if self.tournament_size == 0 || self.tournament_size > self.population_size {
            return Err("evolution tournament size must be in 1..=population size");
        }
        if self.crossover_per_mille > 1_000 {
            return Err("evolution crossover rate must be in 0..=1000 per mille");
        }
        if self.maximum_mutations == 0 {
            return Err("evolution maximum mutations must be nonzero");
        }
        if self.maximum_mutations > MAX_MUTATIONS_PER_CANDIDATE {
            return Err("evolution maximum mutations exceeds the supported maximum");
        }
        if self.duplicate_window < self.population_size {
            return Err("evolution duplicate window must cover the population");
        }
        if self.duplicate_window > MAX_CHECKPOINT_ITEMS {
            return Err("evolution duplicate window exceeds the supported maximum");
        }
        if self.corpus.len() > MAX_CHECKPOINT_ITEMS {
            return Err("evolution seed corpus exceeds the supported maximum");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct EvolutionFeedback {
    pub decode_known: bool,
    pub decoded_length: usize,
    pub observed_length: usize,
    pub signal: i32,
    pub signal_code: i32,
    pub fault_address: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvolutionStats {
    pub evaluations: u64,
    pub generations: u64,
    pub archive_behaviors: usize,
    pub archive_improvements: u64,
    pub rejected_candidates: u64,
    pub duplicate_candidates: u64,
    pub population: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
struct Behavior {
    decode_known: bool,
    decoded_length: u8,
    observed_length: u8,
    signal: i16,
    signal_code: i16,
    fault_class: u8,
}

impl Behavior {
    const MAX_DISTANCE: u32 = 1_564;

    fn from_feedback(feedback: EvolutionFeedback) -> Self {
        Self {
            decode_known: feedback.decode_known,
            decoded_length: saturating_u8(feedback.decoded_length),
            observed_length: saturating_u8(feedback.observed_length),
            signal: saturating_i16(feedback.signal),
            signal_code: saturating_i16(feedback.signal_code),
            fault_class: fault_class(feedback.fault_address),
        }
    }

    fn distance(self, other: Self) -> u32 {
        u32::from(self.decode_known != other.decode_known) * 16
            + u32::from(self.decoded_length.abs_diff(other.decoded_length)) * 3
            + u32::from(self.observed_length.abs_diff(other.observed_length)) * 3
            + u32::from(self.signal != other.signal) * 12
            + u32::from(self.signal_code != other.signal_code) * 4
            + u32::from(self.fault_class != other.fault_class) * 2
    }
}

#[derive(Clone, Debug)]
struct Individual {
    instruction: Instruction,
    behavior: Behavior,
    effective_length: usize,
    complexity: u32,
    novelty: u32,
    anomaly: u8,
    quality: u64,
}

#[derive(Clone, Debug)]
struct Pending {
    instruction: Instruction,
    operators: Vec<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
struct OperatorStats {
    attempts: u64,
    successes: u64,
    last_success: u64,
}

/// Deterministic, steady-state quality-diversity evolutionary instruction
/// generator.
#[derive(Debug)]
pub struct EvolutionEngine {
    architecture: Architecture,
    range: InstructionRange,
    config: EvolutionConfig,
    rng: SplitMix64,
    population: Vec<Individual>,
    archive: HashMap<Behavior, Individual>,
    initial: VecDeque<Instruction>,
    pending: Option<Pending>,
    recent: HashSet<Instruction>,
    recent_order: VecDeque<Instruction>,
    operator_stats: [OperatorStats; OPERATOR_COUNT],
    stats: EvolutionStats,
}

impl EvolutionEngine {
    pub(crate) fn new(
        architecture: Architecture,
        range: InstructionRange,
        seed: u64,
        config: EvolutionConfig,
    ) -> Self {
        let mut initial = VecDeque::new();
        let mut unique = HashSet::new();
        for instruction in config
            .corpus
            .iter()
            .copied()
            .chain(structured_seeds(architecture))
        {
            if instruction.is_canonical_for(architecture)
                && range.contains_for(instruction, architecture)
                && unique.insert(instruction)
            {
                initial.push_back(instruction);
            }
        }
        Self {
            architecture,
            range,
            config,
            rng: SplitMix64::new(seed ^ 0xd1b5_4a32_d192_ed03),
            population: Vec::new(),
            archive: HashMap::new(),
            initial,
            pending: None,
            recent: HashSet::new(),
            recent_order: VecDeque::new(),
            operator_stats: [OperatorStats::default(); OPERATOR_COUNT],
            stats: EvolutionStats::default(),
        }
    }

    #[must_use]
    pub const fn stats(&self) -> EvolutionStats {
        self.stats
    }

    pub(crate) const fn domain(&self) -> (Architecture, InstructionRange) {
        (self.architecture, self.range)
    }

    pub(crate) fn next(&mut self, feedback: Option<EvolutionFeedback>) -> Instruction {
        if let Some(feedback) = feedback {
            self.observe(feedback);
        } else if self.pending.take().is_some() {
            self.stats.rejected_candidates = self.stats.rejected_candidates.saturating_add(1);
        }

        for _ in 0..MAX_GENERATION_ATTEMPTS {
            let pending = self.generate();
            if !self
                .range
                .contains_for(pending.instruction, self.architecture)
            {
                continue;
            }
            if self.remember(pending.instruction) {
                let instruction = pending.instruction;
                self.pending = Some(pending);
                return instruction;
            }
            self.stats.duplicate_candidates = self.stats.duplicate_candidates.saturating_add(1);
        }

        let instruction = self.random_instruction();
        self.remember(instruction);
        self.pending = Some(Pending {
            instruction,
            operators: Vec::new(),
        });
        instruction
    }

    pub(crate) fn observe(&mut self, feedback: EvolutionFeedback) {
        if let Some(pending) = self.pending.take() {
            self.evaluate(pending, feedback);
        }
    }

    pub(crate) fn checkpoint(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(CHECKPOINT_MAGIC);
        put_u8(&mut output, architecture_id(self.architecture));
        put_u64(&mut output, self.rng.state());
        put_instruction(&mut output, self.range.start);
        put_instruction(&mut output, self.range.end);
        put_usize(&mut output, self.config.population_size);
        put_usize(&mut output, self.config.elite_count);
        put_usize(&mut output, self.config.tournament_size);
        put_u16(&mut output, self.config.crossover_per_mille);
        put_usize(&mut output, self.config.maximum_mutations);
        put_usize(&mut output, self.config.duplicate_window);
        put_stats(&mut output, self.stats);
        put_individuals(&mut output, &self.population);

        let mut archive = self.archive.values().collect::<Vec<_>>();
        archive.sort_unstable_by_key(|individual| individual.instruction);
        put_usize(&mut output, archive.len());
        for individual in archive {
            put_individual(&mut output, individual);
        }
        put_usize(&mut output, self.initial.len());
        for instruction in &self.initial {
            put_instruction(&mut output, *instruction);
        }
        put_usize(&mut output, self.recent_order.len());
        for instruction in &self.recent_order {
            put_instruction(&mut output, *instruction);
        }
        for stats in self.operator_stats {
            put_u64(&mut output, stats.attempts);
            put_u64(&mut output, stats.successes);
            put_u64(&mut output, stats.last_success);
        }
        match &self.pending {
            Some(pending) => {
                put_u8(&mut output, 1);
                put_instruction(&mut output, pending.instruction);
                put_usize(&mut output, pending.operators.len());
                for &operator in &pending.operators {
                    put_usize(&mut output, operator);
                }
            }
            None => put_u8(&mut output, 0),
        }
        let checksum = fnv1a64(&output);
        put_u64(&mut output, checksum);
        output
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn from_checkpoint(input: &[u8]) -> Result<Self, EvolutionCheckpointError> {
        if input.len() < 16 {
            return Err(EvolutionCheckpointError::Truncated);
        }
        let (payload, encoded_checksum) = input.split_at(input.len() - 8);
        let expected = u64::from_le_bytes(
            encoded_checksum
                .try_into()
                .map_err(|_| EvolutionCheckpointError::Truncated)?,
        );
        if fnv1a64(payload) != expected {
            return Err(EvolutionCheckpointError::Checksum);
        }
        let mut reader = CheckpointReader::new(payload);
        if reader.take(CHECKPOINT_MAGIC.len())? != CHECKPOINT_MAGIC {
            return Err(EvolutionCheckpointError::Version);
        }
        let architecture = architecture_from_id(reader.u8()?)?;
        let rng = SplitMix64::from_state(reader.u64()?);
        let range = InstructionRange {
            start: reader.instruction()?,
            end: reader.instruction()?,
        };
        let config = EvolutionConfig {
            population_size: reader.usize()?,
            elite_count: reader.usize()?,
            tournament_size: reader.usize()?,
            crossover_per_mille: reader.u16()?,
            maximum_mutations: reader.usize()?,
            duplicate_window: reader.usize()?,
            corpus: Vec::new(),
        };
        config
            .validate()
            .map_err(EvolutionCheckpointError::Configuration)?;
        let stats = reader.stats()?;
        let population = reader.individuals(config.population_size)?;
        let archive_count = reader.count(MAX_CHECKPOINT_ITEMS)?;
        let mut archive = HashMap::with_capacity(archive_count);
        for _ in 0..archive_count {
            let individual = reader.individual()?;
            if archive.insert(individual.behavior, individual).is_some() {
                return Err(EvolutionCheckpointError::Field(
                    "duplicate archive behavior",
                ));
            }
        }
        let initial_count = reader.count(MAX_CHECKPOINT_ITEMS)?;
        let mut initial = VecDeque::with_capacity(initial_count);
        for _ in 0..initial_count {
            initial.push_back(reader.instruction()?);
        }
        let recent_count = reader.count(config.duplicate_window)?;
        let mut recent = HashSet::with_capacity(recent_count);
        let mut recent_order = VecDeque::with_capacity(recent_count);
        for _ in 0..recent_count {
            let instruction = reader.instruction()?;
            recent.insert(instruction);
            recent_order.push_back(instruction);
        }
        let mut operator_stats = [OperatorStats::default(); OPERATOR_COUNT];
        for operator in &mut operator_stats {
            operator.attempts = reader.u64()?;
            operator.successes = reader.u64()?;
            operator.last_success = reader.u64()?;
        }
        let pending = match reader.u8()? {
            0 => None,
            1 => {
                let instruction = reader.instruction()?;
                let count = reader.count(config.maximum_mutations)?;
                let mut operators = Vec::with_capacity(count);
                for _ in 0..count {
                    let operator = reader.usize()?;
                    if operator >= OPERATOR_COUNT {
                        return Err(EvolutionCheckpointError::Field("mutation operator"));
                    }
                    operators.push(operator);
                }
                Some(Pending {
                    instruction,
                    operators,
                })
            }
            _ => return Err(EvolutionCheckpointError::Field("pending marker")),
        };
        if !reader.is_empty() {
            return Err(EvolutionCheckpointError::TrailingBytes);
        }
        if !range.start.is_canonical_for(architecture)
            || !range.end.is_canonical_for(architecture)
            || range.start.prefix_value(architecture.instruction_width())
                >= range.end.prefix_value(architecture.instruction_width())
        {
            return Err(EvolutionCheckpointError::Field("instruction range"));
        }
        let engine = Self {
            architecture,
            range,
            config,
            rng,
            population,
            archive,
            initial,
            pending,
            recent,
            recent_order,
            operator_stats,
            stats,
        };
        engine.validate_checkpoint_state()?;
        Ok(engine)
    }

    fn generate(&mut self) -> Pending {
        while let Some(instruction) = self.initial.pop_front() {
            if instruction.is_canonical_for(self.architecture)
                && self.range.contains_for(instruction, self.architecture)
            {
                return Pending {
                    instruction,
                    operators: Vec::new(),
                };
            }
        }
        if self.population.len() < self.config.population_size.min(16) {
            return Pending {
                instruction: self.random_instruction(),
                operators: Vec::new(),
            };
        }

        let first = self.select_parent().clone();
        let mut instruction = first.instruction;
        let mut operators = Vec::new();
        if self.chance(self.config.crossover_per_mille) {
            let second = self.select_parent().clone();
            instruction = self.crossover(&first, &second);
        }
        let count = 1 + self.random_index(self.config.maximum_mutations);
        for _ in 0..count {
            let operator = self.select_operator();
            self.operator_stats[operator].attempts =
                self.operator_stats[operator].attempts.saturating_add(1);
            self.mutate(&mut instruction, first.effective_length, operator);
            operators.push(operator);
        }
        zero_padding(&mut instruction, self.architecture.instruction_width());
        Pending {
            instruction,
            operators,
        }
    }

    fn evaluate(&mut self, pending: Pending, feedback: EvolutionFeedback) {
        self.stats.evaluations = self.stats.evaluations.saturating_add(1);
        self.stats.generations =
            self.stats.evaluations / u64::try_from(self.config.population_size).unwrap_or(u64::MAX);
        let behavior = Behavior::from_feedback(feedback);
        let effective_length = feedback
            .decoded_length
            .max(feedback.observed_length)
            .max(1)
            .min(self.architecture.instruction_width());
        let complexity =
            structural_complexity(pending.instruction, self.architecture, effective_length);
        let novelty = novelty_against(behavior, self.archive.keys().copied());
        let anomaly = anomaly_class(feedback);
        let quality = quality(anomaly, novelty, complexity);
        let individual = Individual {
            instruction: pending.instruction,
            behavior,
            effective_length,
            complexity,
            novelty,
            anomaly,
            quality,
        };

        let new_behavior = !self.archive.contains_key(&behavior);
        let improved = new_behavior
            || self
                .archive
                .get(&behavior)
                .is_some_and(|elite| individual.complexity > elite.complexity);
        if improved {
            self.archive.insert(behavior, individual.clone());
            self.stats.archive_improvements = self.stats.archive_improvements.saturating_add(1);
            for operator in pending.operators {
                let stats = &mut self.operator_stats[operator];
                stats.successes = stats.successes.saturating_add(1);
                stats.last_success = self.stats.evaluations;
            }
        }

        self.population.push(individual);
        if new_behavior {
            self.refresh_fitness_for_new_behavior(behavior);
        }
        self.prune_population();
        self.stats.archive_behaviors = self.archive.len();
        self.stats.population = self.population.len();
    }

    fn refresh_fitness_for_new_behavior(&mut self, behavior: Behavior) {
        for individual in self.population.iter_mut().chain(self.archive.values_mut()) {
            let distance = individual.behavior.distance(behavior);
            if distance != 0 && (individual.novelty == 0 || distance < individual.novelty) {
                individual.novelty = distance;
                individual.quality = quality(
                    individual.anomaly,
                    individual.novelty,
                    individual.complexity,
                );
            }
        }
    }

    fn validate_checkpoint_state(&self) -> Result<(), EvolutionCheckpointError> {
        let width = self.architecture.instruction_width();
        if self.population.len() > self.config.population_size {
            return Err(EvolutionCheckpointError::Field("population length"));
        }
        if self.stats.population != self.population.len()
            || self.stats.archive_behaviors != self.archive.len()
            || self.stats.archive_improvements
                < u64::try_from(self.archive.len()).unwrap_or(u64::MAX)
            || self.stats.archive_improvements > self.stats.evaluations
            || self.stats.generations
                != self.stats.evaluations
                    / u64::try_from(self.config.population_size).unwrap_or(u64::MAX)
        {
            return Err(EvolutionCheckpointError::Field("statistics"));
        }

        for individual in self.population.iter().chain(self.archive.values()) {
            validate_individual(
                individual,
                self.architecture,
                self.range,
                self.archive.len(),
            )?;
            if !self.archive.contains_key(&individual.behavior) {
                return Err(EvolutionCheckpointError::Field("population behavior"));
            }
        }
        if self
            .initial
            .iter()
            .chain(self.recent_order.iter())
            .any(|instruction| {
                !instruction.is_canonical_for(self.architecture)
                    || !self.range.contains_for(*instruction, self.architecture)
            })
        {
            return Err(EvolutionCheckpointError::Field("candidate domain"));
        }
        let mut initial = HashSet::with_capacity(self.initial.len());
        if self
            .initial
            .iter()
            .any(|instruction| !initial.insert(*instruction))
        {
            return Err(EvolutionCheckpointError::Field(
                "duplicate initial candidate",
            ));
        }
        if self.recent.len() != self.recent_order.len()
            || self
                .recent_order
                .iter()
                .any(|value| !self.recent.contains(value))
        {
            return Err(EvolutionCheckpointError::Field("duplicate window"));
        }
        if let Some(pending) = &self.pending {
            if !pending.instruction.is_canonical_for(self.architecture)
                || !self
                    .range
                    .contains_for(pending.instruction, self.architecture)
                || !self.recent.contains(&pending.instruction)
                || pending.operators.len() > self.config.maximum_mutations
            {
                return Err(EvolutionCheckpointError::Field("pending candidate"));
            }
        }
        if self.operator_stats.iter().any(|stats| {
            stats.successes > stats.attempts || stats.last_success > self.stats.evaluations
        }) {
            return Err(EvolutionCheckpointError::Field("operator statistics"));
        }
        if self
            .population
            .iter()
            .any(|individual| individual.effective_length > width)
        {
            return Err(EvolutionCheckpointError::Field("effective length"));
        }
        Ok(())
    }

    fn prune_population(&mut self) {
        if self.population.len() <= self.config.population_size {
            return;
        }
        self.population.sort_unstable_by(|left, right| {
            right
                .quality
                .cmp(&left.quality)
                .then_with(|| right.complexity.cmp(&left.complexity))
                .then_with(|| left.instruction.cmp(&right.instruction))
        });

        let mut behaviors = HashSet::new();
        let mut retained = Vec::with_capacity(self.config.population_size);
        for individual in self.population.drain(..) {
            let is_elite = retained.len() < self.config.elite_count;
            if is_elite || behaviors.insert(individual.behavior) {
                retained.push(individual);
                if retained.len() == self.config.population_size {
                    break;
                }
            }
        }
        self.population = retained;
    }

    fn select_parent(&mut self) -> &Individual {
        let mut selected = self.random_index(self.population.len());
        for _ in 1..self.config.tournament_size {
            let challenger = self.random_index(self.population.len());
            if compare_individual(&self.population[challenger], &self.population[selected]) {
                selected = challenger;
            }
        }
        &self.population[selected]
    }

    fn select_operator(&mut self) -> usize {
        let mut weights = [0_u64; OPERATOR_COUNT];
        let mut total = 0_u64;
        for (index, stats) in self.operator_stats.iter().enumerate() {
            let exploitation = stats.successes.saturating_mul(128) / (stats.attempts + 1);
            let exploration = self
                .stats
                .evaluations
                .saturating_sub(stats.last_success)
                .min(128);
            weights[index] = 16 + exploitation + exploration;
            total = total.saturating_add(weights[index]);
        }
        let mut choice = self.random_u64(total);
        for (index, weight) in weights.into_iter().enumerate() {
            if choice < weight {
                return index;
            }
            choice -= weight;
        }
        OPERATOR_COUNT - 1
    }

    fn crossover(&mut self, first: &Individual, second: &Individual) -> Instruction {
        let width = self.architecture.instruction_width();
        let mut result = first.instruction;
        if self.architecture == Architecture::Aarch64 {
            let mask = self.rng.next_u64().to_le_bytes();
            for (index, byte) in result.bytes_mut()[..width].iter_mut().enumerate() {
                *byte = (*byte & mask[index]) | (second.instruction.bytes()[index] & !mask[index]);
            }
        } else {
            let split = 1 + self.random_index(width - 1);
            result.bytes_mut()[split..width]
                .copy_from_slice(&second.instruction.bytes()[split..width]);
        }
        result
    }

    fn mutate(&mut self, instruction: &mut Instruction, effective_length: usize, operator: usize) {
        let width = self.architecture.instruction_width();
        let focus = effective_length.max(1).min(width);
        match operator {
            0 => {
                let index = self.random_index(focus);
                instruction.bytes_mut()[index] ^= 1 << self.random_index(8);
            }
            1 => {
                let index = self.random_index(focus);
                instruction.bytes_mut()[index] = self.rng.next_u64().to_le_bytes()[0];
            }
            2 => {
                let index = self.random_index(focus);
                instruction.bytes_mut()[index] = instruction.bytes()[index].wrapping_add(1);
            }
            3 => {
                let index = self.random_index(focus);
                instruction.bytes_mut()[index] = instruction.bytes()[index].wrapping_sub(1);
            }
            4 if self.architecture.is_x86() => self.insert_byte(instruction, focus),
            5 if self.architecture.is_x86() => self.delete_byte(instruction, focus),
            6 => {
                let left = self.random_index(focus);
                let right = self.random_index(focus);
                instruction.bytes_mut().swap(left, right);
            }
            7 if self.architecture.is_x86() => self.duplicate_span(instruction, focus),
            8 => self.mutate_chunk(instruction, focus),
            9 if self.architecture.is_x86() => self.mutate_prefix(instruction),
            10 if self.architecture.is_x86() => self.mutate_opcode_map(instruction),
            11 if self.architecture.is_x86() => self.mutate_modrm(instruction, focus),
            12 if self.architecture.is_x86() => self.mutate_immediate(instruction, focus),
            4 | 5 | 7 | 9 | 10 | 11 | 12 => self.mutate_aarch64_field(instruction, operator),
            _ => self.rotate_bits(instruction, focus),
        }
    }

    fn insert_byte(&mut self, instruction: &mut Instruction, focus: usize) {
        let width = self.architecture.instruction_width();
        let index = self.random_index(focus.min(width));
        instruction
            .bytes_mut()
            .copy_within(index..width - 1, index + 1);
        instruction.bytes_mut()[index] = self.rng.next_u64().to_le_bytes()[0];
    }

    fn delete_byte(&mut self, instruction: &mut Instruction, focus: usize) {
        let width = self.architecture.instruction_width();
        let index = self.random_index(focus.min(width));
        instruction.bytes_mut().copy_within(index + 1..width, index);
        instruction.bytes_mut()[width - 1] = 0;
    }

    fn duplicate_span(&mut self, instruction: &mut Instruction, focus: usize) {
        let width = self.architecture.instruction_width();
        let source = self.random_index(focus);
        let span = 1 + self.random_index((focus - source).clamp(1, 4));
        let destination = self.random_index(width);
        let mut copy = [0_u8; 4];
        copy[..span].copy_from_slice(&instruction.bytes()[source..source + span]);
        let end = (destination + span).min(width);
        instruction.bytes_mut()[destination..end].copy_from_slice(&copy[..end - destination]);
    }

    fn mutate_chunk(&mut self, instruction: &mut Instruction, focus: usize) {
        let start = self.random_index(focus);
        let length = 1 + self.random_index((focus - start).clamp(1, 4));
        let random = self.rng.next_u64().to_le_bytes();
        instruction.bytes_mut()[start..start + length].copy_from_slice(&random[..length]);
    }

    fn mutate_prefix(&mut self, instruction: &mut Instruction) {
        const PREFIXES: [u8; 27] = [
            0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x66, 0x67, 0x40, 0x41, 0x42,
            0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        ];
        let width = self.architecture.instruction_width();
        if self.architecture == Architecture::X86_64 && self.chance(125) {
            instruction.bytes_mut().copy_within(0..width - 2, 2);
            instruction.bytes_mut()[0] = 0xd5;
            instruction.bytes_mut()[1] = self.rng.next_u64().to_le_bytes()[0];
            return;
        }
        instruction.bytes_mut().copy_within(0..width - 1, 1);
        let prefix_count = if self.architecture == Architecture::X86_64 {
            PREFIXES.len()
        } else {
            11
        };
        instruction.bytes_mut()[0] = PREFIXES[self.random_index(prefix_count)];
    }

    fn mutate_opcode_map(&mut self, instruction: &mut Instruction) {
        let width = self.architecture.instruction_width();
        let prefix_count = instruction
            .prefix_byte_len(self.architecture)
            .min(width - 1);
        if self.chance(500) && prefix_count + 1 < width {
            instruction
                .bytes_mut()
                .copy_within(prefix_count..width - 1, prefix_count + 1);
            instruction.bytes_mut()[prefix_count] = 0x0f;
        } else if prefix_count + 2 < width {
            instruction
                .bytes_mut()
                .copy_within(prefix_count..width - 2, prefix_count + 2);
            instruction.bytes_mut()[prefix_count] = 0x0f;
            instruction.bytes_mut()[prefix_count + 1] = if self.chance(500) { 0x38 } else { 0x3a };
        }
    }

    fn mutate_modrm(&mut self, instruction: &mut Instruction, focus: usize) {
        let prefix_count = instruction.prefix_byte_len(self.architecture);
        let opcode_bytes = if instruction.bytes().get(prefix_count) == Some(&0x0f) {
            if matches!(instruction.bytes().get(prefix_count + 1), Some(0x38 | 0x3a)) {
                3
            } else {
                2
            }
        } else {
            1
        };
        let index = (prefix_count + opcode_bytes).min(focus - 1);
        let field = self.random_index(3);
        let mask = [0xc0, 0x38, 0x07][field];
        let shift = [6, 3, 0][field];
        let value = (self.rng.next_u64().to_le_bytes()[0] << shift) & mask;
        instruction.bytes_mut()[index] = (instruction.bytes()[index] & !mask) | value;
    }

    fn mutate_immediate(&mut self, instruction: &mut Instruction, focus: usize) {
        let length = 1 + self.random_index(focus.min(4));
        let start = focus - length;
        let delta = self.rng.next_u64().to_le_bytes();
        let mut carry = self.chance(500);
        for (index, byte) in instruction.bytes_mut()[start..focus].iter_mut().enumerate() {
            let (value, overflow) = if carry {
                byte.overflowing_add(delta[index])
            } else {
                byte.overflowing_sub(delta[index])
            };
            *byte = value;
            carry = overflow;
        }
    }

    fn mutate_aarch64_field(&mut self, instruction: &mut Instruction, operator: usize) {
        let mut word = u32::from_le_bytes(instruction.bytes()[..4].try_into().unwrap());
        match operator {
            4 => {
                let width = 3 + self.random_index(5);
                let shift = 25 + self.random_index(32 - 25 - width + 1);
                let mask = ((1_u32 << width) - 1) << shift;
                word = (word & !mask) | (self.random_u32() & mask);
            }
            5 => {
                let shift = [0, 5, 10, 16][self.random_index(4)];
                word = (word & !(0x1f << shift)) | ((self.random_u32() & 0x1f) << shift);
            }
            7 => word ^= 0xfff << self.random_index(12),
            9 => word = word.wrapping_add(1 << self.random_index(26)),
            10 => word = word.wrapping_sub(1 << self.random_index(26)),
            11 => word ^= self.random_u32() & 0x03ff_ffff,
            12 => {
                let shift = self.random_index(24);
                let width = 1 + self.random_index((32 - shift).min(8));
                let mask = ((1_u32 << width) - 1) << shift;
                word = (word & !mask) | (self.random_u32() & mask);
            }
            _ => {
                let rotation = u32::try_from(self.random_index(31)).unwrap_or(0);
                word = word.rotate_left(1 + rotation);
            }
        }
        instruction.bytes_mut()[..4].copy_from_slice(&word.to_le_bytes());
    }

    fn rotate_bits(&mut self, instruction: &mut Instruction, focus: usize) {
        let index = self.random_index(focus);
        let rotation = u32::try_from(self.random_index(7)).unwrap_or(0);
        instruction.bytes_mut()[index] = instruction.bytes()[index].rotate_left(1 + rotation);
    }

    fn random_instruction(&mut self) -> Instruction {
        let width = self.architecture.instruction_width();
        let offset = self.rng.below(self.range.width_for(self.architecture));
        Instruction::from_prefix_value(self.range.start.prefix_value(width) + offset, width)
    }

    fn remember(&mut self, instruction: Instruction) -> bool {
        if !self.recent.insert(instruction) {
            return false;
        }
        self.recent_order.push_back(instruction);
        while self.recent_order.len() > self.config.duplicate_window {
            if let Some(expired) = self.recent_order.pop_front() {
                self.recent.remove(&expired);
            }
        }
        true
    }

    fn random_index(&mut self, upper: usize) -> usize {
        usize::try_from(self.rng.below(upper as u128)).unwrap_or(0)
    }

    fn random_u64(&mut self, upper: u64) -> u64 {
        u64::try_from(self.rng.below(u128::from(upper))).unwrap_or(0)
    }

    fn random_u32(&mut self) -> u32 {
        let bytes = self.rng.next_u64().to_le_bytes();
        u32::from_le_bytes(bytes[..4].try_into().expect("four-byte prefix"))
    }

    fn chance(&mut self, per_mille: u16) -> bool {
        self.random_u64(1_000) < u64::from(per_mille)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvolutionCheckpointError {
    Truncated,
    Version,
    Checksum,
    TrailingBytes,
    Field(&'static str),
    Configuration(&'static str),
}

impl fmt::Display for EvolutionCheckpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("truncated evolutionary checkpoint"),
            Self::Version => formatter.write_str("unsupported evolutionary checkpoint version"),
            Self::Checksum => formatter.write_str("evolutionary checkpoint checksum mismatch"),
            Self::TrailingBytes => {
                formatter.write_str("evolutionary checkpoint contains trailing bytes")
            }
            Self::Field(field) => write!(formatter, "invalid evolutionary checkpoint {field}"),
            Self::Configuration(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for EvolutionCheckpointError {}

fn put_u8(output: &mut Vec<u8>, value: u8) {
    output.push(value);
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_i16(output: &mut Vec<u8>, value: i16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_usize(output: &mut Vec<u8>, value: usize) {
    put_u64(output, u64::try_from(value).unwrap_or(u64::MAX));
}

fn put_instruction(output: &mut Vec<u8>, instruction: Instruction) {
    output.extend_from_slice(instruction.bytes());
}

fn put_behavior(output: &mut Vec<u8>, behavior: Behavior) {
    put_u8(output, u8::from(behavior.decode_known));
    put_u8(output, behavior.decoded_length);
    put_u8(output, behavior.observed_length);
    put_i16(output, behavior.signal);
    put_i16(output, behavior.signal_code);
    put_u8(output, behavior.fault_class);
}

fn put_individual(output: &mut Vec<u8>, individual: &Individual) {
    put_instruction(output, individual.instruction);
    put_behavior(output, individual.behavior);
    put_usize(output, individual.effective_length);
    put_u32(output, individual.complexity);
    put_u32(output, individual.novelty);
    put_u8(output, individual.anomaly);
    put_u64(output, individual.quality);
}

fn put_individuals(output: &mut Vec<u8>, individuals: &[Individual]) {
    put_usize(output, individuals.len());
    for individual in individuals {
        put_individual(output, individual);
    }
}

fn put_stats(output: &mut Vec<u8>, stats: EvolutionStats) {
    put_u64(output, stats.evaluations);
    put_u64(output, stats.generations);
    put_usize(output, stats.archive_behaviors);
    put_u64(output, stats.archive_improvements);
    put_u64(output, stats.rejected_candidates);
    put_u64(output, stats.duplicate_candidates);
    put_usize(output, stats.population);
}

struct CheckpointReader<'a> {
    remaining: &'a [u8],
}

impl<'a> CheckpointReader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { remaining: input }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], EvolutionCheckpointError> {
        if length > self.remaining.len() {
            return Err(EvolutionCheckpointError::Truncated);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, EvolutionCheckpointError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, EvolutionCheckpointError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().expect("exact two-byte slice"),
        ))
    }

    fn u32(&mut self) -> Result<u32, EvolutionCheckpointError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("exact four-byte slice"),
        ))
    }

    fn u64(&mut self) -> Result<u64, EvolutionCheckpointError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("exact eight-byte slice"),
        ))
    }

    fn i16(&mut self) -> Result<i16, EvolutionCheckpointError> {
        Ok(i16::from_le_bytes(
            self.take(2)?.try_into().expect("exact two-byte slice"),
        ))
    }

    fn usize(&mut self) -> Result<usize, EvolutionCheckpointError> {
        usize::try_from(self.u64()?).map_err(|_| EvolutionCheckpointError::Field("integer width"))
    }

    fn count(&mut self, maximum: usize) -> Result<usize, EvolutionCheckpointError> {
        let count = self.usize()?;
        if count > maximum {
            return Err(EvolutionCheckpointError::Field("collection length"));
        }
        Ok(count)
    }

    fn instruction(&mut self) -> Result<Instruction, EvolutionCheckpointError> {
        let mut bytes = [0_u8; MAX_INSN_LEN];
        bytes.copy_from_slice(self.take(MAX_INSN_LEN)?);
        Ok(Instruction::from_array(bytes))
    }

    fn behavior(&mut self) -> Result<Behavior, EvolutionCheckpointError> {
        let decode_known = match self.u8()? {
            0 => false,
            1 => true,
            _ => return Err(EvolutionCheckpointError::Field("decode-known flag")),
        };
        Ok(Behavior {
            decode_known,
            decoded_length: self.u8()?,
            observed_length: self.u8()?,
            signal: self.i16()?,
            signal_code: self.i16()?,
            fault_class: self.u8()?,
        })
    }

    fn individual(&mut self) -> Result<Individual, EvolutionCheckpointError> {
        Ok(Individual {
            instruction: self.instruction()?,
            behavior: self.behavior()?,
            effective_length: self.usize()?,
            complexity: self.u32()?,
            novelty: self.u32()?,
            anomaly: self.u8()?,
            quality: self.u64()?,
        })
    }

    fn individuals(&mut self, maximum: usize) -> Result<Vec<Individual>, EvolutionCheckpointError> {
        let count = self.count(maximum)?;
        let mut individuals = Vec::with_capacity(count);
        for _ in 0..count {
            individuals.push(self.individual()?);
        }
        Ok(individuals)
    }

    fn stats(&mut self) -> Result<EvolutionStats, EvolutionCheckpointError> {
        Ok(EvolutionStats {
            evaluations: self.u64()?,
            generations: self.u64()?,
            archive_behaviors: self.usize()?,
            archive_improvements: self.u64()?,
            rejected_candidates: self.u64()?,
            duplicate_candidates: self.u64()?,
            population: self.usize()?,
        })
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

fn architecture_id(architecture: Architecture) -> u8 {
    match architecture {
        Architecture::X86 => 1,
        Architecture::X86_64 => 2,
        Architecture::Aarch64 => 3,
    }
}

fn architecture_from_id(id: u8) -> Result<Architecture, EvolutionCheckpointError> {
    match id {
        1 => Ok(Architecture::X86),
        2 => Ok(Architecture::X86_64),
        3 => Ok(Architecture::Aarch64),
        _ => Err(EvolutionCheckpointError::Field("architecture")),
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn compare_individual(left: &Individual, right: &Individual) -> bool {
    (left.quality, left.novelty, left.anomaly, left.complexity)
        > (
            right.quality,
            right.novelty,
            right.anomaly,
            right.complexity,
        )
}

fn quality(anomaly: u8, novelty: u32, complexity: u32) -> u64 {
    (u64::from(anomaly) << 56) | (u64::from(novelty.min(0x00ff_ffff)) << 32) | u64::from(complexity)
}

fn novelty_against(behavior: Behavior, known: impl IntoIterator<Item = Behavior>) -> u32 {
    known
        .into_iter()
        .map(|other| behavior.distance(other))
        .filter(|&distance| distance != 0)
        .min()
        .unwrap_or(0)
}

fn anomaly_class(feedback: EvolutionFeedback) -> u8 {
    let illegal = feedback.signal == libc::SIGILL;
    let length_mismatch =
        feedback.decode_known && feedback.decoded_length != feedback.observed_length;
    u8::from(!feedback.decode_known && !illegal)
        | (u8::from(feedback.decode_known && illegal) << 1)
        | (u8::from(length_mismatch) << 2)
}

fn anomaly_from_behavior(behavior: Behavior) -> u8 {
    let illegal = i32::from(behavior.signal) == libc::SIGILL;
    let length_mismatch =
        behavior.decode_known && behavior.decoded_length != behavior.observed_length;
    u8::from(!behavior.decode_known && !illegal)
        | (u8::from(behavior.decode_known && illegal) << 1)
        | (u8::from(length_mismatch) << 2)
}

fn validate_individual(
    individual: &Individual,
    architecture: Architecture,
    range: InstructionRange,
    archive_behavior_count: usize,
) -> Result<(), EvolutionCheckpointError> {
    let width = architecture.instruction_width();
    let maximum_observed_length = width + usize::from(architecture.is_x86());
    if !individual.instruction.is_canonical_for(architecture)
        || !range.contains_for(individual.instruction, architecture)
    {
        return Err(EvolutionCheckpointError::Field("individual domain"));
    }
    if individual.effective_length == 0
        || individual.effective_length > width
        || usize::from(individual.behavior.decoded_length) > width
        || usize::from(individual.behavior.observed_length) > maximum_observed_length
        || individual.behavior.decode_known != (individual.behavior.decoded_length != 0)
        || individual.behavior.fault_class > 3
    {
        return Err(EvolutionCheckpointError::Field("individual behavior"));
    }
    let expected_effective_length = usize::from(
        individual
            .behavior
            .decoded_length
            .max(individual.behavior.observed_length),
    )
    .max(1)
    .min(width);
    let complexity = structural_complexity(
        individual.instruction,
        architecture,
        expected_effective_length,
    );
    let anomaly = anomaly_from_behavior(individual.behavior);
    let novelty_is_valid = if archive_behavior_count <= 1 {
        individual.novelty == 0
    } else {
        (1..=Behavior::MAX_DISTANCE).contains(&individual.novelty)
    };
    if individual.effective_length != expected_effective_length
        || individual.complexity != complexity
        || individual.anomaly != anomaly
        || !novelty_is_valid
        || individual.quality != quality(anomaly, individual.novelty, complexity)
    {
        return Err(EvolutionCheckpointError::Field("individual fitness"));
    }
    Ok(())
}

fn structural_complexity(
    instruction: Instruction,
    architecture: Architecture,
    effective_length: usize,
) -> u32 {
    let bytes = &instruction.bytes()[..effective_length];
    let nonzero =
        u32::try_from(bytes.iter().filter(|&&byte| byte != 0).count()).unwrap_or(u32::MAX);
    let transitions = u32::try_from(bytes.windows(2).filter(|pair| pair[0] != pair[1]).count())
        .unwrap_or(u32::MAX);
    let mut distinct = [false; 256];
    for &byte in bytes {
        distinct[usize::from(byte)] = true;
    }
    let distinct =
        u32::try_from(distinct.into_iter().filter(|value| *value).count()).unwrap_or(u32::MAX);
    let prefixes = u32::try_from(instruction.prefix_count(architecture)).unwrap_or(u32::MAX);
    let effective_length = u32::try_from(effective_length).unwrap_or(u32::MAX);
    effective_length * 256 + nonzero * 16 + transitions * 8 + distinct * 4 + prefixes
}

fn fault_class(address: u64) -> u8 {
    match address {
        u64::MAX => 0,
        0 => 1,
        1..=0xfff => 2,
        _ => 3,
    }
}

fn structured_seeds(architecture: Architecture) -> Vec<Instruction> {
    let seeds: &[&[u8]] = match architecture {
        Architecture::X86 | Architecture::X86_64 => &[
            &[0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x0b],
            &[0x48, 0x89, 0xc0],
            &[0x48, 0x83, 0xc0, 0x01],
            &[0x66, 0x0f, 0x38, 0x00, 0xc0],
            &[0xc5, 0xf8, 0x77],
            &[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0],
            &[
                0xd5, 0x18, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
        ],
        Architecture::Aarch64 => &[
            &[0x1f, 0x20, 0x03, 0xd5], // nop
            &[0x00, 0x04, 0x00, 0x91], // add x0, x0, #1
            &[0x00, 0x00, 0x40, 0xf9], // ldr x0, [x0]
            &[0x00, 0x00, 0x00, 0x14], // b .
            &[0x00, 0x00, 0x00, 0x00], // udf #0
            &[0x00, 0x00, 0x20, 0xd4], // brk #0
        ],
    };
    seeds.iter().map(|bytes| from_bytes(bytes)).collect()
}

fn from_bytes(input: &[u8]) -> Instruction {
    let mut bytes = [0_u8; MAX_INSN_LEN];
    bytes[..input.len()].copy_from_slice(input);
    Instruction::from_array(bytes)
}

fn zero_padding(instruction: &mut Instruction, width: usize) {
    instruction.bytes_mut()[width..].fill(0);
}

fn saturating_u8(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}

fn saturating_i16(value: i32) -> i16 {
    i16::try_from(value).unwrap_or(if value < 0 { i16::MIN } else { i16::MAX })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feedback(index: usize) -> EvolutionFeedback {
        let decode_known = index % 3 != 0;
        EvolutionFeedback {
            decode_known,
            decoded_length: if decode_known { 1 + index % 4 } else { 0 },
            observed_length: 1 + (index * 3) % 4,
            signal: [libc::SIGTRAP, libc::SIGILL, libc::SIGSEGV][index % 3],
            signal_code: i32::try_from(index % 5).unwrap_or_default(),
            fault_address: if index % 3 == 2 { 0 } else { u64::MAX },
        }
    }

    #[test]
    fn driven_stream_is_reproducible() {
        let config = EvolutionConfig {
            population_size: 16,
            elite_count: 4,
            tournament_size: 3,
            duplicate_window: 128,
            ..EvolutionConfig::default()
        };
        let range = InstructionRange::for_architecture(Architecture::X86_64);
        let mut first = EvolutionEngine::new(Architecture::X86_64, range, 42, config.clone());
        let mut second = EvolutionEngine::new(Architecture::X86_64, range, 42, config);
        let mut prior = None;
        for index in 0..500 {
            let left = first.next(prior);
            let right = second.next(prior);
            assert_eq!(left, right);
            prior = Some(feedback(index));
        }
        assert_eq!(first.stats(), second.stats());
        assert!(first.stats().archive_behaviors > 8);
    }

    #[test]
    fn aarch64_evolution_never_mutates_padding() {
        let config = EvolutionConfig {
            population_size: 8,
            elite_count: 2,
            tournament_size: 2,
            duplicate_window: 64,
            ..EvolutionConfig::default()
        };
        let architecture = Architecture::Aarch64;
        let mut engine = EvolutionEngine::new(
            architecture,
            InstructionRange::for_architecture(architecture),
            7,
            config,
        );
        let mut prior = None;
        for index in 0..1_000 {
            let instruction = engine.next(prior);
            assert!(instruction.is_canonical_for(architecture));
            prior = Some(feedback(index));
        }
    }

    #[test]
    fn validation_rejects_degenerate_population() {
        let config = EvolutionConfig {
            population_size: 1,
            ..EvolutionConfig::default()
        };
        assert!(config.validate().is_err());

        let excessive_mutations = EvolutionConfig {
            maximum_mutations: MAX_MUTATIONS_PER_CANDIDATE + 1,
            ..EvolutionConfig::default()
        };
        assert!(excessive_mutations.validate().is_err());
    }

    #[test]
    fn novelty_is_refreshed_when_the_behavior_archive_expands() {
        let architecture = Architecture::X86_64;
        let mut engine = EvolutionEngine::new(
            architecture,
            InstructionRange::for_architecture(architecture),
            1,
            EvolutionConfig::default(),
        );
        let first = from_bytes(&[0x90]);
        engine.pending = Some(Pending {
            instruction: first,
            operators: Vec::new(),
        });
        engine.observe(EvolutionFeedback {
            decode_known: true,
            decoded_length: 1,
            observed_length: 1,
            signal: libc::SIGTRAP,
            signal_code: 1,
            fault_address: u64::MAX,
        });
        assert_eq!(engine.population[0].novelty, 0);

        let second = from_bytes(&[0x0f, 0x0b]);
        engine.pending = Some(Pending {
            instruction: second,
            operators: Vec::new(),
        });
        engine.observe(EvolutionFeedback {
            decode_known: false,
            decoded_length: 0,
            observed_length: 1,
            signal: libc::SIGILL,
            signal_code: 2,
            fault_address: u64::MAX,
        });

        let expected = engine.population[0]
            .behavior
            .distance(engine.population[1].behavior);
        assert_ne!(expected, 0);
        assert_eq!(engine.population[0].novelty, expected);
        assert_eq!(engine.population[1].novelty, expected);
    }

    #[test]
    fn incremental_novelty_matches_full_archive_distance() {
        let architecture = Architecture::X86_64;
        let mut engine = EvolutionEngine::new(
            architecture,
            InstructionRange::for_architecture(architecture),
            0x5eed,
            EvolutionConfig {
                population_size: 32,
                elite_count: 4,
                tournament_size: 3,
                duplicate_window: 256,
                ..EvolutionConfig::default()
            },
        );
        let mut prior = None;
        for index in 0..200 {
            engine.next(prior);
            prior = Some(feedback(index));
        }
        engine.observe(prior.unwrap_or_default());

        for individual in engine.population.iter().chain(engine.archive.values()) {
            assert_eq!(
                individual.novelty,
                novelty_against(individual.behavior, engine.archive.keys().copied())
            );
        }
    }

    #[test]
    fn checkpoint_rejects_internally_inconsistent_state() {
        let architecture = Architecture::X86_64;
        let mut engine = EvolutionEngine::new(
            architecture,
            InstructionRange::for_architecture(architecture),
            1,
            EvolutionConfig::default(),
        );
        engine.next(None);
        engine.observe(feedback(1));
        engine.stats.population = engine.stats.population.saturating_add(1);

        assert_eq!(
            EvolutionEngine::from_checkpoint(&engine.checkpoint()).unwrap_err(),
            EvolutionCheckpointError::Field("statistics")
        );
    }

    #[test]
    fn checkpoint_round_trip_preserves_the_exact_stream() {
        let architecture = Architecture::Aarch64;
        let config = EvolutionConfig {
            population_size: 8,
            elite_count: 2,
            tournament_size: 2,
            duplicate_window: 64,
            ..EvolutionConfig::default()
        };
        let range = InstructionRange::for_architecture(architecture);
        let mut original = EvolutionEngine::new(architecture, range, 99, config);
        let mut prior = None;
        for index in 0..100 {
            original.next(prior);
            prior = Some(feedback(index));
        }
        let checkpoint = original.checkpoint();
        let mut restored = EvolutionEngine::from_checkpoint(&checkpoint).unwrap();
        for index in 100..500 {
            let next_feedback = Some(feedback(index));
            assert_eq!(original.next(next_feedback), restored.next(next_feedback));
            assert_eq!(original.stats(), restored.stats());
        }

        let mut corrupt = checkpoint;
        corrupt[12] ^= 0x80;
        assert_eq!(
            EvolutionEngine::from_checkpoint(&corrupt).unwrap_err(),
            EvolutionCheckpointError::Checksum
        );
    }
}
