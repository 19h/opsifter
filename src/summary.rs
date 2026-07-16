use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;
use std::io::BufRead;

use crate::instruction::{Architecture, encode_hex, prefix_byte_len};
use crate::record::Observation;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogEntry {
    /// Bytes printed in the first log column (normally observed length).
    pub raw: Vec<u8>,
    /// Defined 16-byte compatibility field from the parenthesized log column.
    pub full_raw: [u8; 16],
    pub observation: Observation,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Log {
    pub metadata: BTreeMap<String, String>,
    pub comments: Vec<String>,
    pub entries: Vec<LogEntry>,
}

impl Log {
    /// Parses the text log format emitted by sandsifter and opsifter.
    ///
    /// # Errors
    ///
    /// Returns [`LogError`] on I/O failure or a malformed non-comment record.
    pub fn parse(reader: impl BufRead) -> Result<Self, LogError> {
        let mut log = Self::default();
        for (zero_based, line) in reader.lines().enumerate() {
            let line_number = zero_based + 1;
            let line = line.map_err(|source| LogError::Io {
                line: line_number,
                source,
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(comment) = trimmed.strip_prefix('#') {
                let comment = comment.trim().to_owned();
                if let Some((key, value)) = comment.split_once(':') {
                    let key = key.trim();
                    if !key.is_empty() {
                        log.metadata.insert(key.to_owned(), value.trim().to_owned());
                    }
                }
                log.comments.push(comment);
                continue;
            }

            log.entries.push(parse_entry(trimmed, line_number)?);
        }
        Ok(log)
    }

    #[must_use]
    pub fn architecture(&self) -> Architecture {
        let Some(value) = self.metadata.get("arch") else {
            return Architecture::X86_64;
        };
        let value = value.to_ascii_lowercase();
        if value.contains("aarch64") || value.contains("arm64") {
            Architecture::Aarch64
        } else if value.contains("32") || value == "x86" {
            Architecture::X86
        } else {
            Architecture::X86_64
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CondensedInstruction {
    pub base: Vec<u8>,
    pub occurrences: usize,
    pub validities: BTreeSet<bool>,
    pub observed_lengths: BTreeSet<usize>,
    pub base_lengths: BTreeSet<usize>,
    pub signals: BTreeSet<i32>,
    pub signal_codes: BTreeSet<i32>,
    pub prefixes: BTreeSet<u8>,
    pub observed_without_prefix: bool,
}

impl CondensedInstruction {
    fn new(base: Vec<u8>) -> Self {
        Self {
            base,
            occurrences: 0,
            validities: BTreeSet::new(),
            observed_lengths: BTreeSet::new(),
            base_lengths: BTreeSet::new(),
            signals: BTreeSet::new(),
            signal_codes: BTreeSet::new(),
            prefixes: BTreeSet::new(),
            observed_without_prefix: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupSummary {
    pub key: Vec<u8>,
    pub distinct_instructions: usize,
    pub occurrences: usize,
    pub signals: BTreeSet<i32>,
    pub observed_lengths: BTreeSet<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Summary {
    pub architecture: Architecture,
    pub input_entries: usize,
    pub instructions: Vec<CondensedInstruction>,
}

impl Summary {
    #[must_use]
    pub fn from_log(log: &Log) -> Self {
        let architecture = log.architecture();
        let mut condensed: BTreeMap<Vec<u8>, CondensedInstruction> = BTreeMap::new();

        for entry in &log.entries {
            let prefix_length = prefix_byte_len(&entry.raw, architecture);
            let base = entry.raw[prefix_length..].to_vec();
            let item = condensed
                .entry(base.clone())
                .or_insert_with(|| CondensedInstruction::new(base));
            item.occurrences += 1;
            item.validities.insert(entry.observation.valid);
            item.observed_lengths.insert(entry.observation.length);
            item.base_lengths
                .insert(entry.raw.len().saturating_sub(prefix_length));
            item.signals.insert(entry.observation.signal);
            item.signal_codes.insert(entry.observation.signal_code);
            if prefix_length == 0 {
                item.observed_without_prefix = true;
            } else {
                item.prefixes
                    .extend(entry.raw[..prefix_length].iter().copied());
            }
        }

        Self {
            architecture,
            input_entries: log.entries.len(),
            instructions: condensed.into_values().collect(),
        }
    }

    /// Aggregates by the first `depth` non-prefix opcode bytes.
    #[must_use]
    pub fn groups(&self, depth: usize) -> Vec<GroupSummary> {
        let mut groups: BTreeMap<Vec<u8>, GroupSummary> = BTreeMap::new();
        for instruction in &self.instructions {
            let key = instruction
                .base
                .iter()
                .take(depth.max(1))
                .copied()
                .collect::<Vec<_>>();
            let group = groups.entry(key.clone()).or_insert_with(|| GroupSummary {
                key,
                distinct_instructions: 0,
                occurrences: 0,
                signals: BTreeSet::new(),
                observed_lengths: BTreeSet::new(),
            });
            group.distinct_instructions += 1;
            group.occurrences += instruction.occurrences;
            group.signals.extend(&instruction.signals);
            group.observed_lengths.extend(&instruction.observed_lengths);
        }
        groups.into_values().collect()
    }

    #[must_use]
    pub fn render(&self, group_depth: usize, examples_per_group: usize) -> String {
        let mut output = String::new();
        let _ = writeln!(output, "OPSIFTER PROCESSOR ANALYSIS SUMMARY");
        let _ = writeln!(output, "architecture: {}", self.architecture.name());
        let _ = writeln!(output, "log entries: {}", self.input_entries);
        let _ = writeln!(
            output,
            "distinct instructions after prefix condensation: {}",
            self.instructions.len()
        );
        let _ = writeln!(output);

        for group in self.groups(group_depth) {
            let _ = writeln!(
                output,
                "{}..  distinct={} occurrences={} lengths={} signals={}",
                encode_hex(&group.key),
                group.distinct_instructions,
                group.occurrences,
                summarize_usize(&group.observed_lengths),
                summarize_i32(&group.signals),
            );
            if examples_per_group == 0 {
                continue;
            }
            for instruction in self
                .instructions
                .iter()
                .filter(|instruction| instruction.base.starts_with(&group.key))
                .take(examples_per_group)
            {
                let no_prefix = if instruction.observed_without_prefix {
                    "none"
                } else {
                    "not-observed"
                };
                let _ = writeln!(
                    output,
                    "  {} count={} prefixes={} unprefixed={} lengths={} signals={} codes={}",
                    encode_hex(&instruction.base),
                    instruction.occurrences,
                    summarize_u8_hex(&instruction.prefixes),
                    no_prefix,
                    summarize_usize(&instruction.observed_lengths),
                    summarize_i32(&instruction.signals),
                    summarize_i32(&instruction.signal_codes),
                );
            }
        }
        output
    }
}

#[derive(Debug)]
pub enum LogError {
    Io { line: usize, source: std::io::Error },
    Syntax { line: usize, message: String },
}

impl fmt::Display for LogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { line, source } => {
                write!(formatter, "failed reading log line {line}: {source}")
            }
            Self::Syntax { line, message } => {
                write!(formatter, "malformed log line {line}: {message}")
            }
        }
    }
}

impl std::error::Error for LogError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Syntax { .. } => None,
        }
    }
}

fn parse_entry(line: &str, line_number: usize) -> Result<LogEntry, LogError> {
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() != 6 {
        return syntax(
            line_number,
            format!(
                "expected 6 whitespace-separated fields, found {}",
                fields.len()
            ),
        );
    }
    let raw = decode_hex(fields[0], line_number, "instruction")?;
    if raw.len() > 16 {
        return syntax(line_number, "instruction field exceeds 16 bytes");
    }
    let valid = parse_i32(fields[1], line_number, "valid")?;
    let length = parse_i32(fields[2], line_number, "length")?;
    if !(0..=16).contains(&length) {
        return syntax(line_number, "observed length is outside 0..=16");
    }
    let full_field = fields[5]
        .strip_prefix('(')
        .and_then(|field| field.strip_suffix(')'))
        .ok_or_else(|| LogError::Syntax {
            line: line_number,
            message: "full raw instruction must be parenthesized".to_owned(),
        })?;
    let full = decode_hex(full_field, line_number, "full raw instruction")?;
    if full.len() != 16 {
        return syntax(
            line_number,
            format!("full raw instruction is {} bytes; expected 16", full.len()),
        );
    }
    let mut full_raw = [0_u8; 16];
    full_raw.copy_from_slice(&full);

    Ok(LogEntry {
        raw,
        full_raw,
        observation: Observation {
            valid: valid != 0,
            length: usize::try_from(length).expect("nonnegative observed length validated"),
            signal: parse_i32(fields[3], line_number, "signal")?,
            signal_code: parse_i32(fields[4], line_number, "signal code")?,
            fault_address: 0,
        },
    })
}

fn parse_i32(field: &str, line: usize, name: &str) -> Result<i32, LogError> {
    field.parse::<i32>().map_err(|error| LogError::Syntax {
        line,
        message: format!("invalid {name} {field:?}: {error}"),
    })
}

fn decode_hex(field: &str, line: usize, name: &str) -> Result<Vec<u8>, LogError> {
    if field.len() % 2 != 0 {
        return syntax(line, format!("{name} has an odd number of hex digits"));
    }
    field
        .as_bytes()
        .chunks_exact(2)
        .enumerate()
        .map(|(index, pair)| {
            let text = std::str::from_utf8(pair).expect("ASCII-sized byte pair");
            u8::from_str_radix(text, 16).map_err(|_| LogError::Syntax {
                line,
                message: format!("invalid {name} byte {text:?} at offset {}", index * 2),
            })
        })
        .collect()
}

fn syntax<T>(line: usize, message: impl Into<String>) -> Result<T, LogError> {
    Err(LogError::Syntax {
        line,
        message: message.into(),
    })
}

fn summarize_usize(values: &BTreeSet<usize>) -> String {
    summarize_ranges(
        values
            .iter()
            .copied()
            .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
    )
}

fn summarize_i32(values: &BTreeSet<i32>) -> String {
    summarize_ranges(values.iter().copied().map(i64::from))
}

fn summarize_ranges(values: impl Iterator<Item = i64>) -> String {
    let values = values.collect::<Vec<_>>();
    if values.is_empty() {
        return "-".to_owned();
    }
    let mut ranges = Vec::new();
    let mut start = values[0];
    let mut end = start;
    for &value in &values[1..] {
        if value == end + 1 {
            end = value;
        } else {
            ranges.push((start, end));
            start = value;
            end = value;
        }
    }
    ranges.push((start, end));
    ranges
        .into_iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn summarize_u8_hex(values: &BTreeSet<u8>) -> String {
    if values.is_empty() {
        return "-".to_owned();
    }
    values
        .iter()
        .map(|value| format!("{value:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const FIXTURE: &str = "\
# arch:        64
# processor:   fixture
90 1 1 5 2 (90000000000000000000000000000000)
6690 1 2 5 2 (66900000000000000000000000000000)
f390 1 2 5 2 (f3900000000000000000000000000000)
0f0b 1 2 4 2 (0f0b0000000000000000000000000000)
";

    #[test]
    fn parses_and_condenses_prefix_variants() {
        let log = Log::parse(Cursor::new(FIXTURE)).unwrap();
        assert_eq!(log.architecture(), Architecture::X86_64);
        assert_eq!(log.entries.len(), 4);
        let summary = Summary::from_log(&log);
        assert_eq!(summary.instructions.len(), 2);
        let nop = summary
            .instructions
            .iter()
            .find(|item| item.base == [0x90])
            .unwrap();
        assert_eq!(nop.occurrences, 3);
        assert!(nop.observed_without_prefix);
        assert_eq!(nop.prefixes, BTreeSet::from([0x66, 0xf3]));
    }

    #[test]
    fn rejects_wrong_full_raw_width_with_line_number() {
        let error = Log::parse(Cursor::new("90 1 1 5 2 (90)\n")).unwrap_err();
        assert!(error.to_string().contains("line 1"));
        assert!(error.to_string().contains("expected 16"));
    }

    #[test]
    fn renders_deterministic_group_summary() {
        let log = Log::parse(Cursor::new(FIXTURE)).unwrap();
        let rendered = Summary::from_log(&log).render(1, 1);
        assert!(rendered.contains("90..  distinct=1 occurrences=3"));
        assert!(rendered.contains("0f..  distinct=1 occurrences=1"));
    }
}
