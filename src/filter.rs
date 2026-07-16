use crate::instruction::{Architecture, Instruction};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Rejection {
    Opcode(&'static str),
    UserOpcode(Vec<u8>),
    Prefix(&'static str),
    StateIntegrity(&'static str),
    TooManyPrefixes { actual: usize, maximum: usize },
    DuplicatePrefix,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opcode(reason) | Self::Prefix(reason) | Self::StateIntegrity(reason) => {
                formatter.write_str(reason)
            }
            Self::UserOpcode(opcode) => {
                write!(
                    formatter,
                    "user-blacklisted opcode {}",
                    crate::instruction::encode_hex(opcode)
                )
            }
            Self::TooManyPrefixes { actual, maximum } => {
                write!(
                    formatter,
                    "prefix count {actual} exceeds configured maximum {maximum}"
                )
            }
            Self::DuplicatePrefix => formatter.write_str("duplicate instruction prefix"),
        }
    }
}

/// Candidate safety and search-space filter.
#[derive(Clone, Debug)]
pub struct CandidateFilter {
    pub architecture: Architecture,
    pub maximum_prefixes: usize,
    pub allow_duplicate_prefixes: bool,
    user_opcodes: Vec<Vec<u8>>,
}

impl CandidateFilter {
    #[must_use]
    pub fn new(architecture: Architecture) -> Self {
        Self {
            architecture,
            maximum_prefixes: 0,
            allow_duplicate_prefixes: false,
            user_opcodes: Vec::new(),
        }
    }

    /// Adds an opcode sequence matched after all recognized prefixes.
    ///
    /// # Errors
    ///
    /// Returns an error when `opcode` is empty.
    pub fn blacklist_opcode(&mut self, opcode: Vec<u8>) -> Result<(), &'static str> {
        if opcode.is_empty() {
            return Err("blacklisted opcode must contain at least one byte");
        }
        self.user_opcodes.push(opcode);
        Ok(())
    }

    #[must_use]
    pub fn evaluate(&self, instruction: &Instruction) -> Option<Rejection> {
        if self.architecture.is_x86() {
            if changes_thread_pointer(instruction, self.architecture) {
                return Some(Rejection::StateIntegrity(
                    "wrfsbase/wrgsbase would corrupt the host thread pointer",
                ));
            }
            for &(opcode, reason) in builtin_opcode_blacklist(self.architecture) {
                if instruction.starts_with_opcode(opcode, self.architecture) {
                    return Some(Rejection::Opcode(reason));
                }
            }
        } else if let Some(reason) = aarch64_state_risk(instruction) {
            return Some(Rejection::StateIntegrity(reason));
        }
        for opcode in &self.user_opcodes {
            if instruction.starts_with_opcode(opcode, self.architecture) {
                return Some(Rejection::UserOpcode(opcode.clone()));
            }
        }

        if matches!(self.architecture, Architecture::X86)
            && instruction.has_prefix(0x65, self.architecture)
        {
            return Some(Rejection::Prefix("gs prefix is unsafe in 32-bit mode"));
        }

        let prefix_count = instruction.prefix_count(self.architecture);
        if prefix_count > self.maximum_prefixes {
            return Some(Rejection::TooManyPrefixes {
                actual: prefix_count,
                maximum: self.maximum_prefixes,
            });
        }
        if !self.allow_duplicate_prefixes && instruction.has_duplicate_prefix(self.architecture) {
            return Some(Rejection::DuplicatePrefix);
        }
        None
    }
}

impl Default for CandidateFilter {
    fn default() -> Self {
        Self::new(Architecture::X86_64)
    }
}

type BlacklistEntry = (&'static [u8], &'static str);

const COMMON_BLACKLIST: &[BlacklistEntry] = &[
    (&[0x0f, 0x34], "sysenter"),
    (&[0x0f, 0xa1], "pop fs"),
    (&[0x0f, 0xa9], "pop gs"),
    (&[0x8e], "mov segment register"),
    (&[0xc8], "enter"),
    (&[0x0f, 0xb2], "lss"),
    (&[0x0f, 0xb4], "lfs"),
    (&[0x0f, 0xb5], "lgs"),
    (&[0xbc], "mov stack pointer"),
    (&[0xd1, 0xec], "shr stack pointer, 1"),
    (&[0xd1, 0xe4], "shl stack pointer, 1"),
    (&[0xd1, 0xfc], "sar stack pointer, 1"),
    (&[0xd1, 0xdc], "rcr stack pointer, 1"),
    (&[0xd1, 0xd4], "rcl stack pointer, 1"),
    (&[0xd1, 0xcc], "ror stack pointer, 1"),
    (&[0xd1, 0xc4], "rol stack pointer, 1"),
    (&[0x8d, 0xa2], "lea stack pointer"),
    (&[0xc7, 0xf8], "xbegin has no stable observed length"),
    (&[0xcd, 0x80], "int 0x80"),
    (&[0x0f, 0x05], "syscall"),
    (&[0x0f, 0xb9], "ud2-family undefined opcode"),
    (&[0x9d], "popf defeats trap-flag length recovery"),
];

const X86_64_ONLY_BLACKLIST: &[BlacklistEntry] = &[(&[0x63], "movsxd without REX prefix")];
const X86_ONLY_BLACKLIST: &[BlacklistEntry] = &[
    (&[0xc5], "lds / ambiguous VEX prefix"),
    (&[0xc4], "les / ambiguous VEX prefix"),
];

fn builtin_opcode_blacklist(
    architecture: Architecture,
) -> impl Iterator<Item = &'static BlacklistEntry> {
    COMMON_BLACKLIST.iter().chain(match architecture {
        Architecture::X86 => X86_ONLY_BLACKLIST.iter(),
        Architecture::X86_64 => X86_64_ONLY_BLACKLIST.iter(),
        Architecture::Aarch64 => [].iter(),
    })
}

fn changes_thread_pointer(instruction: &Instruction, architecture: Architecture) -> bool {
    if architecture != Architecture::X86_64 || !instruction.has_prefix(0xf3, architecture) {
        return false;
    }
    let opcode = instruction.opcode_bytes(architecture);
    let Some(&modrm) = opcode.get(2) else {
        return false;
    };
    opcode.starts_with(&[0x0f, 0xae]) && modrm & 0xc0 == 0xc0 && matches!((modrm >> 3) & 7, 2 | 3)
}

fn aarch64_state_risk(instruction: &Instruction) -> Option<&'static str> {
    let bytes: [u8; 4] = instruction.bytes()[..4]
        .try_into()
        .expect("AArch64 instruction word has four bytes");
    let word = u32::from_le_bytes(bytes);

    // SVC enters the host kernel with attacker-generated syscall arguments.
    if word & 0xffe0_001f == 0xd400_0001 {
        return Some("svc would invoke a host system call");
    }
    // MSR (register) can modify EL0-visible system state including TPIDR2_EL0,
    // SVCR, and future extension state that the trampoline cannot enumerate.
    if word & 0xfff0_0000 == 0xd510_0000 {
        return Some("msr system-register write could persist host thread state");
    }
    // MSR (immediate), including aliases such as SMSTART/SMSTOP, changes
    // PSTATE or architectural extension state beyond NZCV.
    if word & 0xfff8_f01f == 0xd500_401f {
        return Some("msr immediate could persist host process state");
    }
    // WFE/WFI can block indefinitely and therefore defeat synchronous fault
    // recovery. YIELD, SEV, SEVL, and NOP remain searchable.
    if matches!(word, 0xd503_205f | 0xd503_207f) {
        return Some("wfe/wfi can block the executor indefinitely");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blacklist_is_applied_after_prefixes() {
        let filter = CandidateFilter {
            maximum_prefixes: 1,
            ..CandidateFilter::default()
        };
        let instruction: Instruction = "660f05".parse().unwrap();
        assert_eq!(
            filter.evaluate(&instruction),
            Some(Rejection::Opcode("syscall"))
        );
    }

    #[test]
    fn zero_opcode_can_be_user_blacklisted() {
        let mut filter = CandidateFilter::default();
        filter.blacklist_opcode(vec![0]).unwrap();
        let instruction: Instruction = "0001".parse().unwrap();
        assert_eq!(
            filter.evaluate(&instruction),
            Some(Rejection::UserOpcode(vec![0]))
        );
    }

    #[test]
    fn rejects_host_thread_pointer_writes_but_not_reads() {
        let filter = CandidateFilter {
            maximum_prefixes: 1,
            ..CandidateFilter::default()
        };
        let write_fs: Instruction = "f30faed0".parse().unwrap();
        let read_fs: Instruction = "f30faec0".parse().unwrap();
        assert!(matches!(
            filter.evaluate(&write_fs),
            Some(Rejection::StateIntegrity(_))
        ));
        assert_eq!(filter.evaluate(&read_fs), None);
    }

    #[test]
    fn aarch64_rejects_syscalls_state_writes_and_waits() {
        let filter = CandidateFilter::new(Architecture::Aarch64);
        for encoding in [
            "010000d4", // svc #0
            "40d01bd5", // msr tpidr_el0, x0
            "5f2003d5", // wfe
            "7f2003d5", // wfi
        ] {
            let instruction = encoding.parse().unwrap();
            assert!(matches!(
                filter.evaluate(&instruction),
                Some(Rejection::StateIntegrity(_))
            ));
        }
        let nop: Instruction = "1f2003d5".parse().unwrap();
        assert_eq!(filter.evaluate(&nop), None);
    }
}
