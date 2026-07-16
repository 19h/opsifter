use std::fmt;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
use crate::instruction::Instruction;
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
use crate::record::Observation;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_x86_64;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux_x86_64::NativeExecutor;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod linux_aarch64;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use linux_aarch64::NativeExecutor;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub struct NativeExecutor;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
impl NativeExecutor {
    /// Reports that native injection is unavailable on this build target.
    ///
    /// # Errors
    ///
    /// Always returns [`ExecuteError::UnsupportedPlatform`].
    pub fn new(_allow_null_access: bool, _nx_supported: bool) -> Result<Self, ExecuteError> {
        Err(ExecuteError::UnsupportedPlatform {
            operating_system: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
        })
    }

    /// Native execution is unavailable on this build target.
    ///
    /// # Errors
    ///
    /// Always returns [`ExecuteError::UnsupportedPlatform`].
    pub fn execute(&mut self, _instruction: &Instruction) -> Result<Observation, ExecuteError> {
        Err(ExecuteError::UnsupportedPlatform {
            operating_system: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
        })
    }
}

#[derive(Debug)]
pub enum ExecuteError {
    UnsupportedPlatform {
        operating_system: &'static str,
        architecture: &'static str,
    },
    AlreadyActive,
    System {
        operation: &'static str,
        source: std::io::Error,
    },
    NullMappingDenied(std::io::Error),
}

impl fmt::Display for ExecuteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform {
                operating_system,
                architecture,
            } => write!(
                formatter,
                "native instruction injection requires Linux/x86-64 or Linux/AArch64; this build targets {operating_system}/{architecture}"
            ),
            Self::AlreadyActive => formatter.write_str(
                "a native executor is already active in this process (signal handlers are process-global)",
            ),
            Self::System { operation, source } => write!(formatter, "{operation} failed: {source}"),
            Self::NullMappingDenied(source) => write!(
                formatter,
                "mapping virtual address 0 failed ({source}); null access generally requires root and vm.mmap_min_addr=0"
            ),
        }
    }
}

impl std::error::Error for ExecuteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::System { source, .. } | Self::NullMappingDenied(source) => Some(source),
            Self::UnsupportedPlatform { .. } | Self::AlreadyActive => None,
        }
    }
}
