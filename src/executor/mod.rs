use std::fmt;

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_os = "macos", target_arch = "aarch64")
)))]
use crate::instruction::Instruction;
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_os = "macos", target_arch = "aarch64")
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

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos_aarch64;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use macos_aarch64::NativeExecutor;

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_os = "macos", target_arch = "aarch64")
)))]
pub struct NativeExecutor;

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_os = "macos", target_arch = "aarch64")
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
                "native instruction injection requires Linux/x86-64, Linux/AArch64, or macOS/AArch64; this build targets {operating_system}/{architecture}"
            ),
            Self::AlreadyActive => formatter.write_str(
                "a native executor is already active in this process (executor control state is process-global)",
            ),
            Self::System { operation, source } => write!(formatter, "{operation} failed: {source}"),
            Self::NullMappingDenied(source) => write!(
                formatter,
                "mapping virtual address 0 failed ({source}); null access requires OS policy and privileges permitting an exact address-zero mapping"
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
