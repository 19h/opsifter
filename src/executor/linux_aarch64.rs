use std::arch::global_asm;
use std::io;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::executor::ExecuteError;
use crate::instruction::{AARCH64_INSN_LEN, Instruction};
use crate::record::Observation;

const NT_PRSTATUS: usize = 1;
const NT_PRFPREG: usize = 2;
const NT_ARM_TLS: usize = 0x401;
const NT_ARM_SVE: usize = 0x405;
const NT_ARM_TAGGED_ADDR_CTRL: usize = 0x409;
const NT_ARM_PAC_ENABLED_KEYS: usize = 0x40a;
const NT_ARM_SSVE: usize = 0x40b;
const NT_ARM_ZA: usize = 0x40c;
const NT_ARM_ZT: usize = 0x40d;
const NT_ARM_FPMR: usize = 0x40e;
const NT_ARM_POE: usize = 0x40f;
const NT_ARM_GCS: usize = 0x410;
const MAX_EXTENSION_REGSET_BYTES: usize = 256 * 1024;

static EXECUTOR_ACTIVE: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct UserPtRegs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

global_asm!(
    r#"
    .text
    .p2align 4
    .global opsifter_aarch64_clear_cache
    .type opsifter_aarch64_clear_cache,%function
opsifter_aarch64_clear_cache:
    mrs  x2, ctr_el0
    ubfx x3, x2, #16, #4
    mov  x4, #4
    lsl  x3, x4, x3
    sub  x4, x3, #1
    bic  x5, x0, x4
1:
    dc   cvau, x5
    add  x5, x5, x3
    cmp  x5, x1
    b.lo 1b
    dsb  ish
    ubfx x3, x2, #0, #4
    mov  x4, #4
    lsl  x3, x4, x3
    sub  x4, x3, #1
    bic  x5, x0, x4
2:
    ic   ivau, x5
    add  x5, x5, x3
    cmp  x5, x1
    b.lo 2b
    dsb  ish
    isb
    ret

    .p2align 4
    .global opsifter_aarch64_zero_null
    .type opsifter_aarch64_zero_null,%function
opsifter_aarch64_zero_null:
    mov  x1, xzr
    cbz  x0, 2f
1:
    strb wzr, [x1], #1
    subs x0, x0, #1
    b.ne 1b
2:
    ret
    .section .note.GNU-stack,"",%progbits
"#
);

unsafe extern "C" {
    fn opsifter_aarch64_clear_cache(start: *const u8, end: *const u8);
    fn opsifter_aarch64_zero_null(length: usize);
}

/// Persistent Linux/AArch64 worker controlled through `ptrace` hardware
/// single-step. Candidate state is confined to the child; the parent restores
/// all kernel-exposed architectural regsets before allowing the worker to
/// re-enter its command loop.
pub struct NativeExecutor {
    page_size: usize,
    packet_mapping: Mapping,
    stack_mapping: Mapping,
    worker: libc::pid_t,
    command_fd: libc::c_int,
    extension_state: Option<Vec<RegsetSnapshot>>,
}

impl NativeExecutor {
    /// Creates a process-exclusive Linux/AArch64 executor worker.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError`] when memory, pipe, fork, `ptrace`, or worker
    /// initialization fails, or when another executor is active.
    pub fn new(allow_null_access: bool, _nx_supported: bool) -> Result<Self, ExecuteError> {
        if EXECUTOR_ACTIVE.swap(true, Ordering::AcqRel) {
            return Err(ExecuteError::AlreadyActive);
        }
        match Self::initialize(allow_null_access) {
            Ok(executor) => Ok(executor),
            Err(error) => {
                EXECUTOR_ACTIVE.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    fn initialize(allow_null_access: bool) -> Result<Self, ExecuteError> {
        let page_size = page_size()?;
        let packet_mapping = Mapping::anonymous(
            page_size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            "mmap shared instruction page",
        )?;
        let stack_mapping = Mapping::anonymous(
            page_size * 3,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            "mmap worker stack",
        )?;
        stack_mapping.protect(page_size, page_size, libc::PROT_READ | libc::PROT_WRITE)?;

        let mut pipe_fds = [-1; 2];
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(system_error("pipe2"));
        }
        let worker = unsafe { libc::fork() };
        if worker < 0 {
            close_fd(pipe_fds[0]);
            close_fd(pipe_fds[1]);
            return Err(system_error("fork"));
        }
        if worker == 0 {
            close_fd(pipe_fds[1]);
            child_main(
                pipe_fds[0],
                packet_mapping.as_ptr(),
                page_size,
                allow_null_access,
            );
        }

        close_fd(pipe_fds[0]);
        match wait_for_initial_stop(worker) {
            Ok(signal) if signal == libc::SIGSTOP => Ok(Self {
                page_size,
                packet_mapping,
                stack_mapping,
                worker,
                command_fd: pipe_fds[1],
                extension_state: None,
            }),
            Ok(signal) => {
                terminate_worker(worker);
                close_fd(pipe_fds[1]);
                Err(ExecuteError::System {
                    operation: "initialize AArch64 ptrace worker",
                    source: io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("worker stopped with unexpected signal {signal}"),
                    ),
                })
            }
            Err(error) => {
                terminate_worker(worker);
                close_fd(pipe_fds[1]);
                Err(error)
            }
        }
    }

    /// Executes exactly one `AArch64` instruction through `PTRACE_SINGLESTEP`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError`] on worker communication, `ptrace`, regset, or
    /// wait-state failure.
    pub fn execute(&mut self, instruction: &Instruction) -> Result<Observation, ExecuteError> {
        let packet = self.packet_mapping.as_ptr();
        unsafe {
            ptr::copy_nonoverlapping(instruction.bytes().as_ptr(), packet, AARCH64_INSN_LEN);
        }
        write_byte(self.command_fd)?;
        let ready_signal = resume_ignoring_interrupts(libc::PTRACE_CONT, self.worker)?;
        if ready_signal != libc::SIGSTOP {
            return Err(unexpected_stop("prepare AArch64 candidate", ready_signal));
        }

        let baseline = get_general_registers(self.worker)?;
        if self.extension_state.is_none() {
            self.extension_state = Some(capture_extension_state(self.worker)?);
        }
        let mut candidate = baseline;
        candidate.regs.fill(0);
        candidate.sp = (self.stack_mapping.addr() + self.page_size * 2 - 16) as u64;
        candidate.pc = self.packet_mapping.addr() as u64;
        set_general_registers(self.worker, &candidate)?;

        let signal = resume_ignoring_interrupts(libc::PTRACE_SINGLESTEP, self.worker)?;
        let signal_info = get_signal_info(self.worker)?;
        let fault_address = if matches!(signal, libc::SIGSEGV | libc::SIGBUS) {
            unsafe { signal_info.si_addr() as usize as u64 }
        } else {
            u64::MAX
        };

        set_general_registers(self.worker, &baseline)?;
        if let Some(regsets) = &self.extension_state {
            restore_extension_state(self.worker, regsets)?;
        }

        Ok(Observation {
            valid: true,
            length: AARCH64_INSN_LEN,
            signal,
            signal_code: signal_info.si_code,
            fault_address,
        })
    }
}

impl Drop for NativeExecutor {
    fn drop(&mut self) {
        close_fd(self.command_fd);
        terminate_worker(self.worker);
        EXECUTOR_ACTIVE.store(false, Ordering::Release);
    }
}

fn child_main(
    command_fd: libc::c_int,
    packet: *mut u8,
    page_size: usize,
    allow_null_access: bool,
) -> ! {
    unsafe {
        if libc::setpgid(0, 0) != 0 {
            libc::_exit(113);
        }
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGCONT, libc::SIG_IGN);
        libc::signal(libc::SIGWINCH, libc::SIG_IGN);
    }
    if allow_null_access {
        let address = unsafe {
            libc::mmap(
                ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            unsafe { libc::_exit(111) };
        }
    }
    if unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            ptr::null_mut::<libc::c_void>(),
            ptr::null_mut::<libc::c_void>(),
        )
    } != 0
    {
        unsafe { libc::_exit(112) };
    }
    unsafe {
        libc::raise(libc::SIGSTOP);
    }

    loop {
        let mut command = 0_u8;
        let read = loop {
            let result = unsafe { libc::read(command_fd, (&raw mut command).cast(), 1) };
            if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break result;
        };
        if read != 1 {
            unsafe { libc::_exit(0) };
        }
        if allow_null_access {
            unsafe {
                opsifter_aarch64_zero_null(page_size);
            }
        }
        unsafe {
            opsifter_aarch64_clear_cache(packet, packet.add(AARCH64_INSN_LEN));
            libc::raise(libc::SIGSTOP);
        }
    }
}

#[derive(Debug)]
struct RegsetSnapshot {
    note: usize,
    bytes: Vec<u8>,
}

fn capture_extension_state(worker: libc::pid_t) -> Result<Vec<RegsetSnapshot>, ExecuteError> {
    let definitions = [
        (NT_PRFPREG, 1024, true),
        (NT_ARM_TLS, 16, true),
        (NT_ARM_SVE, MAX_EXTENSION_REGSET_BYTES, false),
        (NT_ARM_TAGGED_ADDR_CTRL, 16, false),
        (NT_ARM_PAC_ENABLED_KEYS, 16, false),
        (NT_ARM_SSVE, MAX_EXTENSION_REGSET_BYTES, false),
        (NT_ARM_ZA, MAX_EXTENSION_REGSET_BYTES, false),
        (NT_ARM_ZT, 1024, false),
        (NT_ARM_FPMR, 16, false),
        (NT_ARM_POE, 16, false),
        (NT_ARM_GCS, 64, false),
    ];
    let mut snapshots = Vec::new();
    for (note, capacity, required) in definitions {
        if let Some(bytes) = get_regset(worker, note, capacity, required)? {
            snapshots.push(RegsetSnapshot { note, bytes });
        }
    }
    Ok(snapshots)
}

fn restore_extension_state(
    worker: libc::pid_t,
    snapshots: &[RegsetSnapshot],
) -> Result<(), ExecuteError> {
    // Restore variable extension modes first, then the baseline FPSIMD and TLS
    // views that normal userspace depends on immediately after resumption.
    for snapshot in snapshots.iter().rev() {
        set_regset(worker, snapshot.note, &snapshot.bytes)?;
    }
    Ok(())
}

fn get_general_registers(worker: libc::pid_t) -> Result<UserPtRegs, ExecuteError> {
    let bytes = get_regset(worker, NT_PRSTATUS, std::mem::size_of::<UserPtRegs>(), true)?
        .expect("required PRSTATUS regset must be present");
    if bytes.len() != std::mem::size_of::<UserPtRegs>() {
        return Err(ExecuteError::System {
            operation: "read AArch64 general registers",
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("kernel returned {} register bytes", bytes.len()),
            ),
        });
    }
    let mut registers = UserPtRegs::default();
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&raw mut registers).cast::<u8>(),
            bytes.len(),
        );
    }
    Ok(registers)
}

fn set_general_registers(worker: libc::pid_t, registers: &UserPtRegs) -> Result<(), ExecuteError> {
    let bytes = unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref(registers).cast::<u8>(),
            std::mem::size_of::<UserPtRegs>(),
        )
    };
    set_regset(worker, NT_PRSTATUS, bytes)
}

fn get_regset(
    worker: libc::pid_t,
    note: usize,
    capacity: usize,
    required: bool,
) -> Result<Option<Vec<u8>>, ExecuteError> {
    let mut bytes = vec![0_u8; capacity];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            worker,
            note as *mut libc::c_void,
            (&raw mut vector).cast::<libc::c_void>(),
        )
    };
    if result != 0 {
        let source = io::Error::last_os_error();
        if !required
            && matches!(
                source.raw_os_error(),
                Some(libc::EINVAL | libc::EIO | libc::ENODEV)
            )
        {
            return Ok(None);
        }
        return Err(ExecuteError::System {
            operation: "PTRACE_GETREGSET",
            source,
        });
    }
    if vector.iov_len > bytes.len() {
        return Err(ExecuteError::System {
            operation: "PTRACE_GETREGSET",
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned an oversized regset",
            ),
        });
    }
    bytes.truncate(vector.iov_len);
    Ok(Some(bytes))
}

fn set_regset(worker: libc::pid_t, note: usize, bytes: &[u8]) -> Result<(), ExecuteError> {
    let mut vector = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            worker,
            note as *mut libc::c_void,
            (&raw mut vector).cast::<libc::c_void>(),
        )
    };
    if result != 0 {
        return Err(system_error("PTRACE_SETREGSET"));
    }
    Ok(())
}

fn get_signal_info(worker: libc::pid_t) -> Result<libc::siginfo_t, ExecuteError> {
    let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETSIGINFO,
            worker,
            ptr::null_mut::<libc::c_void>(),
            (&raw mut info).cast::<libc::c_void>(),
        )
    };
    if result != 0 {
        return Err(system_error("PTRACE_GETSIGINFO"));
    }
    Ok(info)
}

fn ptrace_simple(request: libc::c_uint, worker: libc::pid_t) -> Result<(), ExecuteError> {
    if unsafe {
        libc::ptrace(
            request,
            worker,
            ptr::null_mut::<libc::c_void>(),
            ptr::null_mut::<libc::c_void>(),
        )
    } != 0
    {
        return Err(system_error("ptrace resume"));
    }
    Ok(())
}

fn wait_for_initial_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    loop {
        let signal = wait_for_stop(worker)?;
        if !is_scanner_control_signal(signal) {
            return Ok(signal);
        }
        ptrace_simple(libc::PTRACE_CONT, worker)?;
    }
}

fn resume_ignoring_interrupts(
    request: libc::c_uint,
    worker: libc::pid_t,
) -> Result<libc::c_int, ExecuteError> {
    loop {
        ptrace_simple(request, worker)?;
        let signal = wait_for_stop(worker)?;
        if !is_scanner_control_signal(signal) {
            return Ok(signal);
        }
    }
}

fn is_scanner_control_signal(signal: libc::c_int) -> bool {
    matches!(signal, libc::SIGINT | libc::SIGCONT | libc::SIGWINCH)
}

fn wait_for_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    let mut status = 0;
    loop {
        let result = unsafe { libc::waitpid(worker, &raw mut status, 0) };
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if result != worker {
            return Err(system_error("waitpid AArch64 worker"));
        }
        break;
    }
    if libc::WIFSTOPPED(status) {
        return Ok(libc::WSTOPSIG(status));
    }
    let detail = if libc::WIFEXITED(status) {
        format!("worker exited with status {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("worker died from signal {}", libc::WTERMSIG(status))
    } else {
        format!("unexpected wait status {status:#x}")
    };
    Err(ExecuteError::System {
        operation: "wait for AArch64 worker stop",
        source: io::Error::new(io::ErrorKind::BrokenPipe, detail),
    })
}

fn write_byte(fd: libc::c_int) -> Result<(), ExecuteError> {
    let command = 1_u8;
    loop {
        let result = unsafe { libc::write(fd, std::ptr::from_ref(&command).cast(), 1) };
        if result == 1 {
            return Ok(());
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(system_error("write AArch64 worker command"));
    }
}

fn unexpected_stop(operation: &'static str, signal: libc::c_int) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::new(
            io::ErrorKind::InvalidData,
            format!("worker stopped with signal {signal}"),
        ),
    }
}

fn terminate_worker(worker: libc::pid_t) {
    unsafe {
        libc::kill(worker, libc::SIGKILL);
        libc::waitpid(worker, ptr::null_mut(), 0);
    }
}

fn close_fd(fd: libc::c_int) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

struct Mapping {
    pointer: NonNull<u8>,
    length: usize,
}

impl Mapping {
    fn anonymous(
        length: usize,
        protection: libc::c_int,
        flags: libc::c_int,
        operation: &'static str,
    ) -> Result<Self, ExecuteError> {
        let address = unsafe { libc::mmap(ptr::null_mut(), length, protection, flags, -1, 0) };
        if address == libc::MAP_FAILED {
            return Err(system_error(operation));
        }
        let pointer = NonNull::new(address.cast()).ok_or_else(|| ExecuteError::System {
            operation,
            source: io::Error::new(io::ErrorKind::OutOfMemory, "mmap returned address zero"),
        })?;
        Ok(Self { pointer, length })
    }

    fn protect(
        &self,
        offset: usize,
        length: usize,
        protection: libc::c_int,
    ) -> Result<(), ExecuteError> {
        let address = unsafe { self.as_ptr().add(offset) };
        if unsafe { libc::mprotect(address.cast(), length, protection) } != 0 {
            return Err(system_error("mprotect"));
        }
        Ok(())
    }

    fn as_ptr(&self) -> *mut u8 {
        self.pointer.as_ptr()
    }

    fn addr(&self) -> usize {
        self.as_ptr().addr()
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.as_ptr().cast(), self.length);
        }
    }
}

fn page_size() -> Result<usize, ExecuteError> {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let size = usize::try_from(size).map_err(|_| system_error("sysconf(_SC_PAGESIZE)"))?;
    if size == 0 {
        return Err(ExecuteError::System {
            operation: "sysconf(_SC_PAGESIZE)",
            source: io::Error::new(io::ErrorKind::InvalidData, "reported a zero page size"),
        });
    }
    Ok(size)
}

fn system_error(operation: &'static str) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::last_os_error(),
    }
}
