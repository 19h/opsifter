use std::arch::global_asm;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::executor::ExecuteError;
use crate::instruction::{AARCH64_INSN_LEN, Instruction};
use crate::record::Observation;

const SIGNALS: [libc::c_int; 7] = [
    libc::SIGILL,
    libc::SIGSEGV,
    libc::SIGFPE,
    libc::SIGBUS,
    libc::SIGTRAP,
    libc::SIGSYS,
    libc::SIGEMT,
];
const ALT_STACK_BYTES: usize = 64 * 1024;
const FALLBACK_BREAKPOINT: u32 = 0xd420_0000;
const DIRECT_BRANCH_REACH: usize = 1 << 27;
const READY_SIGNAL: libc::c_int = libc::SIGUSR2;
const RECOVERY_SIGNAL: libc::c_int = libc::SIGUSR1;
const STEP_TIMEOUT_SIGNAL: libc::c_int = libc::SIGALRM;
const STEP_TIMEOUT: Duration = Duration::from_millis(50);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const TERMINATION_WAIT_TIMEOUT: Duration = Duration::from_secs(1);

const SETUP_OK: libc::c_int = 0;
const SETUP_PROCESS_GROUP: libc::c_int = 1;
const SETUP_ALT_STACK: libc::c_int = 2;
const SETUP_SIGNAL_HANDLER: libc::c_int = 3;
const SETUP_NULL_MAPPING: libc::c_int = 4;
const SETUP_PTRACE: libc::c_int = 5;
const SETUP_PACKET: libc::c_int = 6;
const SETUP_STACK_MAPPING: libc::c_int = 7;
const SETUP_ALT_STACK_MAPPING: libc::c_int = 8;
const SETUP_TASK_PORT: libc::c_int = 9;

const ARM_THREAD_STATE64: libc::c_int = 6;
const ARM_DEBUG_STATE64: libc::c_int = 15;
const ARM_NEON_STATE64: libc::c_int = 17;
const TASK_BOOTSTRAP_PORT: libc::c_int = 4;

const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSG_PORT_DESCRIPTOR: u32 = 0;
const MACH_SEND_MSG: u32 = 1;
const MACH_RCV_MSG: u32 = 2;
const MACH_RCV_TIMEOUT: u32 = 0x100;
const MACH_RECEIVE_TIMEOUT_MS: u32 = 5_000;
const SETUP_PIPE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DEFERRED_TRACE_STOPS: usize = 8;

static EXECUTOR_ACTIVE: AtomicBool = AtomicBool::new(false);
static RESULT_FD: AtomicI32 = AtomicI32::new(-1);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SetupPacket {
    stage: libc::c_int,
    error: libc::c_int,
    packet_address: u64,
    stack_top: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct ResultPacket {
    signal: libc::c_int,
    signal_code: libc::c_int,
    fault_address: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ArmDebugState64 {
    breakpoint_values: [u64; 16],
    breakpoint_controls: [u64; 16],
    watchpoint_values: [u64; 16],
    watchpoint_controls: [u64; 16],
    mdscr_el1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct MachMessageHeader {
    bits: u32,
    size: u32,
    remote_port: libc::mach_port_t,
    local_port: libc::mach_port_t,
    voucher_port: libc::mach_port_t,
    id: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct MachPortMessage {
    header: MachMessageHeader,
    descriptor_count: u32,
    port_name: libc::mach_port_t,
    descriptor_pad: u32,
    descriptor_bits: u32,
}

#[repr(C)]
struct MachReceiveBuffer {
    message: MachPortMessage,
    trailer: [u8; 256],
}

impl Default for MachReceiveBuffer {
    fn default() -> Self {
        Self {
            message: MachPortMessage::default(),
            trailer: [0; 256],
        }
    }
}

global_asm!(
    r#"
    .section __TEXT,__text,regular,pure_instructions
    .p2align 4
    .globl _opsifter_darwin_aarch64_zero_null
_opsifter_darwin_aarch64_zero_null:
    mov  x1, xzr
    cbz  x0, 2f
1:
    strb wzr, [x1], #1
    subs x0, x0, #1
    b.ne 1b
2:
    ret

    .p2align 4
    .globl _opsifter_darwin_aarch64_save_tpidr
_opsifter_darwin_aarch64_save_tpidr:
    mrs  x1, tpidr_el0
    adrp x0, _opsifter_darwin_aarch64_saved_tpidr@PAGE
    str  x1, [x0, _opsifter_darwin_aarch64_saved_tpidr@PAGEOFF]
    ret

    .p2align 4
    .globl _opsifter_darwin_aarch64_fault_trampoline
_opsifter_darwin_aarch64_fault_trampoline:
    adrp x3, _opsifter_darwin_aarch64_saved_tpidr@PAGE
    ldr  x3, [x3, _opsifter_darwin_aarch64_saved_tpidr@PAGEOFF]
    msr  tpidr_el0, x3
    b    _opsifter_darwin_aarch64_fault_handler

    .section __DATA,__data
    .p2align 3
_opsifter_darwin_aarch64_saved_tpidr:
    .quad 0
"#,
);

unsafe extern "C" {
    fn opsifter_darwin_aarch64_zero_null(length: usize);
    fn opsifter_darwin_aarch64_save_tpidr();
    fn opsifter_darwin_aarch64_fault_trampoline(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    );
    fn sys_icache_invalidate(start: *mut libc::c_void, length: usize);

    fn mach_port_allocate(
        task: libc::mach_port_t,
        right: u32,
        name: *mut libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn mach_port_insert_right(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
        poly: libc::mach_port_t,
        disposition: u32,
    ) -> libc::kern_return_t;
    fn mach_port_destroy(task: libc::mach_port_t, name: libc::mach_port_t) -> libc::kern_return_t;
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn mach_msg(
        message: *mut MachMessageHeader,
        option: u32,
        send_size: u32,
        receive_size: u32,
        receive_name: libc::mach_port_t,
        timeout: u32,
        notify: libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn task_get_special_port(
        task: libc::mach_port_t,
        which_port: libc::c_int,
        special_port: *mut libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn task_set_special_port(
        task: libc::mach_port_t,
        which_port: libc::c_int,
        special_port: libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn task_terminate(task: libc::mach_port_t) -> libc::kern_return_t;
    fn thread_get_state(
        thread: libc::mach_port_t,
        flavor: libc::c_int,
        state: *mut u32,
        count: *mut u32,
    ) -> libc::kern_return_t;
    fn thread_set_state(
        thread: libc::mach_port_t,
        flavor: libc::c_int,
        state: *const u32,
        count: u32,
    ) -> libc::kern_return_t;
    static mut mach_task_self_: libc::mach_port_t;
}

/// Persistent macOS/AArch64 worker controlled with Darwin `PT_STEP` and Mach
/// thread-state APIs. Candidate state is confined to the child, and every
/// kernel-exposed general and SIMD register is restored before signal delivery.
pub struct NativeExecutor {
    worker: libc::pid_t,
    command_fd: libc::c_int,
    result_fd: libc::c_int,
    task_port: libc::mach_port_t,
    thread_port: libc::mach_port_t,
    packet_address: u64,
    stack_top: u64,
    allow_null_access: bool,
}

impl NativeExecutor {
    /// Creates a process-exclusive macOS/AArch64 executor worker.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError`] when JIT memory, pipes, `fork`, tracing, Mach
    /// task/thread control, signal recovery, or worker initialization fails,
    /// or when another executor is active.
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

    #[allow(clippy::too_many_lines)]
    fn initialize(allow_null_access: bool) -> Result<Self, ExecuteError> {
        let page_size = page_size()?;
        let mut task_port_channel = MachChannel::new()?;
        let command_pipe = create_pipe("create macOS worker command pipe")?;
        let result_pipe = match create_pipe("create macOS worker result pipe") {
            Ok(pipe) => pipe,
            Err(error) => {
                close_fd(command_pipe[0]);
                close_fd(command_pipe[1]);
                return Err(error);
            }
        };

        if let Err(error) = task_port_channel.install_for_fork() {
            for fd in command_pipe.into_iter().chain(result_pipe) {
                close_fd(fd);
            }
            return Err(error);
        }

        let worker = unsafe { libc::fork() };
        if worker < 0 {
            let fork_error = system_error("fork macOS executor worker");
            let _ = task_port_channel.restore_parent();
            for fd in command_pipe.into_iter().chain(result_pipe) {
                close_fd(fd);
            }
            return Err(fork_error);
        }
        if worker == 0 {
            close_fd(command_pipe[1]);
            close_fd(result_pipe[0]);
            child_main(
                command_pipe[0],
                result_pipe[1],
                page_size,
                allow_null_access,
            );
        }

        if let Err(error) = task_port_channel.restore_parent() {
            terminate_worker(worker);
            for fd in command_pipe.into_iter().chain(result_pipe) {
                close_fd(fd);
            }
            return Err(error);
        }

        close_fd(command_pipe[0]);
        close_fd(result_pipe[1]);
        let command_fd = command_pipe[1];
        let result_fd = result_pipe[0];

        let setup = match read_value::<SetupPacket>(
            result_fd,
            "read macOS worker setup",
            SETUP_PIPE_TIMEOUT,
        ) {
            Ok(setup) => setup,
            Err(error) => {
                terminate_worker(worker);
                close_fd(command_fd);
                close_fd(result_fd);
                return Err(error);
            }
        };
        if setup.stage != SETUP_OK {
            terminate_worker(worker);
            close_fd(command_fd);
            close_fd(result_fd);
            if setup.stage == SETUP_NULL_MAPPING {
                return Err(ExecuteError::NullMappingDenied(
                    io::Error::from_raw_os_error(setup.error),
                ));
            }
            if setup.stage == SETUP_TASK_PORT {
                return Err(mach_error("send macOS executor task port", setup.error));
            }
            return Err(ExecuteError::System {
                operation: setup_operation(setup.stage),
                source: io::Error::from_raw_os_error(setup.error),
            });
        }
        if setup.packet_address == 0 || setup.stack_top == 0 {
            terminate_worker(worker);
            close_fd(command_fd);
            close_fd(result_fd);
            return Err(protocol_error(
                "validate macOS worker setup",
                "worker reported a null packet or stack address",
            ));
        }

        let task_port = match receive_task_port(task_port_channel.name) {
            Ok(port) => port,
            Err(error) => {
                terminate_worker(worker);
                close_fd(command_fd);
                close_fd(result_fd);
                return Err(error);
            }
        };
        if let Err(error) = task_port_channel.restore_child(task_port) {
            terminate_worker(worker);
            close_fd(command_fd);
            close_fd(result_fd);
            deallocate_port(task_port);
            return Err(error);
        }

        let initial_signal = match wait_for_initial_stop(worker) {
            Ok(signal) => signal,
            Err(error) => {
                terminate_worker(worker);
                close_fd(command_fd);
                close_fd(result_fd);
                deallocate_port(task_port);
                return Err(error);
            }
        };
        if initial_signal != libc::SIGSTOP {
            terminate_worker(worker);
            close_fd(command_fd);
            close_fd(result_fd);
            deallocate_port(task_port);
            return Err(unexpected_stop(
                "initialize macOS executor worker",
                initial_signal,
            ));
        }

        let thread_port = match get_only_thread(task_port) {
            Ok(port) => port,
            Err(error) => {
                terminate_worker(worker);
                close_fd(command_fd);
                close_fd(result_fd);
                deallocate_port(task_port);
                return Err(error);
            }
        };

        Ok(Self {
            worker,
            command_fd,
            result_fd,
            task_port,
            thread_port,
            packet_address: setup.packet_address,
            stack_top: setup.stack_top,
            allow_null_access,
        })
    }

    /// Executes exactly one `AArch64` instruction through Darwin `PT_STEP`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError`] on worker communication, tracing, Mach
    /// thread-state, signal, or wait-state failure.
    pub fn execute(&mut self, instruction: &Instruction) -> Result<Observation, ExecuteError> {
        match self.execute_once(instruction) {
            Ok(observation) => Ok(observation),
            Err(error) if is_worker_stall(&error) => {
                self.restart_worker()?;
                self.execute_once(instruction)
            }
            Err(error) => Err(error),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_once(&mut self, instruction: &Instruction) -> Result<Observation, ExecuteError> {
        write_all(
            self.command_fd,
            &instruction.bytes()[..AARCH64_INSN_LEN],
            "write macOS worker command",
        )?;

        let ready_signal = resume_ignoring_interrupts(libc::PT_CONTINUE, self.worker)?;
        if ready_signal != READY_SIGNAL {
            return Err(unexpected_stop(
                "prepare macOS AArch64 candidate",
                ready_signal,
            ));
        }

        let baseline_general = get_thread_state::<libc::__darwin_arm_thread_state64>(
            self.thread_port,
            ARM_THREAD_STATE64,
            "read macOS AArch64 general registers",
        )?;
        let baseline_neon = get_thread_state::<libc::__darwin_arm_neon_state64>(
            self.thread_port,
            ARM_NEON_STATE64,
            "read macOS AArch64 NEON registers",
        )?;

        let mut candidate = baseline_general;
        candidate.__x.fill(0);
        candidate.__fp = 0;
        candidate.__lr = 0;
        candidate.__sp = self.stack_top;
        candidate.__pc = self.packet_address;
        set_thread_state(
            self.thread_port,
            ARM_THREAD_STATE64,
            &candidate,
            "write macOS AArch64 candidate registers",
        )?;

        let (signal, step_timed_out) = single_step_ignoring_interrupts(self.worker)?;
        let stopped_general = get_thread_state::<libc::__darwin_arm_thread_state64>(
            self.thread_port,
            ARM_THREAD_STATE64,
            "read stopped macOS AArch64 general registers",
        )?;
        let stopped_debug = get_thread_state::<ArmDebugState64>(
            self.thread_port,
            ARM_DEBUG_STATE64,
            "read stopped macOS AArch64 debug registers",
        )?;
        clear_hardware_single_step(self.thread_port, stopped_debug)?;
        set_thread_state(
            self.thread_port,
            ARM_NEON_STATE64,
            &baseline_neon,
            "restore macOS AArch64 NEON registers",
        )?;
        set_thread_state(
            self.thread_port,
            ARM_THREAD_STATE64,
            &baseline_general,
            "restore macOS AArch64 general registers",
        )?;

        if !step_timed_out && !SIGNALS.contains(&signal) {
            return Err(unexpected_stop(
                "single-step macOS AArch64 candidate",
                signal,
            ));
        }

        let retired_without_step =
            stopped_debug.mdscr_el1 & 1 != 0 && stopped_general.__pc != self.packet_address;
        if step_timed_out || retired_without_step {
            ptrace_resume(libc::PT_CONTINUE, self.worker, 0)?;
            let recovered_signal = wait_for_recovery_stop(self.worker)?;
            if recovered_signal != RECOVERY_SIGNAL {
                return Err(unexpected_stop(
                    "recover macOS AArch64 deferred step",
                    recovered_signal,
                ));
            }
            return Ok(Observation {
                valid: true,
                length: AARCH64_INSN_LEN,
                signal: libc::SIGTRAP,
                signal_code: 0,
                fault_address: u64::MAX,
            });
        }
        ptrace_resume(libc::PT_CONTINUE, self.worker, signal)?;

        let result = read_value::<ResultPacket>(
            self.result_fd,
            "read macOS worker result",
            STOP_WAIT_TIMEOUT,
        )?;
        let recovered_signal = wait_for_recovery_stop(self.worker)?;
        if recovered_signal != RECOVERY_SIGNAL {
            return Err(unexpected_stop(
                "recover macOS AArch64 candidate",
                recovered_signal,
            ));
        }
        if result.signal != signal {
            return Err(protocol_error(
                "validate macOS worker result",
                format!(
                    "delivered signal {signal}, but signal context reported {}",
                    result.signal,
                ),
            ));
        }

        Ok(Observation {
            valid: true,
            length: AARCH64_INSN_LEN,
            signal,
            signal_code: result.signal_code,
            fault_address: if matches!(signal, libc::SIGSEGV | libc::SIGBUS) {
                result.fault_address
            } else {
                u64::MAX
            },
        })
    }

    fn restart_worker(&mut self) -> Result<(), ExecuteError> {
        self.release_worker_resources();
        let replacement = std::mem::ManuallyDrop::new(Self::initialize(self.allow_null_access)?);
        self.worker = replacement.worker;
        self.command_fd = replacement.command_fd;
        self.result_fd = replacement.result_fd;
        self.task_port = replacement.task_port;
        self.thread_port = replacement.thread_port;
        self.packet_address = replacement.packet_address;
        self.stack_top = replacement.stack_top;
        Ok(())
    }

    fn release_worker_resources(&mut self) {
        close_fd(std::mem::replace(&mut self.command_fd, -1));
        close_fd(std::mem::replace(&mut self.result_fd, -1));
        let worker = std::mem::replace(&mut self.worker, -1);
        let task_port = std::mem::replace(&mut self.task_port, 0);
        if worker > 0 {
            terminate_worker_with_task(worker, task_port);
        }
        deallocate_port(std::mem::replace(&mut self.thread_port, 0));
        deallocate_port(task_port);
        self.packet_address = 0;
        self.stack_top = 0;
    }
}

impl Drop for NativeExecutor {
    fn drop(&mut self) {
        self.release_worker_resources();
        EXECUTOR_ACTIVE.store(false, Ordering::Release);
    }
}

#[allow(clippy::too_many_lines)]
fn child_main(
    command_fd: libc::c_int,
    result_fd: libc::c_int,
    page_size: usize,
    allow_null_access: bool,
) -> ! {
    let packet_region_length = DIRECT_BRANCH_REACH
        .checked_mul(2)
        .and_then(|length| length.checked_add(page_size))
        .unwrap_or_else(|| unsafe { libc::_exit(127) });
    let packet_region = child_map(
        packet_region_length,
        libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_JIT,
        result_fd,
        SETUP_PACKET,
    );
    let packet = unsafe { packet_region.add(DIRECT_BRANCH_REACH) };
    let packet_mapping = packet;
    let stack_mapping = child_map(
        page_size * 3,
        libc::PROT_NONE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        result_fd,
        SETUP_STACK_MAPPING,
    );
    if unsafe {
        libc::mprotect(
            stack_mapping.add(page_size).cast(),
            page_size,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    } != 0
    {
        child_setup_failure(result_fd, SETUP_STACK_MAPPING);
    }
    let stack_top = unsafe { stack_mapping.add(page_size * 2 - 16) };
    let alternate_stack = child_map(
        ALT_STACK_BYTES,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        result_fd,
        SETUP_ALT_STACK_MAPPING,
    );

    if unsafe { libc::setpgid(0, 0) } != 0 {
        child_setup_failure(result_fd, SETUP_PROCESS_GROUP);
    }
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGCONT, libc::SIG_IGN);
        libc::signal(libc::SIGWINCH, libc::SIG_IGN);
    }

    let signal_stack = libc::stack_t {
        ss_sp: alternate_stack.cast(),
        ss_flags: 0,
        ss_size: ALT_STACK_BYTES,
    };
    if unsafe { libc::sigaltstack(&raw const signal_stack, ptr::null_mut()) } != 0 {
        child_setup_failure(result_fd, SETUP_ALT_STACK);
    }

    RESULT_FD.store(result_fd, Ordering::Release);
    for signal in SIGNALS {
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction =
            opsifter_darwin_aarch64_fault_trampoline as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        unsafe {
            libc::sigfillset(&raw mut action.sa_mask);
        }
        if unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) } != 0 {
            child_setup_failure(result_fd, SETUP_SIGNAL_HANDLER);
        }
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
            child_setup_failure(result_fd, SETUP_NULL_MAPPING);
        }
    }

    unsafe {
        libc::pthread_jit_write_protect_np(0);
        let fallback_breakpoint = FALLBACK_BREAKPOINT.to_le_bytes();
        for offset in (0..page_size).step_by(AARCH64_INSN_LEN) {
            ptr::copy_nonoverlapping(
                fallback_breakpoint.as_ptr(),
                packet_mapping.add(offset),
                fallback_breakpoint.len(),
            );
        }
        libc::pthread_jit_write_protect_np(1);
        sys_icache_invalidate(packet_mapping.cast(), page_size);
    }

    if unsafe { libc::ptrace(libc::PT_TRACE_ME, 0, ptr::null_mut(), 0) } != 0 {
        child_setup_failure(result_fd, SETUP_PTRACE);
    }
    if let Err(error) = send_task_port() {
        child_write_setup(
            result_fd,
            SetupPacket {
                stage: SETUP_TASK_PORT,
                error,
                ..SetupPacket::default()
            },
        );
        unsafe { libc::_exit(121) };
    }
    child_write_setup(
        result_fd,
        SetupPacket {
            stage: SETUP_OK,
            error: 0,
            packet_address: packet.addr() as u64,
            stack_top: stack_top.addr() as u64,
        },
    );
    unsafe {
        libc::raise(libc::SIGSTOP);
    }

    loop {
        let mut candidate = [0_u8; AARCH64_INSN_LEN];
        match child_read_exact(command_fd, &mut candidate) {
            ChildRead::Complete => {}
            ChildRead::Eof => unsafe { libc::_exit(0) },
            ChildRead::Error => unsafe { libc::_exit(124) },
        }
        if allow_null_access {
            unsafe {
                opsifter_darwin_aarch64_zero_null(page_size);
            }
        }
        unsafe {
            ptr::write_bytes(stack_mapping.add(page_size), 0, page_size);
            libc::pthread_jit_write_protect_np(0);
            ptr::copy_nonoverlapping(candidate.as_ptr(), packet, candidate.len());
            libc::pthread_jit_write_protect_np(1);
            sys_icache_invalidate(packet.cast(), candidate.len());
            opsifter_darwin_aarch64_save_tpidr();
            libc::raise(READY_SIGNAL);
            libc::raise(RECOVERY_SIGNAL);
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn opsifter_darwin_aarch64_fault_handler(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    if info.is_null() {
        unsafe { libc::_exit(125) };
    }
    let result = ResultPacket {
        signal,
        signal_code: unsafe { (*info).si_code },
        fault_address: unsafe { (*info).si_addr() as usize as u64 },
    };
    let result_fd = RESULT_FD.load(Ordering::Acquire);
    let written = unsafe {
        libc::write(
            result_fd,
            ptr::from_ref(&result).cast(),
            std::mem::size_of::<ResultPacket>(),
        )
    };
    if written != isize::try_from(std::mem::size_of::<ResultPacket>()).unwrap_or(-1) {
        unsafe { libc::_exit(126) };
    }
}

struct MachChannel {
    name: libc::mach_port_t,
    previous_bootstrap: libc::mach_port_t,
    installed: bool,
}

impl MachChannel {
    fn new() -> Result<Self, ExecuteError> {
        let task = unsafe { mach_task_self_ };
        let mut name = 0;
        let allocate = unsafe { mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &raw mut name) };
        if allocate != 0 {
            return Err(mach_error("allocate macOS task-port channel", allocate));
        }
        let insert = unsafe { mach_port_insert_right(task, name, name, MACH_MSG_TYPE_MAKE_SEND) };
        if insert != 0 {
            unsafe {
                mach_port_destroy(task, name);
            }
            return Err(mach_error("create macOS task-port send right", insert));
        }

        let mut previous_bootstrap = 0;
        let get = unsafe {
            task_get_special_port(task, TASK_BOOTSTRAP_PORT, &raw mut previous_bootstrap)
        };
        if get != 0 {
            unsafe {
                mach_port_destroy(task, name);
            }
            return Err(mach_error("read macOS bootstrap port", get));
        }

        Ok(Self {
            name,
            previous_bootstrap,
            installed: false,
        })
    }

    fn install_for_fork(&mut self) -> Result<(), ExecuteError> {
        let result =
            unsafe { task_set_special_port(mach_task_self_, TASK_BOOTSTRAP_PORT, self.name) };
        if result != 0 {
            return Err(mach_error("install macOS task-port channel", result));
        }
        self.installed = true;
        Ok(())
    }

    fn restore_parent(&mut self) -> Result<(), ExecuteError> {
        if !self.installed {
            return Ok(());
        }
        let result = unsafe {
            task_set_special_port(
                mach_task_self_,
                TASK_BOOTSTRAP_PORT,
                self.previous_bootstrap,
            )
        };
        if result != 0 {
            return Err(mach_error("restore macOS bootstrap port", result));
        }
        self.installed = false;
        Ok(())
    }

    fn restore_child(&self, child_task: libc::mach_port_t) -> Result<(), ExecuteError> {
        let result = unsafe {
            task_set_special_port(child_task, TASK_BOOTSTRAP_PORT, self.previous_bootstrap)
        };
        if result == 0 {
            Ok(())
        } else {
            Err(mach_error("restore macOS worker bootstrap port", result))
        }
    }
}

impl Drop for MachChannel {
    fn drop(&mut self) {
        let _ = self.restore_parent();
        let task = unsafe { mach_task_self_ };
        deallocate_port(self.previous_bootstrap);
        unsafe {
            mach_port_destroy(task, self.name);
        }
    }
}

fn send_task_port() -> Result<(), libc::kern_return_t> {
    let mut channel = 0;
    let get =
        unsafe { task_get_special_port(mach_task_self_, TASK_BOOTSTRAP_PORT, &raw mut channel) };
    if get != 0 {
        return Err(get);
    }
    if channel == 0 {
        return Err(4);
    }

    let mut message = MachPortMessage {
        header: MachMessageHeader {
            bits: MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
            size: u32::try_from(std::mem::size_of::<MachPortMessage>()).unwrap_or(u32::MAX),
            remote_port: channel,
            local_port: 0,
            voucher_port: 0,
            id: 0x4f50_5346,
        },
        descriptor_count: 1,
        port_name: unsafe { mach_task_self_ },
        descriptor_pad: 0,
        descriptor_bits: MACH_MSG_TYPE_COPY_SEND << 16 | MACH_MSG_PORT_DESCRIPTOR << 24,
    };
    let result = unsafe {
        mach_msg(
            &raw mut message.header,
            MACH_SEND_MSG,
            message.header.size,
            0,
            0,
            0,
            0,
        )
    };
    deallocate_port(channel);
    if result == 0 { Ok(()) } else { Err(result) }
}

fn receive_task_port(channel: libc::mach_port_t) -> Result<libc::mach_port_t, ExecuteError> {
    let mut buffer = MachReceiveBuffer::default();
    let result = unsafe {
        mach_msg(
            &raw mut buffer.message.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            u32::try_from(std::mem::size_of::<MachReceiveBuffer>()).unwrap_or(u32::MAX),
            channel,
            MACH_RECEIVE_TIMEOUT_MS,
            0,
        )
    };
    if result != 0 {
        return Err(mach_error("receive macOS worker task port", result));
    }
    let message = &buffer.message;
    if message.header.id != 0x4f50_5346
        || message.header.size as usize != std::mem::size_of::<MachPortMessage>()
        || message.descriptor_count != 1
        || message.port_name == 0
    {
        return Err(protocol_error(
            "validate macOS worker task port",
            "Mach message did not contain one valid task port",
        ));
    }
    Ok(message.port_name)
}

fn get_only_thread(task_port: libc::mach_port_t) -> Result<libc::mach_port_t, ExecuteError> {
    let mut threads = ptr::null_mut::<libc::mach_port_t>();
    let mut count = 0;
    let result = unsafe { libc::task_threads(task_port, &raw mut threads, &raw mut count) };
    if result != 0 {
        return Err(mach_error("enumerate macOS worker threads", result));
    }
    if threads.is_null() || count != 1 {
        if !threads.is_null() {
            let thread_slice = unsafe { std::slice::from_raw_parts(threads, count as usize) };
            for &thread in thread_slice {
                deallocate_port(thread);
            }
            deallocate_thread_array(threads, count);
        }
        return Err(protocol_error(
            "validate macOS worker threads",
            format!("expected one worker thread, found {count}"),
        ));
    }
    let thread = unsafe { *threads };
    deallocate_thread_array(threads, count);
    Ok(thread)
}

fn deallocate_thread_array(threads: *mut libc::mach_port_t, count: u32) {
    let bytes = usize::try_from(count)
        .unwrap_or(0)
        .saturating_mul(std::mem::size_of::<libc::mach_port_t>());
    if bytes != 0 {
        unsafe {
            libc::vm_deallocate(mach_task_self_, threads.addr(), bytes);
        }
    }
}

fn get_thread_state<T>(
    thread: libc::mach_port_t,
    flavor: libc::c_int,
    operation: &'static str,
) -> Result<T, ExecuteError> {
    let expected_count = state_word_count::<T>(operation)?;
    let mut count = expected_count;
    let mut state = unsafe { std::mem::zeroed::<T>() };
    let result = unsafe {
        thread_get_state(
            thread,
            flavor,
            (&raw mut state).cast::<u32>(),
            &raw mut count,
        )
    };
    if result != 0 {
        return Err(mach_error(operation, result));
    }
    if count != expected_count {
        return Err(protocol_error(
            operation,
            format!("kernel returned {count} state words; expected {expected_count}"),
        ));
    }
    Ok(state)
}

fn set_thread_state<T>(
    thread: libc::mach_port_t,
    flavor: libc::c_int,
    state: &T,
    operation: &'static str,
) -> Result<(), ExecuteError> {
    let count = state_word_count::<T>(operation)?;
    let result =
        unsafe { thread_set_state(thread, flavor, ptr::from_ref(state).cast::<u32>(), count) };
    if result == 0 {
        Ok(())
    } else {
        Err(mach_error(operation, result))
    }
}

fn clear_hardware_single_step(
    thread: libc::mach_port_t,
    mut debug: ArmDebugState64,
) -> Result<(), ExecuteError> {
    debug.mdscr_el1 &= !1;
    set_thread_state(
        thread,
        ARM_DEBUG_STATE64,
        &debug,
        "clear macOS AArch64 hardware single-step state",
    )
}

fn state_word_count<T>(operation: &'static str) -> Result<u32, ExecuteError> {
    let bytes = std::mem::size_of::<T>();
    if bytes % std::mem::size_of::<u32>() != 0 {
        return Err(protocol_error(
            operation,
            "thread state size is not a multiple of a natural word",
        ));
    }
    u32::try_from(bytes / std::mem::size_of::<u32>())
        .map_err(|_| protocol_error(operation, "thread state word count exceeds u32"))
}

fn create_pipe(operation: &'static str) -> Result<[libc::c_int; 2], ExecuteError> {
    let mut descriptors = [-1; 2];
    if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
        return Err(system_error(operation));
    }
    for &descriptor in &descriptors {
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            let source = io::Error::last_os_error();
            close_fd(descriptors[0]);
            close_fd(descriptors[1]);
            return Err(ExecuteError::System { operation, source });
        }
    }
    Ok(descriptors)
}

fn write_all(fd: libc::c_int, bytes: &[u8], operation: &'static str) -> Result<(), ExecuteError> {
    let mut offset = 0;
    while offset < bytes.len() {
        let result =
            unsafe { libc::write(fd, bytes.as_ptr().add(offset).cast(), bytes.len() - offset) };
        if result > 0 {
            offset += usize::try_from(result).unwrap_or(0);
            continue;
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(system_error(operation));
    }
    Ok(())
}

fn read_value<T: Copy + Default>(
    fd: libc::c_int,
    operation: &'static str,
    timeout: Duration,
) -> Result<T, ExecuteError> {
    let mut value = T::default();
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            ptr::from_mut(&mut value).cast::<u8>(),
            std::mem::size_of::<T>(),
        )
    };
    let mut offset = 0;
    let deadline = Instant::now() + timeout;
    while offset < bytes.len() {
        wait_for_readable(fd, operation, deadline, timeout)?;
        let result = unsafe {
            libc::read(
                fd,
                bytes.as_mut_ptr().add(offset).cast(),
                bytes.len() - offset,
            )
        };
        if result > 0 {
            offset += usize::try_from(result).unwrap_or(0);
            continue;
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        let source = if result == 0 {
            io::Error::new(io::ErrorKind::BrokenPipe, "worker result pipe closed")
        } else {
            io::Error::last_os_error()
        };
        return Err(ExecuteError::System { operation, source });
    }
    Ok(value)
}

fn wait_for_readable(
    fd: libc::c_int,
    operation: &'static str,
    deadline: Instant,
    timeout: Duration,
) -> Result<(), ExecuteError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(worker_stall(operation, timeout));
        }
        let milliseconds = remaining.as_millis().max(1);
        let milliseconds = i32::try_from(milliseconds).unwrap_or(i32::MAX);
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&raw mut descriptor, 1, milliseconds) };
        if result > 0 {
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(protocol_error(
                    operation,
                    "worker pipe descriptor is invalid",
                ));
            }
            return Ok(());
        }
        if result == 0 {
            return Err(worker_stall(operation, timeout));
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(system_error(operation));
        }
    }
}

enum ChildRead {
    Complete,
    Eof,
    Error,
}

fn child_read_exact(fd: libc::c_int, bytes: &mut [u8]) -> ChildRead {
    let mut offset = 0;
    while offset < bytes.len() {
        let result = unsafe {
            libc::read(
                fd,
                bytes.as_mut_ptr().add(offset).cast(),
                bytes.len() - offset,
            )
        };
        if result > 0 {
            offset += usize::try_from(result).unwrap_or(0);
            continue;
        }
        if result == 0 {
            return if offset == 0 {
                ChildRead::Eof
            } else {
                ChildRead::Error
            };
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return ChildRead::Error;
        }
    }
    ChildRead::Complete
}

fn child_write_setup(fd: libc::c_int, setup: SetupPacket) {
    let result = unsafe {
        libc::write(
            fd,
            ptr::from_ref(&setup).cast(),
            std::mem::size_of::<SetupPacket>(),
        )
    };
    if result != isize::try_from(std::mem::size_of::<SetupPacket>()).unwrap_or(-1) {
        unsafe { libc::_exit(123) };
    }
}

fn child_setup_failure(fd: libc::c_int, stage: libc::c_int) -> ! {
    let error = io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO);
    child_write_setup(
        fd,
        SetupPacket {
            stage,
            error,
            ..SetupPacket::default()
        },
    );
    unsafe { libc::_exit(121) }
}

fn child_map(
    length: usize,
    protection: libc::c_int,
    flags: libc::c_int,
    result_fd: libc::c_int,
    stage: libc::c_int,
) -> *mut u8 {
    let address = unsafe { libc::mmap(ptr::null_mut(), length, protection, flags, -1, 0) };
    if address == libc::MAP_FAILED {
        child_setup_failure(result_fd, stage);
    }
    address.cast()
}

fn ptrace_resume(
    request: libc::c_int,
    worker: libc::pid_t,
    signal: libc::c_int,
) -> Result<(), ExecuteError> {
    let current_pc = ptr::dangling_mut::<libc::c_char>();
    if unsafe { libc::ptrace(request, worker, current_pc, signal) } != 0 {
        return Err(system_error("resume macOS executor worker with ptrace"));
    }
    Ok(())
}

fn wait_for_initial_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    loop {
        let signal = wait_for_stop(worker)?;
        if !is_scanner_control_signal(signal) {
            return Ok(signal);
        }
        ptrace_resume(libc::PT_CONTINUE, worker, 0)?;
    }
}

fn resume_ignoring_interrupts(
    request: libc::c_int,
    worker: libc::pid_t,
) -> Result<libc::c_int, ExecuteError> {
    loop {
        ptrace_resume(request, worker, 0)?;
        let signal = wait_for_stop(worker)?;
        if !is_scanner_control_signal(signal) {
            return Ok(signal);
        }
    }
}

fn single_step_ignoring_interrupts(
    worker: libc::pid_t,
) -> Result<(libc::c_int, bool), ExecuteError> {
    loop {
        ptrace_resume(libc::PT_STEP, worker, 0)?;
        let signal = wait_for_step_stop(worker)?;
        if signal == STEP_TIMEOUT_SIGNAL {
            return Ok((signal, true));
        }
        if !is_scanner_control_signal(signal) {
            return Ok((signal, false));
        }
    }
}

fn wait_for_recovery_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    let mut deferred_trace_stops = 0;
    wait_for_recovery_boundary(worker, RECOVERY_SIGNAL, &mut deferred_trace_stops)
}

fn wait_for_recovery_boundary(
    worker: libc::pid_t,
    expected_signal: libc::c_int,
    deferred_trace_stops: &mut usize,
) -> Result<libc::c_int, ExecuteError> {
    loop {
        let signal = wait_for_stop(worker)?;
        if signal == expected_signal {
            return Ok(signal);
        }
        if signal == libc::SIGTRAP && *deferred_trace_stops < MAX_DEFERRED_TRACE_STOPS {
            *deferred_trace_stops += 1;
        } else if !is_scanner_control_signal(signal) {
            return Ok(signal);
        }
        ptrace_resume(libc::PT_CONTINUE, worker, 0)?;
    }
}

fn is_scanner_control_signal(signal: libc::c_int) -> bool {
    matches!(
        signal,
        libc::SIGINT | libc::SIGCONT | libc::SIGWINCH | STEP_TIMEOUT_SIGNAL
    )
}

fn wait_for_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    let deadline = Instant::now() + STOP_WAIT_TIMEOUT;
    loop {
        if let Some(signal) = try_wait_for_stop(worker)? {
            return Ok(signal);
        }
        if Instant::now() >= deadline {
            return Err(worker_stall(
                "wait for macOS executor stop",
                STOP_WAIT_TIMEOUT,
            ));
        }
        stop_poll_pause();
    }
}

fn wait_for_step_stop(worker: libc::pid_t) -> Result<libc::c_int, ExecuteError> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        if let Some(signal) = try_wait_for_stop(worker)? {
            return Ok(signal);
        }
        if Instant::now() >= deadline {
            if unsafe { libc::kill(worker, STEP_TIMEOUT_SIGNAL) } != 0 {
                return Err(system_error("interrupt stalled macOS AArch64 step"));
            }
            return wait_for_stop(worker);
        }
        stop_poll_pause();
    }
}

fn try_wait_for_stop(worker: libc::pid_t) -> Result<Option<libc::c_int>, ExecuteError> {
    let mut status = 0;
    loop {
        let result =
            unsafe { libc::waitpid(worker, &raw mut status, libc::WUNTRACED | libc::WNOHANG) };
        if result == 0 {
            return Ok(None);
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if result != worker {
            return Err(system_error("waitpid macOS executor worker"));
        }
        break;
    }
    if libc::WIFSTOPPED(status) {
        return Ok(Some(libc::WSTOPSIG(status)));
    }
    let detail = if libc::WIFEXITED(status) {
        format!("worker exited with status {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("worker died from signal {}", libc::WTERMSIG(status))
    } else {
        format!("unexpected wait status {status:#x}")
    };
    Err(protocol_error("wait for macOS executor stop", detail))
}

fn stop_poll_pause() {
    unsafe {
        libc::usleep(10);
    }
}

fn setup_operation(stage: libc::c_int) -> &'static str {
    match stage {
        SETUP_PROCESS_GROUP => "isolate macOS executor process group",
        SETUP_ALT_STACK => "install macOS executor alternate signal stack",
        SETUP_SIGNAL_HANDLER => "install macOS executor signal handler",
        SETUP_PTRACE => "enable macOS executor tracing",
        SETUP_PACKET => "map macOS MAP_JIT instruction packet",
        SETUP_STACK_MAPPING => "map macOS executor worker stack",
        SETUP_ALT_STACK_MAPPING => "map macOS executor alternate signal stack",
        SETUP_TASK_PORT => "send macOS executor task port",
        _ => "initialize macOS executor worker",
    }
}

fn unexpected_stop(operation: &'static str, signal: libc::c_int) -> ExecuteError {
    protocol_error(operation, format!("worker stopped with signal {signal}"))
}

fn protocol_error(operation: &'static str, detail: impl Into<String>) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::new(io::ErrorKind::InvalidData, detail.into()),
    }
}

fn worker_stall(operation: &'static str, timeout: Duration) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "worker response was not observable before the {} ms deadline",
                timeout.as_millis()
            ),
        ),
    }
}

fn is_worker_stall(error: &ExecuteError) -> bool {
    matches!(
        error,
        ExecuteError::System { source, .. } if source.kind() == io::ErrorKind::TimedOut
    )
}

fn terminate_worker_with_task(worker: libc::pid_t, task_port: libc::mach_port_t) {
    if task_port != 0 {
        unsafe {
            task_terminate(task_port);
        }
    }
    terminate_worker(worker);
}

fn terminate_worker(worker: libc::pid_t) {
    let current_pc = ptr::dangling_mut::<libc::c_char>();
    unsafe {
        if libc::ptrace(libc::PT_KILL, worker, current_pc, 0) != 0 {
            libc::kill(worker, libc::SIGKILL);
            libc::ptrace(libc::PT_CONTINUE, worker, current_pc, libc::SIGKILL);
        }
    }
    let deadline = Instant::now() + TERMINATION_WAIT_TIMEOUT;
    loop {
        let result = unsafe { libc::waitpid(worker, ptr::null_mut(), libc::WNOHANG) };
        if result == worker
            || (result < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            break;
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        stop_poll_pause();
    }
}

fn deallocate_port(port: libc::mach_port_t) {
    if port != 0 {
        unsafe {
            mach_port_deallocate(mach_task_self_, port);
        }
    }
}

fn close_fd(fd: libc::c_int) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn page_size() -> Result<usize, ExecuteError> {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let size = usize::try_from(size).map_err(|_| system_error("sysconf(_SC_PAGESIZE)"))?;
    if size == 0 {
        return Err(protocol_error(
            "sysconf(_SC_PAGESIZE)",
            "reported a zero page size",
        ));
    }
    Ok(size)
}

fn system_error(operation: &'static str) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::last_os_error(),
    }
}

fn mach_error(operation: &'static str, code: libc::kern_return_t) -> ExecuteError {
    ExecuteError::System {
        operation,
        source: io::Error::other(format!("Mach kernel return {code:#x}")),
    }
}
