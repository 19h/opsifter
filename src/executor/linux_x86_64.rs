use std::arch::global_asm;
use std::io;
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use crate::executor::ExecuteError;
use crate::instruction::{Instruction, MAX_INSN_LEN};
use crate::record::Observation;

const SIGNALS: [libc::c_int; 5] = [
    libc::SIGILL,
    libc::SIGSEGV,
    libc::SIGFPE,
    libc::SIGBUS,
    libc::SIGTRAP,
];
const TRAP_FLAG: libc::greg_t = 0x100;
const JUMP_LENGTH: usize = 16;
const ALT_STACK_BYTES: usize = 64 * 1024;
// pushfq; orq $0x100,(%rsp); popfq. Enabling TF in a fall-through
// preamble ensures the following candidate—not the trampoline's JMP—is traced.
const SINGLE_STEP_PREAMBLE: [u8; 10] = [0x9c, 0x48, 0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9d];

static EXECUTOR_ACTIVE: AtomicBool = AtomicBool::new(false);
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static PACKET_ADDRESS: AtomicUsize = AtomicUsize::new(0);
static OBSERVED_LENGTH: AtomicUsize = AtomicUsize::new(0);
static OBSERVED_SIGNAL: AtomicI32 = AtomicI32::new(0);
static OBSERVED_SIGNAL_CODE: AtomicI32 = AtomicI32::new(0);
static OBSERVED_ADDRESS: AtomicUsize = AtomicUsize::new(usize::MAX);

global_asm!(
    r#"
    .text
    .p2align 4
    .global opsifter_execute_trampoline
    .type opsifter_execute_trampoline,@function
opsifter_execute_trampoline:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, opsifter_saved_rsp(%rip)
    pushfq
    popq %rax
    movq %rax, opsifter_saved_rflags(%rip)
    fxsave64 opsifter_saved_fxstate(%rip)
    movq %rdi, opsifter_exec_packet(%rip)
    movq %rsi, %rsp

    xorq %rax, %rax
    xorq %rbx, %rbx
    xorq %rcx, %rcx
    xorq %rdx, %rdx
    xorq %rsi, %rsi
    xorq %rdi, %rdi
    xorq %r8,  %r8
    xorq %r9,  %r9
    xorq %r10, %r10
    xorq %r11, %r11
    xorq %r12, %r12
    xorq %r13, %r13
    xorq %r14, %r14
    xorq %r15, %r15
    xorq %rbp, %rbp

    jmp *opsifter_exec_packet(%rip)

    .p2align 4
    .global opsifter_resume
    .type opsifter_resume,@function
opsifter_resume:
    movq opsifter_saved_rsp(%rip), %rsp
    fxrstor64 opsifter_saved_fxstate(%rip)
    pushq opsifter_saved_rflags(%rip)
    popfq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    retq

    .p2align 4
    .global opsifter_zero_null
    .type opsifter_zero_null,@function
opsifter_zero_null:
    movq %rdi, %rcx
    xorq %rax, %rax
    xorq %rdi, %rdi
    rep stosb
    retq

    .bss
    .p2align 3
opsifter_saved_rsp:
    .quad 0
opsifter_saved_rflags:
    .quad 0
opsifter_exec_packet:
    .quad 0
    .p2align 6
opsifter_saved_fxstate:
    .zero 512
    .section .note.GNU-stack,"",@progbits
"#,
    options(att_syntax)
);

unsafe extern "C" {
    fn opsifter_execute_trampoline(packet: *const u8, stack_top: *mut u8);
    fn opsifter_resume();
    fn opsifter_zero_null(length: usize);
}

pub struct NativeExecutor {
    page_size: usize,
    packet_mapping: Mapping,
    stack_mapping: Mapping,
    alternate_stack: Mapping,
    null_mapping: Option<NullMapping>,
    previous_alt_stack: libc::stack_t,
    previous_actions: [libc::sigaction; SIGNALS.len()],
    // Signal dispositions are process-global, so the executor must not move to
    // another thread or become Send/Sync by structural accident.
    _thread_bound: PhantomData<Rc<()>>,
}

impl NativeExecutor {
    /// Creates a process-exclusive native x86-64 executor.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError`] when a second executor exists, virtual memory
    /// setup fails, the alternate stack cannot be installed, signal handlers
    /// cannot be registered, or the requested address-zero mapping is denied.
    pub fn new(allow_null_access: bool, nx_supported: bool) -> Result<Self, ExecuteError> {
        if EXECUTOR_ACTIVE.swap(true, Ordering::AcqRel) {
            return Err(ExecuteError::AlreadyActive);
        }

        match Self::initialize(allow_null_access, nx_supported) {
            Ok(executor) => Ok(executor),
            Err(error) => {
                EXECUTOR_ACTIVE.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    fn initialize(allow_null_access: bool, nx_supported: bool) -> Result<Self, ExecuteError> {
        let page_size = page_size()?;
        let packet_mapping = Mapping::anonymous(
            page_size * 3,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            "mmap instruction pages",
        )?;
        packet_mapping.protect(
            0,
            page_size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )?;
        if nx_supported {
            packet_mapping.protect(page_size, page_size, libc::PROT_READ | libc::PROT_WRITE)?;
        }

        let stack_mapping = Mapping::anonymous(
            page_size * 3,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            "mmap dummy stack",
        )?;
        stack_mapping.protect(page_size, page_size, libc::PROT_READ | libc::PROT_WRITE)?;

        let alternate_stack = Mapping::anonymous(
            ALT_STACK_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            "mmap alternate signal stack",
        )?;
        let mut previous_alt_stack = unsafe { std::mem::zeroed::<libc::stack_t>() };
        let signal_stack = libc::stack_t {
            ss_sp: alternate_stack.as_ptr().cast(),
            ss_flags: 0,
            ss_size: alternate_stack.len(),
        };
        if unsafe { libc::sigaltstack(&signal_stack, &mut previous_alt_stack) } != 0 {
            return Err(system_error("sigaltstack"));
        }

        let null_mapping = if allow_null_access {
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
                unsafe {
                    libc::sigaltstack(&previous_alt_stack, ptr::null_mut());
                }
                return Err(ExecuteError::NullMappingDenied(io::Error::last_os_error()));
            }
            Some(NullMapping { length: page_size })
        } else {
            None
        };

        let mut previous_actions = unsafe {
            std::mem::MaybeUninit::<[libc::sigaction; SIGNALS.len()]>::zeroed().assume_init()
        };
        let mut installed = 0;
        for (index, &signal) in SIGNALS.iter().enumerate() {
            let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
            action.sa_sigaction = fault_handler as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            unsafe {
                libc::sigfillset(&mut action.sa_mask);
            }
            if unsafe { libc::sigaction(signal, &action, &mut previous_actions[index]) } != 0 {
                for restore in (0..installed).rev() {
                    unsafe {
                        libc::sigaction(
                            SIGNALS[restore],
                            &previous_actions[restore],
                            ptr::null_mut(),
                        );
                    }
                }
                unsafe {
                    libc::sigaltstack(&previous_alt_stack, ptr::null_mut());
                }
                return Err(system_error("sigaction"));
            }
            installed += 1;
        }

        Ok(Self {
            page_size,
            packet_mapping,
            stack_mapping,
            alternate_stack,
            null_mapping,
            previous_alt_stack,
            previous_actions,
            _thread_bound: PhantomData,
        })
    }

    /// Executes a candidate with success/fault single-step length recovery.
    ///
    /// # Errors
    ///
    /// The initialized Linux/x86-64 backend has no expected recoverable error;
    /// the `Result` keeps the cross-platform API uniform and permits future
    /// runtime backend failures to be reported without an API break.
    pub fn execute(&mut self, instruction: &Instruction) -> Result<Observation, ExecuteError> {
        if self.null_mapping.is_some() {
            unsafe {
                opsifter_zero_null(self.page_size);
            }
        }
        let boundary = self.packet_mapping.addr() + self.page_size;
        let mut final_observation = Observation::default();

        for supplied_length in 1..=MAX_INSN_LEN {
            final_observation = self.execute_with_length(instruction, supplied_length);
            if final_observation.fault_address != boundary as u64 {
                final_observation.length = supplied_length;
                return Ok(final_observation);
            }
        }

        final_observation.length = JUMP_LENGTH;
        Ok(final_observation)
    }

    fn execute_with_length(
        &mut self,
        instruction: &Instruction,
        supplied_length: usize,
    ) -> Observation {
        let candidate = unsafe {
            self.packet_mapping
                .as_ptr()
                .add(self.page_size - supplied_length)
        };
        let packet = unsafe { candidate.sub(SINGLE_STEP_PREAMBLE.len()) };
        unsafe {
            ptr::copy_nonoverlapping(
                SINGLE_STEP_PREAMBLE.as_ptr(),
                packet,
                SINGLE_STEP_PREAMBLE.len(),
            );
            ptr::copy_nonoverlapping(instruction.bytes().as_ptr(), candidate, supplied_length);
        }

        let stack_top = unsafe { self.stack_mapping.as_ptr().add(self.page_size * 2 - 16) };
        unsafe {
            ptr::write_bytes(stack_top, 0, 16);
        }
        PACKET_ADDRESS.store(candidate.addr(), Ordering::Relaxed);
        OBSERVED_LENGTH.store(0, Ordering::Relaxed);
        OBSERVED_SIGNAL.store(0, Ordering::Relaxed);
        OBSERVED_SIGNAL_CODE.store(0, Ordering::Relaxed);
        OBSERVED_ADDRESS.store(usize::MAX, Ordering::Relaxed);
        IN_FLIGHT.store(true, Ordering::Release);

        unsafe {
            opsifter_execute_trampoline(packet, stack_top);
        }

        IN_FLIGHT.store(false, Ordering::Release);
        Observation {
            valid: true,
            length: OBSERVED_LENGTH.load(Ordering::Relaxed),
            signal: OBSERVED_SIGNAL.load(Ordering::Relaxed),
            signal_code: OBSERVED_SIGNAL_CODE.load(Ordering::Relaxed),
            fault_address: OBSERVED_ADDRESS.load(Ordering::Relaxed) as u64,
        }
    }
}

impl Drop for NativeExecutor {
    fn drop(&mut self) {
        IN_FLIGHT.store(false, Ordering::Release);
        for (index, &signal) in SIGNALS.iter().enumerate() {
            unsafe {
                libc::sigaction(signal, &self.previous_actions[index], ptr::null_mut());
            }
        }
        unsafe {
            libc::sigaltstack(&self.previous_alt_stack, ptr::null_mut());
        }
        // Keep fields observably used until after signal/alt-stack restoration.
        let _ = self.alternate_stack.addr();
        EXECUTOR_ACTIVE.store(false, Ordering::Release);
    }
}

extern "C" fn fault_handler(
    signal: libc::c_int,
    signal_info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    if !IN_FLIGHT.load(Ordering::Acquire) || context.is_null() {
        unsafe {
            libc::_exit(128 + signal);
        }
    }

    let context = unsafe { &mut *context.cast::<libc::ucontext_t>() };
    let instruction_pointer = context.uc_mcontext.gregs[libc::REG_RIP as usize] as usize;
    let packet = PACKET_ADDRESS.load(Ordering::Relaxed);
    let length = instruction_pointer
        .checked_sub(packet)
        .filter(|&value| value <= MAX_INSN_LEN)
        .unwrap_or(JUMP_LENGTH);
    let address = if matches!(signal, libc::SIGSEGV | libc::SIGBUS) && !signal_info.is_null() {
        unsafe { (*signal_info).si_addr().addr() }
    } else {
        usize::MAX
    };

    OBSERVED_LENGTH.store(length, Ordering::Relaxed);
    OBSERVED_SIGNAL.store(signal, Ordering::Relaxed);
    OBSERVED_SIGNAL_CODE.store(
        if signal_info.is_null() {
            0
        } else {
            unsafe { (*signal_info).si_code }
        },
        Ordering::Relaxed,
    );
    OBSERVED_ADDRESS.store(address, Ordering::Relaxed);

    context.uc_mcontext.gregs[libc::REG_RIP as usize] =
        opsifter_resume as *const () as usize as libc::greg_t;
    context.uc_mcontext.gregs[libc::REG_EFL as usize] &= !TRAP_FLAG;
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

    fn len(&self) -> usize {
        self.length
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.as_ptr().cast(), self.length);
        }
    }
}

struct NullMapping {
    length: usize,
}

impl Drop for NullMapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(ptr::null_mut(), self.length);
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
