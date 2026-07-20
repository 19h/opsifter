#![cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]

use opsifter::{Instruction, NativeExecutor, Observation};
use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn execute(hex: &str) -> Observation {
    let instruction = hex.parse::<Instruction>().unwrap();
    NativeExecutor::new(false, true)
        .unwrap()
        .execute(&instruction)
        .unwrap()
}

#[test]
fn enforces_process_global_exclusivity_and_releases_on_drop() {
    let _guard = TEST_LOCK.lock().unwrap();
    let first = NativeExecutor::new(false, true).unwrap();
    assert!(NativeExecutor::new(false, true).is_err());
    drop(first);
    assert!(NativeExecutor::new(false, true).is_ok());
}

#[test]
fn parallel_scan_interrupts_finalize_without_orphaned_parts() {
    let _guard = TEST_LOCK.lock().unwrap();
    let architecture = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let stem = format!(
        "opsifter-sigint-regression-{}-{architecture}",
        std::process::id()
    );
    let log_path = std::env::temp_dir().join(format!("{stem}.log"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_opsifter"));
    command
        .args([
            "scan",
            "--arch",
            architecture,
            "--unk",
            "--len",
            "--dis",
            "--ill",
            "--mode",
            "random",
            "--seed",
            "37",
            "--jobs",
            "2",
            "--no-ui",
            "--output",
        ])
        .arg(&log_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    if cfg!(target_arch = "x86_64") {
        // Every genome in this interval starts with NOP. This makes the
        // orchestration test independent of emulator/virtualizer ISA gaps.
        command.args(["--start", "90", "--end", "91"]);
    } else {
        // Two safe fixed-width encodings give each AArch64 worker one exact
        // partition: ADD (immediate) and AND (immediate).
        command.args(["--start", "00040091", "--end", "00040093"]);
    }

    let mut child = command.spawn().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let process_group = -i32::try_from(child.id()).unwrap();
    assert_eq!(unsafe { libc::kill(process_group, libc::SIGINT) }, 0);

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }
            let _ = child.wait();
            panic!("parallel scan did not stop within 5 s after SIGINT");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "parallel scan status was {status}");

    let log = fs::read_to_string(&log_path).unwrap();
    assert!(
        log.lines()
            .last()
            .is_some_and(|line| line.starts_with("# final:") && line.contains("interrupted=true")),
        "missing interrupted final footer: {log}"
    );
    let part_prefix = format!("{}.part-", log_path.file_name().unwrap().to_string_lossy());
    assert!(!fs::read_dir(std::env::temp_dir()).unwrap().any(|entry| {
        entry.is_ok_and(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&part_prefix)
        })
    }));
    fs::remove_file(log_path).unwrap();
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use super::*;

    #[test]
    fn measures_nop_and_immediate_widths() {
        let _guard = TEST_LOCK.lock().unwrap();
        let nop = execute("90");
        assert_eq!(nop.length, 1);
        assert_eq!(nop.signal, libc::SIGTRAP);

        let movabs = execute("48b87856341200000000");
        assert_eq!(movabs.length, 10);
        assert_eq!(movabs.signal, libc::SIGTRAP);
    }

    #[test]
    fn distinguishes_illegal_opcode_and_taken_branch() {
        let _guard = TEST_LOCK.lock().unwrap();
        let undefined = execute("0f0b");
        assert_eq!(undefined.length, 2);
        assert_eq!(undefined.signal, libc::SIGILL);

        let branch = execute("eb00");
        assert_eq!(branch.length, 2);
        assert_eq!(branch.signal, libc::SIGTRAP);
    }

    #[test]
    fn restores_direction_flag_and_process_abi_state() {
        let _guard = TEST_LOCK.lock().unwrap();
        let set_direction = execute("fd");
        assert_eq!(set_direction.length, 1);
        assert_eq!(set_direction.signal, libc::SIGTRAP);

        let mut values = vec![3, 1, 2];
        values.sort_unstable();
        assert_eq!(values, [1, 2, 3]);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64 {
    use super::*;

    #[test]
    fn single_steps_nop_and_taken_branch() {
        let _guard = TEST_LOCK.lock().unwrap();
        let nop = execute("1f2003d5"); // nop
        assert_eq!(nop.length, 4);
        assert_eq!(nop.signal, libc::SIGTRAP);

        let branch = execute("01000014"); // b .+4
        assert_eq!(branch.length, 4);
        assert_eq!(branch.signal, libc::SIGTRAP);
    }

    #[test]
    fn distinguishes_undefined_and_breakpoint_encodings() {
        let _guard = TEST_LOCK.lock().unwrap();
        let undefined = execute("00000000"); // udf #0
        assert_eq!(undefined.length, 4);
        assert_eq!(undefined.signal, libc::SIGILL);

        let breakpoint = execute("000020d4"); // brk #0
        assert_eq!(breakpoint.length, 4);
        assert_eq!(breakpoint.signal, libc::SIGTRAP);
    }

    #[test]
    fn reports_data_abort_address_and_survives_alternating_faults() {
        let _guard = TEST_LOCK.lock().unwrap();
        let load_null: Instruction = "000040f9".parse().unwrap(); // ldr x0, [x0]
        let nop: Instruction = "1f2003d5".parse().unwrap();
        let mut executor = NativeExecutor::new(false, true).unwrap();

        for iteration in 0..256 {
            let observation = executor
                .execute(if iteration % 2 == 0 { &load_null } else { &nop })
                .unwrap();
            if iteration % 2 == 0 {
                assert!(
                    matches!(observation.signal, libc::SIGSEGV | libc::SIGBUS),
                    "iteration {iteration}: {observation:?}"
                );
                assert_eq!(observation.fault_address, 0);
            } else {
                assert_eq!(
                    observation.signal,
                    libc::SIGTRAP,
                    "iteration {iteration}: {observation:?}"
                );
                assert_eq!(observation.fault_address, u64::MAX);
            }
        }
    }

    #[test]
    fn single_steps_control_flow_after_repeated_faults() {
        let _guard = TEST_LOCK.lock().unwrap();
        let load_null: Instruction = "000040f9".parse().unwrap(); // ldr x0, [x0]
        let branches = [
            "00000014".parse::<Instruction>().unwrap(), // b .
            "ffffff15".parse().unwrap(),                // b .+(128 MiB - 4)
            "00000016".parse().unwrap(),                // b .-128 MiB
            "00001fd6".parse().unwrap(),                // br x0; x0 is zero
        ];
        let mut executor = NativeExecutor::new(false, true).unwrap();

        for iteration in 0..256 {
            let fault = executor.execute(&load_null).unwrap();
            assert!(
                matches!(fault.signal, libc::SIGSEGV | libc::SIGBUS),
                "iteration {iteration}: {fault:?}"
            );
            let branch = executor
                .execute(&branches[iteration % branches.len()])
                .unwrap();
            assert_eq!(
                branch.signal,
                libc::SIGTRAP,
                "iteration {iteration}: {branch:?}"
            );
        }
    }

    #[test]
    fn restores_stack_and_thread_pointer_state() {
        let _guard = TEST_LOCK.lock().unwrap();
        let stack = execute("1f000091"); // mov sp, x0; x0 is zero
        assert_eq!(stack.signal, libc::SIGTRAP);

        let before = unsafe { libc::pthread_self() };
        let thread_pointer = execute("40d01bd5"); // msr tpidr_el0, x0
        assert_eq!(thread_pointer.signal, libc::SIGTRAP);
        let after = unsafe { libc::pthread_self() };
        assert_eq!(before, after);
    }
}
