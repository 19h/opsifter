# opsifter

`opsifter` is a Rust port and multi-ISA extension of
[sandsifter](https://github.com/xoreaxeaxeax/sandsifter/tree/8375e6123d093629e3e4437d7903839fd0742c2a).
It systematically generates native instructions, executes them one at a time,
and compares the hardware result with the strict semantic-lifting result from a
pinned [Hex-Rays rax](https://github.com/HexRaysSA/rax) Git submodule. The
scanner supports native execution on Linux/x86-64, Linux/AArch64, and Apple
Silicon macOS hosts. Decode, generation, log parsing, and summarization also
build on other development hosts.

The port retains the original scan predicates, search families, prefix and
opcode filters, text-log shape, progress persistence, process parallelism, and
full-screen scanner layout. It adds a complete mutation-driven
quality-diversity search, an AArch64 native executor, deterministic evolutionary
checkpoints, APX REX2 prefix handling, and structured AArch64 rendering.

## Build

`rax` is an in-tree path dependency backed by a Git submodule. No sibling
checkout is required:

```text
opsifter/
├── Cargo.toml
└── vendor/
    └── rax/
```

Build with Rust 1.85 or later:

```sh
cd ~/dev/opsifter
git submodule update --init --recursive
cargo build --release
```

On macOS, replace the release binary's existing signature with an ad-hoc
signature carrying the hardened-runtime JIT entitlement:

```sh
./scripts/macos-adhoc-sign-jit.sh target/release/opsifter
```

The helper enables the hardened-runtime signature flag, embeds
`com.apple.security.cs.allow-jit=true`, and verifies the resulting signature
and entitlement. It requires macOS and Apple's `/usr/bin/codesign` tool.

The crate declares two direct dependencies: `libc` and `rax`. `rax` is built
with its default Cargo features disabled; no alternate x86 decoder such as
iced-x86, Capstone, or `ndisasm` is used.

## Quick start

Classify an x86-64 or little-endian AArch64 instruction with `rax`:

```sh
cargo run --release -- decode --arch x86_64 90
cargo run --release -- decode --arch aarch64 1f2003d5
```

Preview a deterministic driven stream without native execution:

```sh
cargo run --release -- generate \
  --arch aarch64 --mode driven --seed 1 --count 32
```

Run a bounded native scan on a matching native host:

```sh
cargo run --release -- scan \
  --arch aarch64 --unk --len --dis --ill \
  --mode tunnel --limit 100000 --sync --output data/log
```

Run the mutation-driven search with a durable checkpoint:

```sh
cargo run --release -- scan \
  --arch x86_64 --unk --len --dis --ill --mode driven \
  --population 256 --elites 32 --tournament 4 \
  --crossover-per-mille 350 --mutations 4 \
  --duplicate-window 65536 --seed 1 \
  --evolution-save data/evolution.chk --output data/driven.log
```

Resume it with the exact same evolutionary domain and state:

```sh
cargo run --release -- scan \
  --arch x86_64 --unk --len --dis --ill --mode driven \
  --evolution-load data/evolution.chk \
  --evolution-save data/evolution.chk --output data/driven-resumed.log
```

Summarize an `opsifter` or compatible sandsifter text log:

```sh
cargo run --release -- summarize data/log --group-depth 1 --examples 3
```

Run `opsifter help` or `opsifter scan --help` for the complete CLI contract.

## Search modes

- `brute` increments the configured byte space up to the selected brute depth.
- `random` samples the configured instruction interval deterministically from
  the seed.
- `tunnel` descends into candidate suffixes when observed length or signal
  changes expose a boundary.
- `driven` is the built-in mutation-driven quality-diversity algorithm. It uses
  hardware/rax phenotypes, structured mutations, tournament selection,
  crossover, adaptive mutation rewards, a behavior archive, and bounded genome
  deduplication.
- `directed` consumes exactly 15 bytes per x86-64 candidate or 4 bytes per
  AArch64 candidate from standard input. It is distinct from `driven`.

The driven algorithm and checkpoint invariants are specified in
[`docs/EVOLUTION.md`](docs/EVOLUTION.md).

## Scan predicates

At least one predicate is required:

- `--unk`: hardware execution does not raise `SIGILL`, while strict `rax`
  lifting does not recognize the encoding.
- `--len`: `rax` recognizes the encoding and its decoded length differs from
  the hardware-observed length.
- `--dis`: the `--len` case excluding `SIGILL` observations.
- `--ill`: `rax` recognizes the encoding and hardware raises `SIGILL`.

Strict lifting is a semantic-coverage oracle, not an independent proof of ISA
invalidity. Consequently, `--unk` includes encodings absent from current `rax`
semantic coverage as well as any genuinely undocumented hardware behavior.

## Parallel scans and persistence

`--jobs N` partitions the configured interval into exact, disjoint,
approximately equal subranges and runs one native executor per Linux or macOS
process. The global `--limit` is divided so worker limits sum exactly to the
requested count. The parent merges worker artifacts into one log. Progress,
tick, and evolution paths receive `.job-N` suffixes where per-worker state is
required.
`--range-bytes N` preserves the initial tunnel-depth metadata on each partition
start. `--core N` applies Linux CPU affinity before executor creation and is
not available on macOS.

Interactive mode and directed standard input require `--jobs 1`.

## Full-screen interface

`--ui` selects the scanner interface explicitly. On a terminal, it is selected
automatically unless `--no-ui` is present. The interface uses the original
37-row cell geometry, 50-level grayscale ramp, blue/red artifact accents,
instruction and raw-byte columns, throughput bar, artifact window, and keys:

- `p`: pause or resume
- `q`: stop and finalize the log
- `m`: cycle brute, random, tunnel, and driven modes

The rendering contract assumes UTF-8, ANSI alternate-screen and true-color
support, and at least 120 columns by 37 rows. Cell positions and color values
are deterministic; glyph rasterization, font metrics, and terminal color
management are properties of the terminal emulator. AArch64 rows use structured
`rax` operand data. The current public strict x86-64 lifting interface exposes
recognition and length but no formatted decoded instruction, so x86-64 rows use
`(rax)` and `(unk)` markers rather than a second disassembler.

## Execution model

Native scanning executes generated machine code. The x86-64 executor uses an
in-process signal and trap-flag trampoline. Both AArch64 executors use a
persistent traced child. Linux uses `PTRACE_SINGLESTEP` and discoverable regset
restoration; macOS uses Darwin `PT_STEP`, Mach thread state, a `MAP_JIT` packet,
and child signal recovery. Built-in filters exclude instruction families that
invalidate synchronous recovery or persist known host state, but they do not
constitute process or kernel isolation. See
[`docs/EXECUTION.md`](docs/EXECUTION.md) for exact state, signal, memory, and
failure boundaries.

## Compatibility boundaries

- Native execution is implemented for Linux/x86-64, Linux/AArch64, and
  macOS/AArch64. Intel macOS builds retain the portable commands but return
  `UnsupportedPlatform` for native execution.
- The macOS executor requires `MAP_JIT`. A hardened-runtime binary therefore
  needs Apple's
  [`com.apple.security.cs.allow-jit`](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-jit)
  entitlement. `scripts/macos-adhoc-sign-jit.sh` applies and verifies an ad-hoc
  hardened-runtime signature containing that entitlement; an unsigned
  development build uses the normal command-line JIT policy.
- The `x86` parser value exists for legacy log interpretation, but native
  32-bit x86 execution and strict decoding are rejected because the selected
  public `rax` path used here is x86-64-specific.
- AArch64 candidates are exactly 4 bytes in little-endian instruction-memory
  order; the remaining legacy record storage is zero-filled.
- The 44-byte raw record is field-compatible with the original injector. Its
  accidental one-byte C out-of-bounds read is defined as zero in this port.
- The textual summarizer implements deterministic prefix condensation and
  grouping. It does not invoke the original collection of external
  disassemblers or reproduce the separate curses summarizer interface.
- The all-ones exclusive-range sentinel remains excluded, matching upstream
  interval behavior.

The implementation and parity map are documented in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Verification

Portable checks:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Native executor tests are target-gated and therefore execute only on matching
Linux/x86-64, Linux/AArch64, or macOS/AArch64 hosts.
`tests/native_executor.rs` verifies successful single-step execution,
illegal-instruction recovery, repeated execution, and process exclusivity. CLI
smoke tests additionally cover bounded single-worker, multi-worker, interrupt,
checkpoint, and pseudo-terminal flows.

## Provenance

- Port baseline: sandsifter commit
  [`8375e6123d093629e3e4437d7903839fd0742c2a`](https://github.com/xoreaxeaxeax/sandsifter/tree/8375e6123d093629e3e4437d7903839fd0742c2a).
- Decoder/lifter dependency: [Hex-Rays rax](https://github.com/HexRaysSA/rax)
  commit `aa4861ddfdea0f17ef406ca3731951c35c7f1738`, pinned as the `vendor/rax`
  submodule gitlink. `.gitmodules` records the upstream URL;
  `vendor/rax.revision` records the commit and Git tree for scan-log provenance.
- Native control mechanisms follow the Linux
  [`ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html),
  [`sigaction(2)`](https://man7.org/linux/man-pages/man2/sigaction.2.html), and
  [`sched_setaffinity(2)`](https://man7.org/linux/man-pages/man2/sched_setaffinity.2.html)
  interfaces and the Linux kernel AArch64
  [SVE](https://docs.kernel.org/arch/arm64/sve.html) and
  [SME](https://docs.kernel.org/arch/arm64/sme.html) register-state ABIs.
- The macOS/AArch64 executor follows Apple's XNU implementations of Darwin
  [`ptrace`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c),
  [AArch64 single-step state](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/bsd_arm64.c),
  and [software-step exception handling](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/arm64/sleh.c).
