# Architecture and porting contract

## Component map

| Upstream component | Rust component | Status and deliberate boundary |
|---|---|---|
| `injector.c` synthesis | `instruction.rs`, `synth.rs`, `filter.rs` | Brute, random, tunnel, directed, byte ranges, prefix limits, duplicate-prefix control, blacklists, seed, core affinity, jobs, and initial range depth are implemented. Tunnel descent observes both length and signal changes. |
| `injector.c` x86 execution | `executor/linux_x86_64.rs` | Native Linux/x86-64 signal/trap-flag execution with guard pages, dummy stack, alternate signal stack, FPU restore, flags restore, and process exclusivity. |
| New AArch64 execution | `executor/linux_aarch64.rs` | Native Linux/AArch64 `ptrace` worker with hardware single step and register-state restoration. |
| New macOS execution | `executor/macos_aarch64.rs` | Native Apple Silicon worker using `MAP_JIT`, Darwin `PT_STEP`, transferred Mach task control, general/NEON restoration, signal recovery, bounded branch targets, and stalled-worker replacement. |
| Capstone decode in `injector.c`/`sifter.py` | `decode.rs` | Replaced exclusively by strict in-process `rax` SMIR lifting for x86-64 and AArch64. No alternate decoder is linked or spawned. |
| `mutator.py` prototype | `evolution.rs` | Replaced by a deterministic steady-state quality-diversity genetic algorithm with hardware feedback, structured ISA mutations, adaptive operators, archive, duplicate control, and full checkpoints. |
| `sifter.py` polling/logging | `scan.rs`, `record.rs` | Scan predicates, synchronous logs, low-memory mode, ticks, resume state, graceful interrupt, legacy raw records, and compatible text artifacts are implemented. |
| `sifter.py` scanner UI | `ui.rs` | Original scanner cell geometry, palette, chrome, counters, bar, artifact pane, and controls are implemented with incremental ANSI rendering. AArch64 structured operands are added. |
| `summarize.py` | `summary.rs` | Text log parsing, prefix condensation, deterministic groups, and examples are implemented. External multi-disassembler issue heuristics and the separate curses summarizer are outside the requested scanner-UI scope. |
| Injector `-m32` build | — | Native 32-bit x86 is explicitly rejected. The selected public strict `rax` integration exposes x86-64, not an equivalent strict 32-bit path. |

## Instruction representation

`Instruction` stores 15 bytes because x86 architectural instruction length is
bounded at 15 bytes. `Architecture::instruction_width()` selects 15 bytes for
x86/x86-64 and 4 bytes for AArch64. Every fixed-width AArch64 value zero-fills
bytes 4 through 14; canonicality checks reject state with nonzero padding.

Search comparison uses an unsigned big-endian byte-space coordinate. This
preserves lexicographic instruction order for interval partitioning. AArch64
execution and `rax` decoding consume the four stored bytes in little-endian
instruction-memory order. Thus `1f2003d5` denotes architectural word
`0xd503201f` (`NOP`).

`specified_len` is separate from the storage width. It preserves the user's
entered range depth and tunnel metadata without making zero bytes ambiguous.
The all-ones value is an exclusive endpoint sentinel and is not generated.

### x86 prefixes

Prefix classification covers legacy groups, REX, VEX, EVEX, and APX REX2. REX2
is one logical two-byte prefix beginning with `0xd5`; its payload byte is not
misclassified as a duplicate independent prefix. Opcode filters run after
recognized prefixes, matching the upstream search contract.

## Software oracle

`RaxDecoder` owns strict `X86_64Lifter` and `Aarch64Lifter` instances. For every
candidate it creates a fresh SMIR lift context and calls the in-process lifter:

```text
strict lift succeeds with valid consumed length -> known=true, length=consumed
strict lift fails or returns an invalid length  -> known=false, length=0
```

This definition intentionally measures strict semantic lifting coverage.
`known=false` does not by itself distinguish an architecturally invalid encoding
from a valid instruction whose semantics are not implemented in the pinned
`rax` submodule revision. Hardware/rax artifacts therefore require follow-up
classification before attribution.

## Search pipeline

```text
Synthesizer -> canonical interval check -> safety/search filter
            -> rax strict lift -> native single-step -> predicate evaluation
            -> artifact deduplication/log -> UI observer -> feedback
                                                        \-> synthesizer
```

Rejected candidates are reported to observers and to driven mode as rejected,
but are not natively executed. Executed reports provide decode-known, decoded
length, observed length, signal number, signal code, and fault-address class to
the next synthesis decision.

The four autonomous generators are deterministic for a fixed configuration,
seed, and feedback stream. Directed mode is a fifth input mode and requires one
complete fixed-width binary record per candidate.

## Scan predicates and artifact identity

Predicate definitions reproduce the upstream Boolean relations:

```text
unk = !known && signal != SIGILL
len =  known && decoded_length != observed_length
dis =  known && decoded_length != observed_length && signal != SIGILL
ill =  known && signal == SIGILL
```

Artifact identity consists of observed bytes through the observed length; the
length is implicit in the byte-vector identity and retained explicitly to keep
zero-byte suffixes unambiguous. This matches upstream's `insn` dictionary key.
Validity, signal, and signal code remain in each emitted record but do not make
the same observed instruction bytes a second distinct artifact. Bytes beyond
observed length do not create false distinctions. `--low-mem` disables retained
identity state, so every matching artifact is emitted as distinct by
construction.

## Parallelism

Linux and macOS process workers receive contiguous partitions of width `W`:

```text
q = floor(W / J)
r = W mod J
width(j) = q + 1, j < r
           q,     j >= r
offset(j) = q*j + min(j, r)
```

The construction is exact in `u128`, produces no overlap or gap, and gives any
two workers widths differing by at most one instruction. When `W < J`, the
active worker count is reduced to `W`. Global execution limits use the same
quotient/remainder allocation. Each worker owns independent synthesis,
executor, deduplication, and evolutionary state. The parent retains one header,
concatenates artifact records in worker order, removes worker footers, and emits
one aggregate footer.

Parallel results are deterministic per worker for fixed configuration and seed,
but scheduling does not create a single globally ordered evolutionary
population. Evolution checkpoint, save, and tick paths are indexed `.job-N`.

## Data formats

### Legacy raw report

The 44-byte compatibility record is encoded explicitly in little-endian order:

```text
offset  size  field
0       4     decoded length, i32
4       4     decoder-known flag, i32
8       16    raw instruction storage
24      4     observation-valid flag, i32
28      4     observed length, i32
32      4     signal, i32
36      4     si_code, i32
40      4     low 32 bits of fault address
```

The original C structure exposed 15 instruction bytes but its consumer copied
16. This port defines byte 16 as zero instead of reproducing an out-of-bounds
read. A hardware fall-through at byte 15 can still report observed length 16.

### Text log

Metadata comments include command, architecture, seed, UNIX time in seconds,
the `rax` submodule path and upstream revision, and a bounded `/proc/cpuinfo`
excerpt. Artifact lines keep
the original six-field shape. The footer records tested, rejected, anomaly,
distinct, elapsed-millisecond, and interrupted state.

## UI fidelity contract

The UI's authoritative unit is a terminal cell. Its frame has 37 rows:

- 20 current-instruction rows;
- a 10-row artifact pane;
- mnemonic width 10 cells, operand width 45 cells, and raw width 32 cells;
- 10-cell left indentation and centered frame placement;
- original left/right brackets, vertical `sandsifter` lettering, status labels,
  tested count, rate bar, and artifact count;
- 50 grayscale levels with `round(i * 255 / 49)`-equivalent integer endpoints,
  primary blue `(0, 0, 255)`, and primary red `(255, 0, 0)`;
- alternate-screen entry/exit, hidden/restored cursor, raw terminal input, and
  incremental changed-cell updates.

Unit tests assert the exact bracket/logo/status/raw/artifact coordinates and
palette endpoints. Pseudo-terminal tests assert clean entry and exit. Pixel
identity is not a program-controlled invariant because the terminal supplies
font rasterization, cell aspect ratio, antialiasing, gamma, and color
management.

The AArch64 view formats operands from `rax` structured decoder records. The
current strict x86-64 lifting API used by the software oracle supplies coverage
and consumed length but not a public formatted instruction record. The x86-64
view consequently renders `(rax)` or `(unk)` without introducing a prohibited
second decoder.

## Provenance boundary

The port baseline is local sandsifter commit
`8375e6123d093629e3e4437d7903839fd0742c2a`. Runtime decode behavior is defined
by the `vendor/rax` submodule gitlink, pinned to upstream commit
`aa4861ddfdea0f17ef406ca3731951c35c7f1738`. `.gitmodules` stores the upstream
URL; `vendor/rax.revision` stores the commit and Git tree for embedding in scan
logs alongside the in-tree dependency path. The macOS executor's control
contract is derived from Apple's published XNU `ptrace`, ARM64 debug-state, and
software-step exception implementations.
