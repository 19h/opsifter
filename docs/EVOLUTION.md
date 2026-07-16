# Mutation-driven search

## Objective and state model

Driven mode implements the genetic-search idea left as a stub in sandsifter. It
is a deterministic, steady-state quality-diversity algorithm. Its optimization
target is not a single scalar proxy for “valid instruction”; it prioritizes
anomaly class, then behavioral novelty, then structural complexity. This keeps
rare hardware/software disagreements while continuing to elaborate genomes
within already observed behavior classes.

One engine contains:

- a live population of evaluated individuals;
- a behavior archive with one structurally strongest elite per phenotype;
- a bounded recent-genome set and FIFO for duplicate suppression;
- a queue of user-corpus and ISA-structured seeds;
- deterministic SplitMix64 state;
- attempts, successes, and last-success evaluation for 14 operators;
- at most one pending, generated but not yet evaluated candidate;
- evaluation, generation, rejection, duplicate, population, and archive counts.

## Phenotype

The phenotype is the tuple:

```text
(rax_known,
 rax_decoded_length,
 hardware_observed_length,
 signal,
 signal_code,
 fault_address_class)
```

Fault-address classes are no address, exactly zero, `1..=4095`, and all higher
addresses. Exact addresses are deliberately not archived: address-space layout
and incidental register-derived addresses would otherwise dominate diversity.
Lengths saturate to `u8`; signals and signal codes saturate to `i16` in the
durable phenotype. Valid executor outputs remain far inside these bounds.

Phenotype distance is:

```text
16 * [known differs]
+ 3 * abs(decoded_length difference)
+ 3 * abs(observed_length difference)
+ 12 * [signal differs]
+ 4 * [signal_code differs]
+ 2 * [fault class differs]
```

Novelty is the minimum nonzero distance to an archived phenotype. When a new
phenotype enters the archive, the engine incrementally lowers affected novelty
values for both the population and archive. This produces the same nearest-
archive value as a full recomputation for all existing individuals.

## Fitness

The anomaly bit field is:

```text
bit 0: rax unknown and hardware did not raise SIGILL
bit 1: rax known and hardware raised SIGILL
bit 2: rax known and decoded/observed lengths differ
```

Structural complexity over the effective instruction prefix is:

```text
256 * effective_length
+ 16 * nonzero_byte_count
+ 8 * adjacent_byte_transition_count
+ 4 * distinct_byte_count
+ recognized_x86_prefix_count
```

The effective length is
`clamp(max(decoded_length, observed_length, 1), 1, ISA_width)`.

Quality packs lexicographic priorities into `u64`:

```text
(anomaly << 56) | (min(novelty, 0x00ff_ffff) << 32) | complexity
```

The anomaly field therefore dominates novelty, and novelty dominates
complexity without floating-point comparisons or platform-dependent ordering.
Ties use novelty, anomaly, complexity, and finally stable instruction ordering.

## Lifecycle

```text
initialize structured/user seeds
while scanning:
    if previous candidate has feedback:
        construct phenotype and fitness
        update archive and mutation rewards
        append to population and prune
    else if previous candidate was filtered:
        count rejection and discard pending evaluation

    repeat at most 256 attempts:
        if seed remains: candidate = seed
        else if fewer than min(population_size, 16) individuals:
            candidate = uniform sample in configured interval
        else:
            parent1 = tournament(population)
            candidate = optional crossover(parent1, tournament(population))
            apply 1..=maximum_mutations adaptive operators
        canonicalize fixed-width padding
        if candidate is in range and outside recent window:
            mark pending and return candidate

    return a uniform in-range fallback candidate
```

Population pruning sorts by quality and complexity. It first retains the
configured unconditional elite count, then retains phenotype-diverse
individuals until the population bound is reached. The archive independently
retains one individual per exact phenotype and replaces it only when structural
complexity increases.

## Selection and crossover

Tournament selection samples `tournament_size` population indices with
replacement and retains the strongest individual. Crossover occurs with the
configured per-mille probability:

- x86-64 uses one-point byte crossover over the 15-byte genome;
- AArch64 uses a random bit mask to combine the two 32-bit instruction words.

The default crossover rate is 350 per mille (`0.350`). Integer probability and
fitness arithmetic make a fixed seed and feedback stream exactly reproducible.

## Mutation operators

All architectures share bit flip, random-byte replacement, increment,
decrement, byte swap, random chunk replacement, and byte rotation. Operator
slots are ISA-specialized as follows.

### x86-64

1. Insert a byte and shift the suffix.
2. Delete a byte and zero the tail.
3. Duplicate a span of 1 to 4 bytes.
4. Insert a legacy/REX prefix or a complete two-byte APX REX2 prefix.
5. Insert `0f`, `0f38`, or `0f3a` opcode-map structure after prefixes.
6. Mutate one ModR/M `mod`, `reg`, or `r/m` field.
7. Add or subtract a 1- to 4-byte trailing immediate-like region.

### AArch64

The corresponding slots preserve the four-byte genome and mutate instruction
word structure: high classification fields, 5-bit register fields, 12-bit
immediate-like regions, bounded additive/subtractive opcode perturbations,
26-bit payloads, and arbitrary 1- to 8-bit fields. Common operators still permit
unconstrained exploration; structured operators increase locality in the
fixed-width encoding space.

### Adaptive operator selection

For operator `i`, selection weight is:

```text
16
+ floor(128 * successes_i / (attempts_i + 1))
+ min(evaluations - last_success_i, 128)
```

An operator succeeds when its offspring introduces a phenotype or replaces an
archive elite with higher structural complexity. The first additive term
prevents starvation, the second exploits observed success, and the third
restores exploration pressure to stale operators.

## Seeds and corpus

Built-in x86-64 seeds cover simple, multi-byte, illegal, legacy-map, VEX, EVEX,
and REX2 structures. AArch64 seeds cover `NOP`, arithmetic, memory access,
branch, undefined, and breakpoint structures. `--corpus PATH` adds one
hexadecimal genome per line; blank lines and suffix comments beginning with `#`
are ignored. Noncanonical, duplicate, or out-of-range seed candidates do not
enter the initial queue.

## Checkpoint format and validation

The checkpoint magic is the eight-byte sequence `OPSEVO\0\x02`. All integers
are little-endian. Version 2 contains architecture, RNG state, exact interval,
configuration, counters, population, archive, remaining seed queue, recent FIFO,
all operator statistics, and the pending candidate with its operator lineage.
An FNV-1a 64-bit checksum covers the complete preceding payload.

Restoration rejects:

- truncated, wrong-version, checksum-invalid, or trailing data;
- invalid architecture, interval, or configuration bounds;
- more than 1,000,000 population, archive, seed, or recent items;
- more than 64 mutations per candidate;
- noncanonical or out-of-range genomes;
- duplicate archive phenotypes or seed candidates;
- inconsistent recent set/FIFO or pending state;
- invalid phenotype fields, recomputed complexity/anomaly/quality mismatches;
- inconsistent evaluation, generation, population, archive, or operator counts.

The CLI additionally requires the restored checkpoint architecture and interval
to equal the active scan domain. A checkpoint is therefore executable state,
not an unvalidated corpus serialization.

## Complexity bounds

Let `P` be population size, `A` archived phenotypes, `D` recent duplicate-window
size, `S` remaining seeds, `M <= 64` mutations, and `T` tournament size.

| Operation | Time | Additional space |
|---|---:|---:|
| Parent selection | `O(T)` | `O(1)` |
| Generate offspring | `O(T + M)` for fixed ISA width | `O(M)` lineage |
| Exact duplicate lookup | expected `O(1)` | included in `O(D)` state |
| Evaluate phenotype novelty | `O(A)` | `O(1)` |
| Insert new phenotype and refresh novelty | `O(P + A)` | `O(1)` |
| Population prune | `O(P log P)` when size becomes `P + 1` | `O(P)` retained vector |
| Create/restore checkpoint | `O(P + A + D + S)` | output/state of the same order |
| Resident engine state | — | `O(P + A + D + S)` |

ISA widths are constants (15 and 4 bytes), so byte/bit mutation costs are
bounded constants. The archive is intentionally unbounded below the one-million
checkpoint limit; phenotype cardinality, rather than elapsed generations,
controls its practical size.

## Falsification probes

- Determinism: run two engines with identical configuration, seed, and feedback;
  every candidate and statistic must match.
- Feedback dependence: feed distinct hardware phenotypes after the same seed;
  the subsequent driven streams must diverge.
- Novelty exactness: after every archive insertion, compare incremental novelty
  values with a full nearest-neighbor computation.
- Resume equivalence: checkpoint with a pending candidate, restore, and compare
  future candidates/statistics with the uninterrupted engine.
- Integrity: flip each checkpoint region; checksum or structural validation must
  reject the state.
- Domain invariants: every generated x86-64 genome is within the configured
  interval and every AArch64 genome has exactly four meaningful bytes with zero
  padding.
