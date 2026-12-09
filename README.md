# ZKP Toolchain Benchmark

Compares how fast proof systems are at aggregating many proofs into one with
recursion, and how much memory they need.

## The task

Let `H(x)` be the first output of the Poseidon2 permutation of `[x, 0, 0, 0]`
on the BN254 scalar field (width 4, 8 full and 56 partial rounds, as built into
Barretenberg and gnark-crypto). For `x = 1`, it is
`0x02a04ea402711ced2d4bc39608cc5350a7db4af98ec2950d4d1ec30334d6c2b4`. Start a
chain at `x0 = 1`, with `x(i+1) = H(xi)`.

1. **Leaves:** each of the `N` leaf proofs shows that hashing its start value
   8 times gives its end value. Together, the leaves cover `8N` hash steps.
2. **Aggregation:** a parent proof verifies two child proofs, one for
   `a -> b` and one for `b -> c`, and so proves `a -> c`. Pairs of proofs are
   joined level by level until a single final proof for `x0 -> x(8N)` is
   left. `N` must be a power of two.

Each run measures three phases:

| Phase    | What it does |
| -------- | ------------ |
| `setup`  | Compile the leaf circuit and the parent circuit of every level, and generate their keys. |
| `prove`  | Create all `2N - 1` proofs: `N` leaves, then the parents level by level. |
| `verify` | Verify the final proof. |

## Running it

Needs Make and Python 3 on macOS or Linux, plus Go for gnark, `nargo` and `bb`
for Noir, and Rust for halo2. From the repository root:

```sh
make bench                      # all frameworks, N = 1, 2, 4, ..., 128, five runs each
make bench-gnark                # only gnark (or bench-noir, bench-halo2)
make bench N="2 4" RUNS=1       # chosen sizes and number of runs
```

Each framework's results go to `bench-results/<framework>-bench-<date>-<time>.csv`,
one row per phase per run:

```
n,run,phase,time_ns,peak_memory_bytes
```

Each phase runs as a separate process, and `bench.py` records that process's
wall time and peak memory (peak RSS). The time includes starting the process
and reading or writing its keys and proofs, which phases pass to each other
through files. If a phase fails, the benchmark stops.

Every framework uses all CPU cores.

## gnark

Groth16 on BN254. The parent circuit has its children's verifying key built
in, so every level has its own circuit and keys. The circuits are in
[gnark/circuits.go](gnark/circuits.go), the three phases in
[gnark/main.go](gnark/main.go).

## Noir

UltraHonk on BN254 with nargo 1.0.0-beta.26 and bb 5.0.0-nightly.20260522.
The circuits are in [noir/leaf](noir/leaf/src/main.nr) and
[noir/parent](noir/parent/src/main.nr). [noir/noir-bench](noir/noir-bench)
runs the three phases with the `nargo` and `bb` command line tools.

Unlike gnark, one parent circuit serves every level: it takes its children's
verifying key as an input instead of having it built in. So setup is the same
for every `N`, while `bb` computes each proving key during proving. The key is
not pinned to the circuit below, which costs soundness but not speed.

## halo2

PLONK with KZG commitments on BN254, using Axiom's halo2-base 0.5.6 and
snark-verifier-sdk 0.2.8 (needs Rust 1.91.1 or later). The circuits and phases
are in [halo2/src/main.rs](halo2/src/main.rs), the hash in
[halo2/src/poseidon2.rs](halo2/src/poseidon2.rs), since halo2-base has no
Poseidon2.

As in gnark, the parent circuit has its children's verifying key built in, so
every level has its own circuit and keys. A parent does not finish verifying
its children: it leaves the final pairing check to the level above, passing
its inputs (the accumulator) on as public inputs. `verify` does that check
for the whole tree.

All circuits share one universal setup (SRS). In practice it comes from a
public ceremony. `make bench-halo2` generates one once into `halo2/params`,
outside the measurements, much as `bb` downloads its setup once.

## Adding another framework

Write a program that can be called as `<program> setup|prove|verify <n> <dir>`
and implements the same task, using `<dir>` to pass data between phases. Check
that its hash gives the same output for input `1` as above. Then add a Make
target that builds it and runs `bench.py` on it.
