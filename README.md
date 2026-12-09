# ZKP Toolchain Benchmark

Compares how fast proof systems are at aggregating many proofs into one with
recursion, and how much memory they need.

## The task

Let `H` be the Poseidon2 hash on the BN254 scalar field and start a chain at
`x0 = 1`, with `x(i+1) = H(xi)`.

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

Needs Make, Go and Python 3 on macOS or Linux. From the repository root:

```sh
make bench-gnark                # N = 1, 2, 4, ..., 128, five runs each
make bench-gnark N="2 4" RUNS=1 # chosen sizes and number of runs
```

Results go to `bench-results/gnark-bench-<date>-<time>.csv`, one row per
phase per run:

```
n,run,phase,time_ns,peak_memory_bytes
```

Each phase runs as a separate process, and `bench.py` records that process's
wall time and peak memory (peak RSS). The time includes starting the process
and reading or writing its keys and proofs, which phases pass to each other
through files. If a phase fails, the benchmark stops.

`GOMAXPROCS=4` limits gnark to four CPU cores.

## gnark

Groth16 on BN254. The parent circuit has its children's verifying key built
in, so every level has its own circuit and keys. The circuits are in
[gnark/circuits.go](gnark/circuits.go), the three phases in
[gnark/main.go](gnark/main.go).

`H` is gnark-crypto v0.21.0's Poseidon2 (width 2, 6 full and 50 partial
rounds, `x^5` S-box) in Merkle–Damgård mode, hashing one field element from a
zero state. For input `1`, the output is
`12157562999385135173166708316607836110878334226144932937475223226141207470306`.

## Adding another framework

Write a program that can be called as `<program> setup|prove|verify <n> <dir>`
and implements the same task, using `<dir>` to pass data between phases. Check
that its hash gives the same output for input `1` as above. Then add a Make
target that builds it and runs `bench.py` on it.
