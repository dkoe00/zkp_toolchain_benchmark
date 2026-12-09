// The hash H(x): the first output of the Poseidon2 permutation of [x, 0, 0, 0],
// the same as in gnark and Noir. halo2-base has no Poseidon2, so it is written
// out here.
use crate::constants::{FULL_ROUND_KEYS, INTERNAL_DIAGONAL, PARTIAL_ROUND_KEYS};
use halo2_base::{
    gates::{GateChip, GateInstructions},
    halo2_proofs::halo2curves::{bn256::Fr, ff::PrimeField},
    AssignedValue, Context,
    QuantumCell::{self, Constant},
};

type State = [AssignedValue<Fr>; 4];

pub fn hash(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, x: AssignedValue<Fr>) -> AssignedValue<Fr> {
    let zero = ctx.load_zero();
    let mut state = external_matrix(ctx, gate, [x, zero, zero, zero]);
    for keys in &FULL_ROUND_KEYS[..4] {
        state = full_round(ctx, gate, state, keys);
    }
    for key in PARTIAL_ROUND_KEYS {
        state = partial_round(ctx, gate, state, key);
    }
    for keys in &FULL_ROUND_KEYS[4..] {
        state = full_round(ctx, gate, state, keys);
    }
    state[0]
}

fn full_round(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, state: State, keys: &[&str; 4]) -> State {
    let state = std::array::from_fn(|i| {
        let x = gate.add(ctx, state[i], constant(keys[i]));
        sbox(ctx, gate, x)
    });
    external_matrix(ctx, gate, state)
}

fn partial_round(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, mut state: State, key: &str) -> State {
    let x = gate.add(ctx, state[0], constant(key));
    state[0] = sbox(ctx, gate, x);
    // Multiply by the internal matrix: state[i] * diagonal[i] + sum of all.
    let sum = gate.sum(ctx, state);
    std::array::from_fn(|i| gate.mul_add(ctx, state[i], constant(INTERNAL_DIAGONAL[i]), sum))
}

// x^5
fn sbox(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, x: AssignedValue<Fr>) -> AssignedValue<Fr> {
    let x2 = gate.mul(ctx, x, x);
    let x4 = gate.mul(ctx, x2, x2);
    gate.mul(ctx, x4, x)
}

fn external_matrix(ctx: &mut Context<Fr>, gate: &GateChip<Fr>, state: State) -> State {
    const M4: [[u64; 4]; 4] = [[5, 7, 1, 3], [4, 6, 1, 1], [1, 3, 5, 7], [1, 1, 4, 6]];
    M4.map(|row| gate.inner_product(ctx, state, row.map(|m| Constant(Fr::from(m)))))
}

fn constant(decimal: &str) -> QuantumCell<Fr> {
    Constant(Fr::from_str_vartime(decimal).unwrap())
}
