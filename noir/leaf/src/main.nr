mod constants;

global HASHES_PER_LEAF: u32 = 8;

// Proves that hashing start HASHES_PER_LEAF times gives the returned end.
// The public inputs are [start, end], as in the gnark leaf circuit.
fn main(start: pub Field) -> pub Field {
    let mut current = start;
    for _ in 0..HASHES_PER_LEAF {
        current = hash(current);
    }
    current
}

// gnark's Poseidon2 hash of one field element: permute (0, x), then add x to
// the second output.
fn hash(x: Field) -> Field {
    let mut state = external_matrix([0, x]);
    for i in 0..3 {
        state = full_round(state, constants::FULL_ROUND_KEYS[i]);
    }
    for i in 0..50 {
        state = partial_round(state, constants::PARTIAL_ROUND_KEYS[i]);
    }
    for i in 3..6 {
        state = full_round(state, constants::FULL_ROUND_KEYS[i]);
    }
    state[1] + x
}

fn full_round(state: [Field; 2], keys: [Field; 2]) -> [Field; 2] {
    external_matrix([sbox(state[0] + keys[0]), sbox(state[1] + keys[1])])
}

fn partial_round(state: [Field; 2], key: Field) -> [Field; 2] {
    internal_matrix([sbox(state[0] + key), state[1]])
}

fn sbox(x: Field) -> Field {
    let x2 = x * x;
    x2 * x2 * x
}

// Multiplies by [[2, 1], [1, 2]].
fn external_matrix(state: [Field; 2]) -> [Field; 2] {
    let sum = state[0] + state[1];
    [state[0] + sum, state[1] + sum]
}

// Multiplies by [[2, 1], [1, 3]].
fn internal_matrix(state: [Field; 2]) -> [Field; 2] {
    let sum = state[0] + state[1];
    [state[0] + sum, 2 * state[1] + sum]
}

// The reference value from the README, to check that this hash matches gnark's.
#[test]
fn test_hash() {
    assert(
        hash(1) == 12157562999385135173166708316607836110878334226144932937475223226141207470306,
    );
}
