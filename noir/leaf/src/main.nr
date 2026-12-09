global HASHES_PER_LEAF: u32 = 8;

// Proves that hashing start HASHES_PER_LEAF times gives the returned end. The
// hash of x is the first output of the Poseidon2 permutation of [x, 0, 0, 0].
// The public inputs are [start, end], as in the gnark leaf circuit.
fn main(start: pub Field) -> pub Field {
    let mut current = start;
    for _ in 0..HASHES_PER_LEAF {
        current = std::hash::poseidon2_permutation([current, 0, 0, 0])[0];
    }
    current
}
