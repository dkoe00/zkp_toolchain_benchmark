use bb_proof_verification::{UltraHonkVerificationKey, UltraHonkZKProof, verify_honk_proof};

// Verifies two child proofs, start -> x and x -> end, and so proves
// start -> end. The public inputs are [start, end], as for the leaf circuit.
// Both children come from the same circuit, so they share one key.
fn main(
    key: UltraHonkVerificationKey,
    key_hash: Field,
    left_proof: UltraHonkZKProof,
    left: [Field; 2],
    right_proof: UltraHonkZKProof,
    right: [Field; 2],
) -> pub [Field; 2] {
    verify_honk_proof(key, left_proof, left, key_hash);
    verify_honk_proof(key, right_proof, right, key_hash);
    assert(left[1] == right[0]);
    [left[0], right[1]]
}
