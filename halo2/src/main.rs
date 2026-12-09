// Usage: halo2-bench <setup|prove|verify> <n> <dir>
//        halo2-bench srs   (once, before benchmarking)
//
// Builds n leaf proofs and aggregates them pairwise, level by level, into one
// final proof. Each phase runs as its own process so that bench.py can measure
// its time and peak memory separately. Phases pass keys and proofs to each
// other through files in dir.
mod constants;
mod poseidon2;

use halo2_base::{
    gates::{
        circuit::{builder::BaseCircuitBuilder, BaseCircuitParams, CircuitBuilderStage},
        flex_gate::MultiPhaseThreadBreakPoints,
        GateChip,
    },
    halo2_proofs::{
        halo2curves::bn256::{Bn256, Fr, G1Affine},
        poly::{
            commitment::{Params, ParamsProver},
            kzg::commitment::ParamsKZG,
        },
    },
};
use serde::{de::DeserializeOwned, Serialize};
use snark_verifier_sdk::{
    gen_pk,
    halo2::{
        aggregation::{AggregationCircuit, AggregationConfigParams, VerifierUniversality},
        gen_dummy_snark_from_vk, gen_snark_shplonk, PoseidonTranscript, POSEIDON_SPEC,
    },
    read_pk,
    snark_verifier::{
        pcs::kzg::KzgDecidingKey,
        verifier::{plonk::PlonkProtocol, SnarkVerifier},
    },
    CircuitExt, NativeLoader, PlonkVerifier, Snark, SHPLONK,
};
use std::{
    fs::File,
    io::{BufReader, BufWriter},
    path::Path,
};

const HASHES_PER_LEAF: usize = 8;

// A circuit has 2^k rows. Verifying proofs in a circuit needs far more rows
// than hashing.
const LEAF_K: u32 = 14;
const PARENT_K: u32 = 21;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "srs" {
        return generate_srs();
    }
    let n: u32 = args[2].parse().unwrap();
    let dir = Path::new(&args[3]);
    match args[1].as_str() {
        "setup" => setup(n, dir),
        "prove" => prove(n, dir),
        "verify" => verify(dir),
        _ => {}
    }
}

// generate_srs creates the universal parameters (SRS) of the KZG commitment
// scheme, which all circuits share, in halo2/params. In practice they come from
// a public ceremony, so like bb's, they are made once outside the measurements.
// Generating them from a random secret, as here, is only fine for benchmarking.
fn generate_srs() {
    let srs = ParamsKZG::<Bn256>::setup(PARENT_K, rand::rngs::OsRng);
    let mut leaf_srs = srs.clone();
    leaf_srs.downsize(LEAF_K);
    std::fs::create_dir_all(srs_path(0).parent().unwrap()).unwrap();
    leaf_srs
        .write(&mut BufWriter::new(File::create(srs_path(LEAF_K)).unwrap()))
        .unwrap();
    srs.write(&mut BufWriter::new(
        File::create(srs_path(PARENT_K)).unwrap(),
    ))
    .unwrap();
}

fn srs_path(k: u32) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("params/srs{k}"))
}

fn read_srs(k: u32) -> ParamsKZG<Bn256> {
    ParamsKZG::read(&mut BufReader::new(File::open(srs_path(k)).unwrap())).unwrap()
}

// setup compiles the circuit of every level and generates its keys. Level 0 is
// the leaves; level L has n/2^L proofs, so the last level has one.
fn setup(n: u32, dir: &Path) {
    let leaf_srs = read_srs(LEAF_K);
    let mut leaf = leaf_circuit(CircuitBuilderStage::Keygen, Fr::zero());
    let config = leaf.calculate_params(Some(9));
    let pk = gen_pk(&leaf_srs, &leaf, Some(&dir.join("pk0")));
    save(dir.join("config0"), &(config, leaf.break_points()));
    // A stand-in proof with the leaf key, to build the next level's circuit.
    let mut child =
        gen_dummy_snark_from_vk::<SHPLONK>(&leaf_srs, pk.get_vk(), leaf.num_instance(), None);

    for level in 1..=n.ilog2() {
        let parent_srs = read_srs(PARENT_K);
        let config = AggregationConfigParams {
            degree: PARENT_K,
            lookup_bits: PARENT_K as usize - 1,
            ..Default::default()
        };
        let mut parent = parent_circuit(
            CircuitBuilderStage::Keygen,
            config,
            &parent_srs,
            child.clone(),
            child,
        );
        let config = parent.calculate_params(Some(9));
        let pk = gen_pk(&parent_srs, &parent, Some(&dir.join(format!("pk{level}"))));
        save(
            dir.join(format!("config{level}")),
            &(config, parent.break_points()),
        );
        child = gen_dummy_snark_from_vk::<SHPLONK>(
            &parent_srs,
            pk.get_vk(),
            parent.num_instance(),
            AggregationCircuit::accumulator_indices(),
        );
    }
    // Only the last level's verifying key is needed later.
    let deciding_key: KzgDecidingKey<Bn256> =
        (leaf_srs.get_g()[0], leaf_srs.g2(), leaf_srs.s_g2()).into();
    save(dir.join("vk"), &(child.protocol, deciding_key));
}

// prove creates the n leaf proofs, then one proof per pair on each level above.
fn prove(n: u32, dir: &Path) {
    let leaf_srs = read_srs(LEAF_K);
    let (config, break_points): (BaseCircuitParams, MultiPhaseThreadBreakPoints) =
        load(dir.join("config0"));
    let pk = read_pk::<BaseCircuitBuilder<Fr>>(&dir.join("pk0"), config.clone()).unwrap();
    let mut proofs = Vec::new();
    let mut start = Fr::one();
    for _ in 0..n {
        let leaf = leaf_circuit(CircuitBuilderStage::Prover, start)
            .use_params(config.clone())
            .use_break_points(break_points.clone());
        start = leaf.instances()[0][1]; // the next leaf starts at this end
        proofs.push(gen_snark_shplonk(&leaf_srs, &pk, leaf, None::<&str>));
    }

    for level in 1..=n.ilog2() {
        let parent_srs = read_srs(PARENT_K);
        let (config, break_points): (AggregationConfigParams, MultiPhaseThreadBreakPoints) =
            load(dir.join(format!("config{level}")));
        let pk = read_pk::<AggregationCircuit>(&dir.join(format!("pk{level}")), config).unwrap();
        proofs = proofs
            .chunks(2)
            .map(|pair| {
                let parent = parent_circuit(
                    CircuitBuilderStage::Prover,
                    config,
                    &parent_srs,
                    pair[0].clone(),
                    pair[1].clone(),
                )
                .use_break_points(break_points.clone());
                gen_snark_shplonk(&parent_srs, &pk, parent, None::<&str>)
            })
            .collect();
    }
    // After the loop, the only proof left is the final one.
    save(dir.join("proof"), &(&proofs[0].instances, &proofs[0].proof));
}

// verify checks the final proof against its public inputs. For an aggregated
// proof, this includes the pairing check that the levels below deferred.
fn verify(dir: &Path) {
    let (protocol, deciding_key): (PlonkProtocol<G1Affine>, KzgDecidingKey<Bn256>) =
        load(dir.join("vk"));
    let (instances, proof): (Vec<Vec<Fr>>, Vec<u8>) = load(dir.join("proof"));
    let mut transcript =
        PoseidonTranscript::<NativeLoader, &[u8]>::from_spec(&proof, POSEIDON_SPEC.clone());
    let proof =
        PlonkVerifier::<SHPLONK>::read_proof(&deciding_key, &protocol, &instances, &mut transcript)
            .unwrap();
    PlonkVerifier::<SHPLONK>::verify(&deciding_key, &protocol, &instances, &proof).unwrap();
}

// leaf_circuit proves that hashing start HASHES_PER_LEAF times gives end. Its
// public inputs are [start, end].
fn leaf_circuit(stage: CircuitBuilderStage, start: Fr) -> BaseCircuitBuilder<Fr> {
    let mut builder = BaseCircuitBuilder::from_stage(stage)
        .use_k(LEAF_K as usize)
        .use_instance_columns(1);
    let gate = GateChip::default();
    let ctx = builder.main(0);
    let start = ctx.load_witness(start);
    let mut current = start;
    for _ in 0..HASHES_PER_LEAF {
        current = poseidon2::hash(ctx, &gate, current);
    }
    builder.assigned_instances[0] = vec![start, current];
    builder
}

// parent_circuit verifies two child proofs, start -> x and x -> end, and so
// proves start -> end. The children's verifying key is built into the circuit,
// so every level has its own circuit. The pairing check of the verification is
// deferred: its inputs (the "accumulator") become the first public inputs,
// followed by [start, end].
fn parent_circuit(
    stage: CircuitBuilderStage,
    config: AggregationConfigParams,
    srs: &ParamsKZG<Bn256>,
    left: Snark,
    right: Snark,
) -> AggregationCircuit {
    let mut circuit = AggregationCircuit::new::<SHPLONK>(
        stage,
        config,
        srs,
        [left, right],
        VerifierUniversality::None,
    );
    // Each child's last two public inputs are its start and end.
    let children = circuit.previous_instances().clone();
    let (left, right) = (
        &children[0][children[0].len() - 2..],
        &children[1][children[1].len() - 2..],
    );
    circuit.builder.main(0).constrain_equal(&left[1], &right[0]);
    circuit.builder.assigned_instances[0].extend([left[0], right[1]]);
    circuit
}

fn save<T: Serialize>(path: impl AsRef<Path>, value: &T) {
    bincode::serialize_into(BufWriter::new(File::create(path).unwrap()), value).unwrap();
}

fn load<T: DeserializeOwned>(path: impl AsRef<Path>) -> T {
    bincode::deserialize_from(BufReader::new(File::open(path).unwrap())).unwrap()
}
