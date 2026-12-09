// Usage: gnark-bench <setup|prove|verify> <n> <dir>
//
// Builds n leaf proofs and aggregates them pairwise, level by level, into one
// final proof. Each phase runs as its own process so that bench.py can measure
// its time and peak memory separately. Phases pass keys and proofs to each
// other through files in dir.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

var field = ecc.BN254.ScalarField()

func main() {
	phase, dir := os.Args[1], os.Args[3]
	n, err := strconv.Atoi(os.Args[2])
	check(err)
	switch phase {
	case "setup":
		setup(n, dir)
	case "prove":
		prove(n, dir)
	case "verify":
		verify(dir)
	}
}

// setup compiles the circuit of every level and generates its keys. Level 0
// is the leaves; level L has n/2^L proofs, so the last level has one.
func setup(n int, dir string) {
	var circuit frontend.Circuit = &leafCircuit{}
	for level := 0; 1<<level <= n; level++ {
		ccs, err := frontend.Compile(field, r1cs.NewBuilder, circuit)
		check(err)
		pk, vk, err := groth16.Setup(ccs)
		check(err)
		save(fmt.Sprintf("%s/ccs%d", dir, level), ccs.WriteTo)
		save(fmt.Sprintf("%s/pk%d", dir, level), pk.WriteRawTo)
		save(dir+"/vk", vk.WriteTo) // only the last level's key is needed later
		circuit = newParentCircuit(ccs, vk)
	}
}

// prove creates the n leaf proofs, then one proof per pair on each level above.
func prove(n int, dir string) {
	chain := hashChain(n * hashesPerLeaf)
	var proof groth16.Proof
	var public witness.Witness
	var children []childProof // the proofs of the level below
	for level := 0; 1<<level <= n; level++ {
		ccs := groth16.NewCS(ecc.BN254)
		load(fmt.Sprintf("%s/ccs%d", dir, level), ccs.ReadFrom)
		pk := groth16.NewProvingKey(ecc.BN254)
		load(fmt.Sprintf("%s/pk%d", dir, level), pk.UnsafeReadFrom)

		var proofs []childProof
		steps := hashesPerLeaf << level // hash steps covered by each proof
		for i := 0; i < n>>level; i++ {
			start, end := chain[i*steps], chain[(i+1)*steps]
			var assignment frontend.Circuit = &leafCircuit{Start: start, End: end}
			if level > 0 {
				assignment = &parentCircuit{Start: start, End: end, Left: children[2*i], Right: children[2*i+1]}
			}
			full, err := frontend.NewWitness(assignment, field)
			check(err)
			proof, err = groth16.Prove(ccs, pk, full, stdgroth16.GetNativeProverOptions(field, field))
			check(err)
			public, err = full.Public()
			check(err)
			proofs = append(proofs, toChildProof(proof, public))
		}
		children = proofs
	}
	// After the loop, proof and public belong to the single final proof.
	save(dir+"/proof", proof.WriteTo)
	save(dir+"/public", public.WriteTo)
}

// verify checks the final proof against its public inputs.
func verify(dir string) {
	vk := groth16.NewVerifyingKey(ecc.BN254)
	load(dir+"/vk", vk.ReadFrom)
	proof := groth16.NewProof(ecc.BN254)
	load(dir+"/proof", proof.ReadFrom)
	public, err := witness.New(field)
	check(err)
	load(dir+"/public", public.ReadFrom)
	check(groth16.Verify(proof, vk, public, stdgroth16.GetNativeVerifierOptions(field, field)))
}

// hashChain returns x[0..steps] with x[0] = 1 and x[i+1] = H(x[i]), with the
// same hash H as the leaf circuit.
func hashChain(steps int) []fr.Element {
	chain := make([]fr.Element, steps+1)
	chain[0].SetOne()
	permutation := poseidon2.NewPermutation(4, 8, 56)
	for i := 1; i <= steps; i++ {
		state := []fr.Element{chain[i-1], {}, {}, {}}
		permutation.Permutation(state)
		chain[i] = state[0]
	}
	return chain
}

// save writes a file with a function like pk.WriteTo. The writes are buffered
// because keys are written in many small pieces.
func save(path string, write func(io.Writer) (int64, error)) {
	file, err := os.Create(path)
	check(err)
	defer file.Close()
	buffer := bufio.NewWriter(file)
	_, err = write(buffer)
	check(err)
	check(buffer.Flush())
}

// load reads a file with a function like pk.ReadFrom.
func load(path string, read func(io.Reader) (int64, error)) {
	file, err := os.Open(path)
	check(err)
	defer file.Close()
	_, err = read(bufio.NewReader(file))
	check(err)
}

// check stops the program on any error. bench.py then sees the failure.
func check(err error) {
	if err != nil {
		panic(err)
	}
}
