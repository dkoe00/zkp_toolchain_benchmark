package main

import (
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/permutation/poseidon2"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

const hashesPerLeaf = 8

// leafCircuit proves that hashing Start hashesPerLeaf times gives End. The
// hash of x is the first output of the Poseidon2 permutation of [x, 0, 0, 0].
type leafCircuit struct {
	Start frontend.Variable `gnark:",public"`
	End   frontend.Variable `gnark:",public"`
}

func (c *leafCircuit) Define(api frontend.API) error {
	permutation, err := poseidon2.NewPoseidon2FromParameters(api, 4, 8, 56)
	if err != nil {
		return err
	}
	current := c.Start
	for range hashesPerLeaf {
		state := []frontend.Variable{current, 0, 0, 0}
		if err := permutation.Permutation(state); err != nil {
			return err
		}
		current = state[0]
	}
	api.AssertIsEqual(c.End, current)
	return nil
}

// childProof is a proof from the level below, as input to a parentCircuit.
type childProof struct {
	Proof   stdgroth16.Proof[sw_bn254.G1Affine, sw_bn254.G2Affine]
	Witness stdgroth16.Witness[sw_bn254.ScalarField]
}

// parentCircuit verifies two child proofs, Start -> X and X -> End, and so
// proves Start -> End. It has the same public inputs as leafCircuit.
type parentCircuit struct {
	Start       frontend.Variable `gnark:",public"`
	End         frontend.Variable `gnark:",public"`
	Left, Right childProof
	// The children's verifying key is built into the circuit as a constant.
	ChildKey stdgroth16.VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl] `gnark:"-"`
}

func (c *parentCircuit) Define(api frontend.API) error {
	verifier, err := stdgroth16.NewVerifier[sw_bn254.ScalarField, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](api)
	if err != nil {
		return err
	}
	for _, child := range []childProof{c.Left, c.Right} {
		if err := verifier.AssertProof(c.ChildKey, child.Proof, child.Witness, stdgroth16.WithSubgroupCheck()); err != nil {
			return err
		}
	}

	// The verifier sees the children's public inputs [Start, End] as emulated
	// field elements. Convert them to normal circuit variables to compare them.
	scalars, err := emulated.NewField[sw_bn254.ScalarField](api)
	if err != nil {
		return err
	}
	native := func(x *emulated.Element[sw_bn254.ScalarField]) frontend.Variable {
		return api.FromBinary(scalars.ToBitsCanonical(x)...)
	}
	left, right := c.Left.Witness.Public, c.Right.Witness.Public
	api.AssertIsEqual(c.Start, native(&left[0]))
	api.AssertIsEqual(native(&left[1]), native(&right[0]))
	api.AssertIsEqual(c.End, native(&right[1]))
	return nil
}

// newParentCircuit returns the circuit that verifies two proofs made with ccs
// and checked with vk. Since vk is built in, every level has its own circuit.
func newParentCircuit(ccs constraint.ConstraintSystem, vk groth16.VerifyingKey) *parentCircuit {
	key, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](vk)
	check(err)
	// Left and Right need separate placeholders: they must not share memory.
	placeholder := func() childProof {
		return childProof{
			Proof:   stdgroth16.PlaceholderProof[sw_bn254.G1Affine, sw_bn254.G2Affine](ccs),
			Witness: stdgroth16.PlaceholderWitness[sw_bn254.ScalarField](ccs),
		}
	}
	return &parentCircuit{Left: placeholder(), Right: placeholder(), ChildKey: key}
}

// toChildProof converts a proof and its public inputs into parentCircuit input.
func toChildProof(proof groth16.Proof, public witness.Witness) childProof {
	p, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](proof)
	check(err)
	w, err := stdgroth16.ValueOfWitness[sw_bn254.ScalarField](public)
	check(err)
	return childProof{Proof: p, Witness: w}
}
