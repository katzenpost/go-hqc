// Copyright (c) 2026 Satinderjit Singh
// SPDX-License-Identifier: MIT

// Command serialization demonstrates HQC key persistence: serialize a key
// to bytes, restore it, and verify the restored key produces matching
// shared secrets. In HQC v5.1 the serialized decapsulation key is the
// 32-byte seed_kem, so Bytes/Parse and Seed/New are the same round-trip.
package main

import (
	"bytes"
	"fmt"
	"log"

	"github.com/katzenpost/go-hqc"
)

func main() {
	// Generate a keypair.
	dk, err := hqc.GenerateKey128()
	if err != nil {
		log.Fatal(err)
	}
	defer dk.Destroy()

	// --- Decapsulation key serialization ---

	// Serialize the decapsulation key: the 32-byte seed_kem (v5.1 dk_kem).
	skBytes := dk.Bytes()
	fmt.Printf("Decapsulation key: %d bytes\n", len(skBytes))

	// Restore from bytes. Parsing re-derives the key pair from the seed.
	dk2, err := hqc.ParseDecapsulationKey128(skBytes)
	if err != nil {
		log.Fatal(err)
	}
	defer dk2.Destroy()

	// Verify: encapsulate with original, decapsulate with restored.
	ss1, ct := dk.EncapsulationKey().Encapsulate()
	ss2, err := dk2.Decapsulate(ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Key round-trip: %v\n", bytes.Equal(ss1, ss2))

	// Seed returns the same 32 bytes as Bytes.
	seed := dk.Seed()
	fmt.Printf("Seed equals Bytes: %v\n", bytes.Equal(seed, skBytes))

	dk3, err := hqc.NewDecapsulationKey128(seed)
	if err != nil {
		log.Fatal(err)
	}
	defer dk3.Destroy()

	// The seed-derived key is byte-identical to the original.
	fmt.Printf("Seed round-trip identical: %v\n", bytes.Equal(dk.Bytes(), dk3.Bytes()))

	// --- Public key serialization ---

	ekBytes := dk.EncapsulationKey().Bytes()
	fmt.Printf("Public key: %d bytes\n", len(ekBytes))

	ek2, err := hqc.ParseEncapsulationKey128(ekBytes)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("EK round-trip identical: %v\n", bytes.Equal(ekBytes, ek2.Bytes()))
}
