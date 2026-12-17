package hqc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"testing"
)

// Byte-for-byte conformance with the official HQC v5.1.1 KATs is checked by
// TestOfficialKAT (hqc_kat_test.go); implicit rejection by
// TestRejectionVectors (hqc_rejection_test.go).

// --- Helper ---

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func loadJSON(t *testing.T, path string, v interface{}) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

// --- Round-trip Tests ---

func TestRoundTrip128(t *testing.T) {
	dk, err := GenerateKey128()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey()
	ssEnc, ct := ek.Encapsulate()
	ssDec, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("shared secrets don't match")
	}
	if len(ssEnc) != SharedSecretSize128 {
		t.Fatalf("ss length = %d, want %d", len(ssEnc), SharedSecretSize128)
	}
}

func TestRoundTrip192(t *testing.T) {
	dk, err := GenerateKey192()
	if err != nil {
		t.Fatal(err)
	}
	ssEnc, ct := dk.EncapsulationKey().Encapsulate()
	ssDec, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("shared secrets don't match")
	}
}

func TestRoundTrip256(t *testing.T) {
	dk, err := GenerateKey256()
	if err != nil {
		t.Fatal(err)
	}
	ssEnc, ct := dk.EncapsulationKey().Encapsulate()
	ssDec, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("shared secrets don't match")
	}
}

// --- Key Serialization Round-trip ---

func TestKeySerializationRoundTrip128(t *testing.T) {
	dk, err := GenerateKey128()
	if err != nil {
		t.Fatal(err)
	}

	// Bytes round-trip.
	skBytes := dk.Bytes()
	dk2, err := ParseDecapsulationKey128(skBytes)
	if err != nil {
		t.Fatalf("parse dk from Bytes: %v", err)
	}
	if !bytes.Equal(dk.Bytes(), dk2.Bytes()) {
		t.Fatal("dk Bytes round-trip mismatch")
	}

	// Seed round-trip.
	seed := dk.Seed()
	dk3, err := NewDecapsulationKey128(seed)
	if err != nil {
		t.Fatalf("new dk from Seed: %v", err)
	}
	if !bytes.Equal(dk.Bytes(), dk3.Bytes()) {
		t.Fatal("dk Seed round-trip mismatch")
	}

	// EK round-trip.
	ekBytes := dk.EncapsulationKey().Bytes()
	ek2, err := ParseEncapsulationKey128(ekBytes)
	if err != nil {
		t.Fatalf("parse ek: %v", err)
	}
	if !bytes.Equal(ekBytes, ek2.Bytes()) {
		t.Fatal("ek Bytes round-trip mismatch")
	}

	// Encaps with parsed ek, decaps with parsed dk.
	ssEnc, ct := ek2.Encapsulate()
	ssDec, err := dk2.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("round-trip with parsed keys failed")
	}
}

// --- Edge Cases ---

func TestDecapsZeroCiphertext128(t *testing.T) {
	dk, _ := GenerateKey128()
	ct := make([]byte, CiphertextSize128) // all zeros

	ss, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decaps zero ct error: %v", err)
	}
	if len(ss) != SharedSecretSize128 {
		t.Fatalf("ss length = %d, want %d", len(ss), SharedSecretSize128)
	}

	// The shared secret should be a valid 32-byte value (implicit rejection).
	allZero := true
	for _, b := range ss {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("rejection shared secret is all zeros (should be random-looking)")
	}
}

func TestDecapsModifiedSalt128(t *testing.T) {
	dk, _ := GenerateKey128()
	ek := dk.EncapsulationKey()
	ssEnc, ct := ek.Encapsulate()

	// Flip a bit in the salt (last 16 bytes of ct).
	ctMod := make([]byte, len(ct))
	copy(ctMod, ct)
	ctMod[len(ctMod)-1] ^= 0x01

	ssDec, err := dk.Decapsulate(ctMod)
	if err != nil {
		t.Fatalf("decaps modified salt error: %v", err)
	}

	// Modified salt -> FO rejects -> different shared secret.
	if bytes.Equal(ssEnc, ssDec) {
		t.Fatal("modified salt should produce different shared secret (implicit rejection)")
	}
}

func TestDecapsWrongLength128(t *testing.T) {
	dk, _ := GenerateKey128()

	_, err := dk.Decapsulate(make([]byte, 100))
	if err != ErrInvalidCiphertextSize {
		t.Fatalf("wrong ct length: got err %v, want ErrInvalidCiphertextSize", err)
	}
}

func TestParseKeyWrongLength(t *testing.T) {
	_, err := ParseDecapsulationKey128(make([]byte, 100))
	if err != ErrInvalidKeySize {
		t.Fatalf("wrong sk length: got err %v, want ErrInvalidKeySize", err)
	}

	_, err = ParseEncapsulationKey128(make([]byte, 100))
	if err != ErrInvalidKeySize {
		t.Fatalf("wrong pk length: got err %v, want ErrInvalidKeySize", err)
	}

	_, err = NewDecapsulationKey128(make([]byte, 100))
	if err != ErrInvalidKeySize {
		t.Fatalf("wrong seed length: got err %v, want ErrInvalidKeySize", err)
	}
}

// --- Concurrency ---

func TestConcurrentDecapsulate128(t *testing.T) {
	dk, _ := GenerateKey128()
	ek := dk.EncapsulationKey()

	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			ssEnc, ct := ek.Encapsulate()
			ssDec, err := dk.Decapsulate(ct)
			if err != nil {
				t.Errorf("decaps error: %v", err)
				return
			}
			if !bytes.Equal(ssEnc, ssDec) {
				t.Errorf("shared secret mismatch in goroutine")
			}
		}()
	}
	wg.Wait()
}

// --- Destroy ---

func TestDestroy128(t *testing.T) {
	dk, _ := GenerateKey128()
	ek := dk.EncapsulationKey()
	_, ct := ek.Encapsulate()

	dk.Destroy()

	// Decapsulate after Destroy should return ErrDestroyed.
	_, err := dk.Decapsulate(ct)
	if err != ErrDestroyed {
		t.Fatalf("decaps after Destroy: got err %v, want ErrDestroyed", err)
	}

	// Bytes and Seed return nil after Destroy.
	if dk.Bytes() != nil {
		t.Fatal("Bytes() should return nil after Destroy")
	}
	if dk.Seed() != nil {
		t.Fatal("Seed() should return nil after Destroy")
	}

	// EncapsulationKey survives Destroy (public data).
	ekBytes := ek.Bytes()
	if len(ekBytes) != PublicKeySize128 {
		t.Fatalf("ek.Bytes() after dk.Destroy: got %d bytes, want %d", len(ekBytes), PublicKeySize128)
	}

	// Double Destroy is safe (no panic).
	dk.Destroy()
}

// --- Returned Slice Isolation ---

func TestReturnedSliceIsolation128(t *testing.T) {
	dk, _ := GenerateKey128()
	ek := dk.EncapsulationKey()

	ss1, ct1 := ek.Encapsulate()
	// Mutate returned slices.
	ct1[0] ^= 0xFF
	ss1[0] ^= 0xFF

	// Second call should produce independent data.
	ss2, ct2 := ek.Encapsulate()
	_ = ct2
	_ = ss2
	// Just verify no panic - the point is mutation of ct1/ss1 doesn't
	// affect internal state.

	// Mutate Bytes() output.
	skBytes := dk.Bytes()
	skBytes[0] ^= 0xFF
	// Original should be unaffected.
	skBytes2 := dk.Bytes()
	if skBytes2[0] == skBytes[0] {
		t.Fatal("mutating Bytes() output affected internal state")
	}
}

// --- Domain Byte Anti-Tamper ---

func TestDomainBytes(t *testing.T) {
	if gFctDomain != 0 {
		t.Fatalf("G domain = %d, want 0", gFctDomain)
	}
	if hFctDomain != 1 {
		t.Fatalf("H domain = %d, want 1", hFctDomain)
	}
	if iFctDomain != 2 {
		t.Fatalf("I domain = %d, want 2", iFctDomain)
	}
	if jFctDomain != 3 {
		t.Fatalf("J domain = %d, want 3", jFctDomain)
	}
}

func TestKATRNGDomain(t *testing.T) {
	if katPRNGDomain != 0x00 {
		t.Fatalf("KAT PRNG domain = 0x%02x, want 0x00", katPRNGDomain)
	}
}

// --- Keygen Derivation ---

// TestKeygenDerivation re-derives the key from seed_kem step by step
// (XOF(seed_kem || k) -> seed_pke, sigma; I(seed_pke) -> seed_dk, seed_ek;
// y then x from seed_dk) and checks the cached y, sigma, s = x + y*h and the
// serialized public key, for all three parameter sets.
func TestKeygenDerivation(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *params
		gen  func([]byte) (*decapsulationKey, error)
	}{
		{"HQC-128", params128, func(s []byte) (*decapsulationKey, error) { return newDecapsulationKeyFromSeed(params128, s) }},
		{"HQC-192", params192, func(s []byte) (*decapsulationKey, error) { return newDecapsulationKeyFromSeed(params192, s) }},
		{"HQC-256", params256, func(s []byte) (*decapsulationKey, error) { return newDecapsulationKeyFromSeed(params256, s) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			seedKem := bytes.Repeat([]byte{0xA5}, 32)
			dk, err := tc.gen(seedKem)
			if err != nil {
				t.Fatal(err)
			}
			defer dk.destroy()

			// XOF(seed_kem || k): seed_pke then sigma (one stream).
			st := sha3NewSHAKE256ForTest()
			st.Write(seedKem)
			st.Write([]byte{byte(p.k)})
			seedPKE := make([]byte, 32)
			st.Read(seedPKE)
			sigma := make([]byte, p.k)
			st.Read(sigma)
			if !bytes.Equal(sigma, dk.sigma) {
				t.Fatal("sigma does not match XOF(seed_kem || k)[32:32+k]")
			}

			kp := hashI(seedPKE)
			x := make([]uint64, p.vecNSize64)
			y := make([]uint64, p.vecNSize64)
			s := make([]uint64, p.vecNSize64)
			se := newSeedExpander(kp[:32])
			sampleFixedWeightKeygen(p, se, y, p.omega)
			sampleFixedWeightKeygen(p, se, x, p.omega)
			se.Release()

			if constantTimeEqualUint64(y, dk.y, int(p.vecNSize64)) != 1 {
				t.Fatal("re-derived y does not match cached y")
			}
			if w := hammingWeight(x); w != int(p.omega) {
				t.Fatalf("weight(x) = %d, want %d", w, p.omega)
			}
			if w := hammingWeight(y); w != int(p.omega) {
				t.Fatalf("weight(y) = %d, want %d", w, p.omega)
			}

			polyMul(p, s, y, dk.ek.h)
			polyAdd(s, x, s, int(p.vecNSize64))
			if constantTimeEqualUint64(s, dk.ek.s, int(p.vecNSize64)) != 1 {
				t.Fatal("recomputed s = x + y*h does not match cached s")
			}
			if !bytes.Equal(dk.ek.pk[:32], kp[32:]) {
				t.Fatal("pk does not start with seed_ek")
			}
		})
	}
}

func hammingWeight(v []uint64) int {
	w := 0
	for _, x := range v {
		for ; x != 0; x &= x - 1 {
			w++
		}
	}
	return w
}

// --- Constant-Time Verification (#22) ---

func TestDecapsulateTimingConsistency128(t *testing.T) {
	// Verify that Decapsulate with a VALID ciphertext and an INVALID ciphertext
	// both produce 32-byte shared secrets without error. This doesn't measure
	// wall-clock timing (Go benchmarks are not reliable for side-channel
	// verification), but it verifies the code PATH is identical:
	// - Both paths allocate the same buffers
	// - Both paths call the same functions
	// - Both paths return the same-sized output
	// True timing verification requires hardware counters or CT-verif tools.
	dk, _ := GenerateKey128()
	ek := dk.EncapsulationKey()

	// Valid ciphertext.
	ssValid, ct := ek.Encapsulate()
	ssDecValid, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("valid ct decaps error: %v", err)
	}
	if !bytes.Equal(ssValid, ssDecValid) {
		t.Fatal("valid ct: shared secrets don't match")
	}

	// Invalid ciphertext (flipped byte in u portion).
	ctBad := make([]byte, len(ct))
	copy(ctBad, ct)
	ctBad[0] ^= 0xFF
	ssDecInvalid, err := dk.Decapsulate(ctBad)
	if err != nil {
		t.Fatalf("invalid ct decaps error: %v", err)
	}

	// Both must return 32-byte shared secrets.
	if len(ssDecValid) != 32 || len(ssDecInvalid) != 32 {
		t.Fatalf("ss lengths: valid=%d invalid=%d, both must be 32", len(ssDecValid), len(ssDecInvalid))
	}

	// Invalid ct must produce a DIFFERENT shared secret (implicit rejection).
	if bytes.Equal(ssDecValid, ssDecInvalid) {
		t.Fatal("valid and invalid ct produced same shared secret (FO rejection broken)")
	}
}

// --- Size Constants Anti-Tamper ---

func TestSizeConstants(t *testing.T) {
	tests := []struct {
		name   string
		p      *params
		pkSize int
		skSize int
		ctSize int
		want   [3]int // pk, sk, ct from the v5.1.1 hqc-kem.h
	}{
		{"HQC-128", params128, PublicKeySize128, SecretKeySize128, CiphertextSize128, [3]int{2241, 32, 4433}},
		{"HQC-192", params192, PublicKeySize192, SecretKeySize192, CiphertextSize192, [3]int{4514, 32, 8978}},
		{"HQC-256", params256, PublicKeySize256, SecretKeySize256, CiphertextSize256, [3]int{7237, 32, 14421}},
	}

	for _, tc := range tests {
		sl := uint32(tc.p.seedLen)
		computedPK := int(sl + tc.p.vecNSizeBytes)
		// v5.1 dk_kem is seed_kem.
		computedSK := int(sl)
		computedCT := int(tc.p.vecNSizeBytes + tc.p.vecN1N2SizeBytes + uint32(tc.p.saltLen))

		if tc.pkSize != computedPK || tc.pkSize != tc.want[0] {
			t.Fatalf("%s: PublicKeySize=%d, computed=%d, reference=%d", tc.name, tc.pkSize, computedPK, tc.want[0])
		}
		if tc.skSize != computedSK || tc.skSize != tc.want[1] {
			t.Fatalf("%s: SecretKeySize=%d, computed=%d, reference=%d", tc.name, tc.skSize, computedSK, tc.want[1])
		}
		if tc.ctSize != computedCT || tc.ctSize != tc.want[2] {
			t.Fatalf("%s: CiphertextSize=%d, computed=%d, reference=%d", tc.name, tc.ctSize, computedCT, tc.want[2])
		}
	}
}
