package hqc

import (
	"bytes"
	"testing"
)

// TestRejectionVectors checks implicit rejection against the HQC v5.1.1
// reference: testdata/rejection.json is produced by
// tools/gen-vectors/v511_vectors.c linked against the official C code. Each
// case tampers with a valid ciphertext (a bit of u, v or the salt, a bit
// beyond n in the last byte of u, or a random ciphertext) and records the
// reference decapsulation output K_bar = J(H(ek), sigma, c).
func TestRejectionVectors(t *testing.T) {
	type rejectionCase struct {
		Case     int    `json:"case"`
		SK       string `json:"sk"`
		CT       string `json:"ct"`
		SSValid  string `json:"ss_valid"`
		SSReject string `json:"ss_reject"`
	}
	type rejectionSet struct {
		ParamSet  string          `json:"param_set"`
		Rejection []rejectionCase `json:"rejection"`
	}
	var file map[string]rejectionSet
	loadJSON(t, "testdata/rejection.json", &file)

	decaps := map[string]func(sk, ct []byte) ([]byte, error){
		"hqc-128": func(sk, ct []byte) ([]byte, error) {
			dk, err := ParseDecapsulationKey128(sk)
			if err != nil {
				return nil, err
			}
			defer dk.Destroy()
			return dk.Decapsulate(ct)
		},
		"hqc-192": func(sk, ct []byte) ([]byte, error) {
			dk, err := ParseDecapsulationKey192(sk)
			if err != nil {
				return nil, err
			}
			defer dk.Destroy()
			return dk.Decapsulate(ct)
		},
		"hqc-256": func(sk, ct []byte) ([]byte, error) {
			dk, err := ParseDecapsulationKey256(sk)
			if err != nil {
				return nil, err
			}
			defer dk.Destroy()
			return dk.Decapsulate(ct)
		},
	}

	for name, dec := range decaps {
		set, ok := file[name]
		if !ok || len(set.Rejection) != 5 {
			t.Fatalf("%s: want 5 rejection cases", name)
		}
		for _, c := range set.Rejection {
			sk := mustDecodeHex(t, c.SK)
			ct := mustDecodeHex(t, c.CT)
			want := mustDecodeHex(t, c.SSReject)
			got, err := dec(sk, ct)
			if err != nil {
				t.Fatalf("%s case %d: %v", name, c.Case, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s case %d: K_bar = %x, reference %x", name, c.Case, got, want)
			}
			if bytes.Equal(got, mustDecodeHex(t, c.SSValid)) {
				t.Fatalf("%s case %d: tampered ciphertext was accepted", name, c.Case)
			}
		}
	}
}
