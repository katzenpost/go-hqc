package hqc

import (
	"encoding/hex"
	"testing"
)

func TestSeedExpanderFoundation(t *testing.T) {
	// xof_init: SHAKE256(zeros(32)).squeeze(32), no domain byte (v5.1).
	// If SHAKE256 output differs from the reference C, nothing else will work.
	seed := make([]byte, 32)
	se := newSeedExpander(seed)

	out := make([]byte, 32)
	se.Read(out)

	expected := "f5977c8283546a63723bc31d2619124f11db4658643336741df81757d5ad3062"
	got := hex.EncodeToString(out)
	if got != expected {
		t.Fatalf("seedexpander foundation FAILED\ngot:  %s\nwant: %s", got, expected)
	}
}

func TestSeedExpanderKEMDomain(t *testing.T) {
	// xof_init_dom_sep with the HQC-1 domain k = 16:
	// SHAKE256(zeros(32) || 0x10).squeeze(32).
	se := newSeedExpanderDomain(make([]byte, 32), uint8(params128.k))
	out := make([]byte, 32)
	se.Read(out)
	expected := "59b1dec0f002e49bfeed953f5ed9b14e8b50e9b53b9c996df84458153f089c38"
	if got := hex.EncodeToString(out); got != expected {
		t.Fatalf("KEM XOF (domain k=16) FAILED\ngot:  %s\nwant: %s", got, expected)
	}
	// The KEM domain is the RS dimension k of each parameter set.
	for _, tc := range []struct {
		p    *params
		want uint16
	}{{params128, 16}, {params192, 24}, {params256, 32}} {
		if tc.p.k != tc.want {
			t.Fatalf("param_n=%d: k = %d, want %d", tc.p.n, tc.p.k, tc.want)
		}
	}
}

func TestSeedExpanderSplitReads(t *testing.T) {
	// No 8-byte alignment (since v5.0 next-release). Split reads MUST produce the same
	// stream as a single large read (direct SHAKE256 squeeze).
	seed := make([]byte, 32)

	se1 := newSeedExpander(seed)
	big := make([]byte, 300)
	se1.Read(big)

	se2 := newSeedExpander(seed)
	small1 := make([]byte, 100)
	small2 := make([]byte, 100)
	small3 := make([]byte, 100)
	se2.Read(small1)
	se2.Read(small2)
	se2.Read(small3)

	// With no alignment, ALL 300 bytes must match exactly.
	combined := make([]byte, 300)
	copy(combined[0:100], small1)
	copy(combined[100:200], small2)
	copy(combined[200:300], small3)

	if hex.EncodeToString(big) != hex.EncodeToString(combined) {
		t.Fatal("split reads diverged from single read (alignment leak?)")
	}
}

func TestSeedExpanderNonZeroSeed(t *testing.T) {
	// Verify that different seeds produce different output.
	seed1 := make([]byte, 32)
	seed2 := make([]byte, 32)
	seed2[0] = 1

	se1 := newSeedExpander(seed1)
	se2 := newSeedExpander(seed2)

	out1 := make([]byte, 32)
	out2 := make([]byte, 32)
	se1.Read(out1)
	se2.Read(out2)

	if hex.EncodeToString(out1) == hex.EncodeToString(out2) {
		t.Fatal("different seeds produced identical output")
	}
}

func TestSeedExpanderRelease(t *testing.T) {
	seed := make([]byte, 32)
	se := newSeedExpander(seed)

	out := make([]byte, 32)
	se.Read(out)

	// Release should nil the state, preventing further use.
	se.Release()
	if se.state != nil {
		t.Fatal("Release did not nil the state")
	}

	// Verify that calling Read after Release panics.
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Read after Release did not panic")
		}
	}()
	se.Read(out)
}

func TestSeedExpanderSampler1Regression(t *testing.T) {
	// Pin the first sampler1 candidate from xof_init(zeros(32)).
	// SHAKE256(zeros(32)).squeeze(3) = [0xf5, 0x97, 0x7c].
	// LE 24-bit candidate = 0x7c97f5 = 8165365 (< rejection threshold).
	// Barrett reduce: floor(8165365 * 243079 / 2^32) = 462, 8165365 - 462*17669 = 2287.
	// If this value changes, the XOF initialization, seed size, or Barrett
	// formula has been altered.
	p := params128
	seed := make([]byte, 32)
	se := newSeedExpander(seed)

	raw := make([]byte, 3)
	se.Read(raw)
	se.Release()

	candidate := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16
	if candidate != 8165365 {
		t.Fatalf("candidate = %d, want 8165365", candidate)
	}

	reduced := barrettReduceN(candidate, p.nMu, p.n)
	if reduced != 2287 {
		t.Fatalf("Barrett reduced = %d, want 2287", reduced)
	}
}
