package hqc

import (
	"math/bits"
	"math/rand/v2"
	"testing"
)

// rmDecodeOne decodes a single (multiplicity-repeated) RM codeword.
func rmDecodeOne(cdw []uint64, mult int) uint8 {
	var expanded, transform [128]int16
	expandAndSum(&expanded, cdw, mult)
	hadamard(&expanded, &transform)
	transform[0] -= int16(64 * mult)
	return findPeaks(&transform)
}

func rmEncodeRepeated(cdw []uint64, b uint8, mult int) {
	rmEncodeWord(cdw[:2], b)
	for c := 1; c < mult; c++ {
		cdw[2*c] = cdw[0]
		cdw[2*c+1] = cdw[1]
	}
}

func TestRMRoundTripAllBytes(t *testing.T) {
	// Encode then decode every byte value (0x00-0xFF) with no noise.
	// Must round-trip perfectly for all three param sets.
	for _, p := range []*params{params128, params192, params256} {
		mult := int(p.multiplicity)
		cdw := make([]uint64, 2*mult)
		for b := 0; b < 256; b++ {
			rmEncodeRepeated(cdw, uint8(b), mult)
			if got := rmDecodeOne(cdw, mult); got != uint8(b) {
				t.Fatalf("param_n=%d: RM round-trip failed for byte 0x%02x, got 0x%02x",
					p.n, b, got)
			}
		}
	}
}

// rmGeneratorRows are the v5.1 RM(1,7) generator rows as 32-bit words
// u32[0..3], indexed by message bit (reference reed_muller.c lists the same
// rows for bits 7..0 with the words printed from u32[3] down to u32[0]).
var rmGeneratorRows = [8][4]uint32{
	{0x55555555, 0x55555555, 0x55555555, 0x55555555}, // bit 0
	{0x33333333, 0x33333333, 0x33333333, 0x33333333}, // bit 1
	{0x0f0f0f0f, 0x0f0f0f0f, 0x0f0f0f0f, 0x0f0f0f0f}, // bit 2
	{0xff00ff00, 0xff00ff00, 0xff00ff00, 0xff00ff00}, // bit 3
	{0xffff0000, 0xffff0000, 0xffff0000, 0xffff0000}, // bit 4
	{0x00000000, 0xffffffff, 0x00000000, 0xffffffff}, // bit 5
	{0x00000000, 0x00000000, 0xffffffff, 0xffffffff}, // bit 6
	{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}, // bit 7
}

func TestRMGeneratorMatrix(t *testing.T) {
	// Independent encoder: XOR of the generator rows selected by the
	// message bits. Must agree with the masked encoder for every byte.
	for b := 0; b < 256; b++ {
		var w [4]uint32
		for bit := 0; bit < 8; bit++ {
			if b>>bit&1 == 1 {
				for i := range w {
					w[i] ^= rmGeneratorRows[bit][i]
				}
			}
		}
		want0 := uint64(w[0]) | uint64(w[1])<<32
		want1 := uint64(w[2]) | uint64(w[3])<<32

		var cdw [2]uint64
		rmEncodeWord(cdw[:], uint8(b))
		if cdw[0] != want0 || cdw[1] != want1 {
			t.Fatalf("byte 0x%02x: encode = [%016x %016x], generator matrix = [%016x %016x]",
				b, cdw[0], cdw[1], want0, want1)
		}
	}
}

func TestRMConcreteVector(t *testing.T) {
	// RM encode of 0x71 (bits 0, 4, 5, 6) under the v5.1 generator:
	// u32 = {aaaa5555, 5555aaaa, 5555aaaa, aaaa5555}.
	var cdw [2]uint64
	rmEncodeWord(cdw[:], 0x71)
	if cdw[0] != 0x5555aaaaaaaa5555 || cdw[1] != 0xaaaa55555555aaaa {
		t.Fatalf("RM(0x71) = [%016x %016x], want [5555aaaaaaaa5555 aaaa55555555aaaa]", cdw[0], cdw[1])
	}
}

func TestRMDecodeWithErrors(t *testing.T) {
	// RM(1,7) has minimum distance 64: up to 31 bit errors in each 128-bit
	// copy are always corrected.
	r := rand.New(rand.NewPCG(1, 2))
	for _, p := range []*params{params128, params192, params256} {
		mult := int(p.multiplicity)
		cdw := make([]uint64, 2*mult)
		for b := 0; b < 256; b++ {
			rmEncodeRepeated(cdw, uint8(b), mult)
			for c := 0; c < mult; c++ {
				for _, pos := range r.Perm(128)[:31] {
					cdw[2*c+pos/64] ^= 1 << (pos % 64)
				}
			}
			if got := rmDecodeOne(cdw, mult); got != uint8(b) {
				t.Fatalf("param_n=%d byte 0x%02x with 31 errors/copy decoded as 0x%02x", p.n, b, got)
			}
		}
	}
}

func TestRMBitCountAntiTamper(t *testing.T) {
	// RM(1,7) codeword weights per 128-bit block:
	// - byte 0x00: weight 0 (all zeros)
	// - byte 0x80: weight 128 (all ones, the repetition codeword)
	// - all other bytes: weight 64 (balanced, minimum distance property)
	// With MULTIPLICITY copies, total weight scales linearly.
	for _, p := range []*params{params128, params192, params256} {
		mult := int(p.multiplicity)
		cdw := make([]uint64, 2*mult)

		for b := 0; b < 256; b++ {
			rmEncodeRepeated(cdw, uint8(b), mult)

			weight := 0
			for _, w := range cdw {
				weight += bits.OnesCount64(w)
			}

			var want int
			switch {
			case b == 0:
				want = 0
			case b == 0x80:
				want = 128 * mult
			default:
				want = 64 * mult
			}

			if weight != want {
				t.Fatalf("param_n=%d byte=0x%02x: RM codeword weight=%d, want %d",
					p.n, b, weight, want)
			}
		}
	}
}

func TestRMEncodeZero(t *testing.T) {
	// Encoding 0x00 produces the all-zeros codeword.
	var cdw [2]uint64
	rmEncodeWord(cdw[:], 0x00)
	if cdw[0] != 0 || cdw[1] != 0 {
		t.Fatalf("RM encode 0x00: [%016x, %016x], want [0, 0]", cdw[0], cdw[1])
	}
}
