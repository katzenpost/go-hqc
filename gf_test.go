package hqc

import "testing"

func TestGfMulExhaustive(t *testing.T) {
	// Verify all 65536 multiplications produce results in GF(2^8).
	// Also verify commutativity and identity.
	for a := uint16(0); a < 256; a++ {
		for b := uint16(0); b < 256; b++ {
			r := gfMul(a, b)
			if r >= 256 {
				t.Fatalf("gfMul(%d, %d) = %d, exceeds field size", a, b, r)
			}
			// Commutativity.
			r2 := gfMul(b, a)
			if r != r2 {
				t.Fatalf("gfMul(%d, %d)=%d != gfMul(%d, %d)=%d", a, b, r, b, a, r2)
			}
		}
		// Identity: a * 1 = a.
		if gfMul(a, 1) != a {
			t.Fatalf("gfMul(%d, 1) != %d", a, a)
		}
		// Zero: a * 0 = 0.
		if gfMul(a, 0) != 0 {
			t.Fatalf("gfMul(%d, 0) != 0", a)
		}
	}
}

func TestGfSquare(t *testing.T) {
	// Verify gfSquare matches gfMul(a, a) for all elements.
	for a := uint16(0); a < 256; a++ {
		got := gfSquare(a)
		want := gfMul(a, a)
		if got != want {
			t.Fatalf("gfSquare(%d) = %d, gfMul(%d,%d) = %d", a, got, a, a, want)
		}
	}
}

func TestGfInverse(t *testing.T) {
	// Verify a * a^-1 = 1 for all non-zero elements.
	for a := uint16(1); a < 256; a++ {
		inv := gfInverse(a)
		product := gfMul(a, inv)
		if product != 1 {
			t.Fatalf("gfMul(%d, gfInverse(%d)) = %d, want 1", a, a, product)
		}
	}
	// Convention: inverse of 0 is 0.
	if gfInverse(0) != 0 {
		t.Fatal("gfInverse(0) != 0")
	}
}

// gfMulSchoolbook multiplies in GF(2^8) mod 0x11B bit by bit (independent
// reference for gfMul).
func gfMulSchoolbook(a, b uint16) uint16 {
	var r uint16
	for i := 0; i < 8; i++ {
		if b>>i&1 == 1 {
			r ^= a << i
		}
	}
	for bit := 14; bit >= 8; bit-- {
		if r>>bit&1 == 1 {
			r ^= 0x11B << (bit - 8)
		}
	}
	return r
}

func TestGfMulMatchesSchoolbook(t *testing.T) {
	// v5.1 field: x^8 + x^4 + x^3 + x + 1 (0x11B).
	for a := uint16(0); a < 256; a++ {
		for b := uint16(0); b < 256; b++ {
			if got, want := gfMul(a, b), gfMulSchoolbook(a, b); got != want {
				t.Fatalf("gfMul(%d, %d) = %d, schoolbook mod 0x11B = %d", a, b, got, want)
			}
		}
	}
}

func TestGfTablesAntiTamper(t *testing.T) {
	// Recompute gfExp independently: successive powers of alpha = 3
	// (x + 1) modulo 0x11B. This catches any corruption of the hardcoded
	// tables.
	var computedExp [258]uint16
	computedExp[0] = 1
	for i := 1; i < 258; i++ {
		prev := computedExp[i-1]
		v := prev<<1 ^ prev // prev * (x + 1)
		if v >= 256 {
			v ^= 0x11B
		}
		computedExp[i] = v
	}

	for i := 0; i < 258; i++ {
		if gfExp[i] != computedExp[i] {
			t.Fatalf("gfExp[%d] = %d, computed = %d", i, gfExp[i], computedExp[i])
		}
	}

	// alpha = 3 must be primitive: its first 255 powers are distinct.
	seen := map[uint16]bool{}
	for i := 0; i < 255; i++ {
		if seen[gfExp[i]] {
			t.Fatalf("gfExp[%d] = %d repeats: alpha is not primitive", i, gfExp[i])
		}
		seen[gfExp[i]] = true
	}

	// Verify gfLog is the inverse of gfExp.
	for i := 0; i < 255; i++ {
		if gfLog[gfExp[i]] != uint16(i) {
			t.Fatalf("gfLog[gfExp[%d]] = %d, want %d", i, gfLog[gfExp[i]], i)
		}
	}

	// Verify multiplicative order: gfExp[255] == 1.
	if gfExp[255] != 1 {
		t.Fatalf("gfExp[255] = %d, want 1 (multiplicative order)", gfExp[255])
	}

	// Verify wraparound entries (alpha, alpha^2).
	if gfExp[256] != 3 || gfExp[257] != 5 {
		t.Fatalf("gfExp wraparound wrong: [256]=%d [257]=%d", gfExp[256], gfExp[257])
	}
	if gfAlpha != 3 || paramGFPoly != 0x11B {
		t.Fatalf("field constants: alpha=%d poly=%#x, want 3, 0x11B", gfAlpha, paramGFPoly)
	}
}
func TestGfInverseViaExpLog(t *testing.T) {
	// Anti-tamper: verify gfInverse(gfExp[i]) == gfExp[255-i] for all i in [1, 254].
	for i := 1; i < 255; i++ {
		got := gfInverse(gfExp[i])
		want := gfExp[255-i]
		if got != want {
			t.Fatalf("gfInverse(gfExp[%d]) = %d, want gfExp[%d] = %d", i, got, 255-i, want)
		}
	}
}
