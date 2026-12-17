package hqc

// GF(2^8) arithmetic for the field defined by the polynomial 0x11B
// (x^8 + x^4 + x^3 + x + 1), HQC v5.1.1 src/ref/gf.c.
// All operations are constant-time (no secret-dependent branching or indexing).

const (
	paramM        = 8
	paramGFPoly   = 0x11B
	paramGFMulOrd = 255
)

// gfReductionTaps are the feedback positions of 0x11B below the leading term
// and above the constant term (bits 4, 3, 1), applied in ascending order.
var gfReductionTaps = [3]uint8{1, 3, 4}

// gfReduce reduces a polynomial x of degree <= 14 modulo 0x11B.
// Two fixed reduction steps bring the degree below 8 (reference gf_reduce).
func gfReduce(x uint16) uint16 {
	for i := 0; i < 2; i++ {
		mod := x >> paramM
		x &= (1 << paramM) - 1
		x ^= mod

		var z1 uint8
		for _, z2 := range gfReductionTaps {
			mod <<= z2 - z1
			x ^= mod
			z1 = z2
		}
	}
	return x
}

// ctSelectMask16 returns 0xFFFF if a == b, 0 otherwise, for a, b < 2^31.
func ctSelectMask16(a, b uint32) uint16 {
	tmp := a - b
	return uint16(0 - (1 - ((tmp | (0 - tmp)) >> 31)))
}

// gfCarrylessMul computes the carryless multiplication of a and b.
// Returns the 16-bit product (low byte in bits 0-7, high in 8-15).
// Algorithm mul1 of https://hal.inria.fr/inria-00188261v4 with s = 2, w = 8.
func gfCarrylessMul(a, b uint8) uint16 {
	var h, l, g uint16
	var u [4]uint16
	u[0] = 0
	u[1] = uint16(b) & 0x7F
	u[2] = u[1] << 1
	u[3] = u[2] ^ u[1]

	tmp1 := uint32(a) & 3
	for i := uint32(0); i < 4; i++ {
		g ^= u[i] & ctSelectMask16(tmp1, i)
	}

	l = g
	h = 0

	for i := uint32(2); i < 8; i += 2 {
		g = 0
		tmp3 := (uint32(a) >> i) & 3
		for j := uint32(0); j < 4; j++ {
			g ^= u[j] & ctSelectMask16(tmp3, j)
		}
		l ^= g << i
		h ^= g >> (8 - i)
	}

	// Handle top bit of b.
	bmask := uint16(0) - ((uint16(b) >> 7) & 1)
	l ^= (uint16(a) << 7) & bmask
	h ^= (uint16(a) >> 1) & bmask

	return (l & 0xFF) | (h << 8)
}

// gfMul multiplies two elements of GF(2^8).
func gfMul(a, b uint16) uint16 {
	return gfReduce(gfCarrylessMul(uint8(a), uint8(b)))
}

// gfSquare squares an element of GF(2^8).
func gfSquare(a uint16) uint16 {
	b := uint32(a)
	s := b & 1
	for i := uint32(1); i < paramM; i++ {
		b <<= 1
		// Explicit parentheses required: Go's << has lower precedence than *,
		// opposite of C. Without parens this silently computes (1<<2)*i.
		s ^= b & (1 << (2 * i))
	}
	return gfReduce(uint16(s))
}

// gfInverse computes the inverse of a in GF(2^8) as a^254.
// Uses addition chain: 1 2 3 4 7 11 15 30 60 120 127 254.
// Returns 0 for input 0.
func gfInverse(a uint16) uint16 {
	inv := gfSquare(a)       // a^2
	tmp1 := gfMul(inv, a)    // a^3
	inv = gfSquare(inv)      // a^4
	tmp2 := gfMul(inv, tmp1) // a^7
	tmp1 = gfMul(inv, tmp2)  // a^11
	inv = gfMul(tmp1, inv)   // a^15
	inv = gfSquare(inv)      // a^30
	inv = gfSquare(inv)      // a^60
	inv = gfSquare(inv)      // a^120
	inv = gfMul(inv, tmp2)   // a^127
	inv = gfSquare(inv)      // a^254
	return inv
}
