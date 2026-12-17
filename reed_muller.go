package hqc

// Reed-Muller RM(1,7) code: [128, 8, 64] (HQC v5.1.1 src/ref/reed_muller.c).
// Each byte is encoded into a 128-bit codeword, duplicated MULTIPLICITY times.
//
// Generator matrix (v5.1, rows for message bits 7..0, 32-bit words u32[0..3]):
//
//	ffffffff ffffffff ffffffff ffffffff
//	ffffffff ffffffff 00000000 00000000
//	ffffffff 00000000 ffffffff 00000000
//	ffff0000 ffff0000 ffff0000 ffff0000
//	ff00ff00 ff00ff00 ff00ff00 ff00ff00
//	0f0f0f0f 0f0f0f0f 0f0f0f0f 0f0f0f0f
//	33333333 33333333 33333333 33333333
//	55555555 55555555 55555555 55555555
//
// A 128-bit codeword is stored as two little-endian uint64 words:
// cword[0] = u32[0] | u32[1]<<32, cword[1] = u32[2] | u32[3]<<32.

// bit0mask copies bit 0 of x into all 32 bits.
func bit0mask(x uint32) uint32 {
	return uint32(-int32(x & 1))
}

// rmEncodeWord encodes a single byte into a 128-bit RM(1,7) codeword (2 uint64s).
func rmEncodeWord(cword []uint64, message uint8) {
	msg := uint32(message)

	// Bit 7 flips all bits (start with all-ones or all-zeros).
	firstWord := bit0mask(msg >> 7)

	// Bits 0-4 are the same for all four 32-bit quarters.
	firstWord ^= bit0mask(msg>>0) & 0x55555555
	firstWord ^= bit0mask(msg>>1) & 0x33333333
	firstWord ^= bit0mask(msg>>2) & 0x0f0f0f0f
	firstWord ^= bit0mask(msg>>3) & 0xff00ff00
	firstWord ^= bit0mask(msg>>4) & 0xffff0000

	u0 := firstWord
	// Bit 5 flips quarters 1 and 3; bit 6 flips quarters 2 and 3.
	firstWord ^= bit0mask(msg >> 5)
	u1 := firstWord
	firstWord ^= bit0mask(msg >> 6)
	u3 := firstWord
	firstWord ^= bit0mask(msg >> 5)
	u2 := firstWord

	cword[0] = uint64(u0) | uint64(u1)<<32
	cword[1] = uint64(u2) | uint64(u3)<<32
}

// hadamard performs the 7-pass fast Hadamard transform.
// src is the input (overwritten), dst receives the result.
// After 7 passes (odd count), the result is in dst.
func hadamard(src, dst *[128]int16) {
	p1 := src
	p2 := dst
	for pass := 0; pass < 7; pass++ {
		for i := 0; i < 64; i++ {
			p2[i] = p1[2*i] + p1[2*i+1]
			p2[i+64] = p1[2*i] - p1[2*i+1]
		}
		p1, p2 = p2, p1
	}
}

// expandAndSum sums MULTIPLICITY copies of a 128-bit codeword into
// an int16[128] array (values 0..MULTIPLICITY). Codeword bit (b ^ 7) of each
// byte lands in expanded position b (v5.1 bit order).
func expandAndSum(dest *[128]int16, src []uint64, multiplicity int) {
	for part := 0; part < 2; part++ {
		w := src[part]
		for bit := 0; bit < 64; bit++ {
			dest[part*64+bit] = int16((w >> uint(bit^7)) & 1)
		}
	}
	for c := 1; c < multiplicity; c++ {
		for part := 0; part < 2; part++ {
			w := src[2*c+part]
			for bit := 0; bit < 64; bit++ {
				dest[part*64+bit] += int16((w >> uint(bit^7)) & 1)
			}
		}
	}
}

// findPeaks finds the position of the largest absolute value in the
// Hadamard transform and returns the decoded byte: the position, with bit 7
// set when the peak is positive. On ties the lowest position wins.
// Constant-time: the running maximum is updated with masks.
func findPeaks(transform *[128]int16) uint8 {
	var peakAbs, peakValue, peakPos int32
	for i := int32(0); i < 128; i++ {
		t := int32(transform[i])
		// posMask is all ones if t > 0.
		posMask := -int32(uint32(-t) >> 31)
		absolute := (posMask & t) | (^posMask & -t)
		// updateMask is all ones if absolute > peakAbs.
		updateMask := -int32(uint32(peakAbs-absolute) >> 31)
		peakValue ^= updateMask & (peakValue ^ t)
		peakPos ^= updateMask & (peakPos ^ i)
		peakAbs ^= updateMask & (peakAbs ^ absolute)
	}
	// Set bit 7 if the peak is positive.
	peakPos |= int32((uint32(-peakValue) >> 31) << 7)
	return uint8(peakPos)
}

// rmEncode encodes N1 message bytes into a concatenated RM codeword.
// Each byte becomes 128 bits * MULTIPLICITY, stored as uint64 words.
// Output cdw has vecN1N2Size64 elements.
func rmEncode(p *params, cdw []uint64, msg []uint8) {
	mult := int(p.multiplicity)
	for i := 0; i < int(p.n1); i++ {
		base := 2 * i * mult
		rmEncodeWord(cdw[base:], msg[i])
		for c := 1; c < mult; c++ {
			cdw[base+2*c] = cdw[base]
			cdw[base+2*c+1] = cdw[base+1]
		}
	}
}

// rmDecode decodes a concatenated RM codeword back to N1 message bytes.
// Uses expand_and_sum + Hadamard transform + find_peaks per byte.
func rmDecode(p *params, msg []uint8, cdw []uint64) {
	mult := int(p.multiplicity)
	var expanded, transform [128]int16
	defer func() {
		zeroInt16s(expanded[:])
		zeroInt16s(transform[:])
	}()

	for i := 0; i < int(p.n1); i++ {
		expandAndSum(&expanded, cdw[2*i*mult:], mult)
		hadamard(&expanded, &transform)
		// Fix the first entry to get the half Hadamard transform.
		transform[0] -= int16(64 * mult)
		msg[i] = findPeaks(&transform)
	}
}
