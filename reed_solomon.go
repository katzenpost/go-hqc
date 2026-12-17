package hqc

// Reed-Solomon encoding and decoding over GF(2^8)
// (HQC v5.1.1 src/ref/reed_solomon.c).
//
// Decoding corrects the message part only: syndromes, constant-time
// Berlekamp-Massey, a Chien search restricted to the k message positions and
// Forney error values with one batched inversion. All steps run in constant
// time (fixed loop bounds, masks instead of secret-dependent branches).

// rsEncode performs systematic RS encoding using an LFSR shift register.
// Message bytes go into the high positions, parity into the low positions.
func rsEncode(p *params, cdw []uint8, msg []uint8) {
	paramK := int(p.k)
	paramN1 := int(p.n1)
	parity := paramN1 - paramK

	// The shift register starts from an all-zero state.
	for i := 0; i < parity; i++ {
		cdw[i] = 0
	}

	for i := 0; i < paramK; i++ {
		// Message processed in reverse order (high-degree terms first).
		gateValue := uint16(msg[paramK-1-i] ^ cdw[parity-1])
		for k := parity - 1; k > 0; k-- {
			cdw[k] = cdw[k-1] ^ uint8(gfMul(gateValue, uint16(p.rsPolyCoefs[k])))
		}
		cdw[0] = uint8(gfMul(gateValue, uint16(p.rsPolyCoefs[0])))
	}

	// Copy message into systematic positions.
	copy(cdw[parity:paramN1], msg[:paramK])
}

// rsNonzeroMask returns 0xFFFF if x != 0, 0 otherwise (constant-time).
func rsNonzeroMask(x uint16) uint16 {
	return uint16(0) - ((x ^ (uint16(0) - x)) >> 15)
}

// rsIsZero returns 1 if x == 0, 0 otherwise (constant-time).
func rsIsZero(x uint8) uint8 {
	t := uint16(x)
	t |= uint16(0) - t
	return uint8(((t >> 8) ^ 1) & 1)
}

// computeSyndromes computes 2*delta syndromes of the received codeword.
// syndromes[i] = sum_{j=0}^{N1-1} cdw[j] * alpha^((i+1)*j).
func computeSyndromes(p *params, syndromes []uint16, cdw []uint8) {
	paramN1 := int(p.n1)
	nSynd := int(2 * p.delta)

	for i := 0; i < nSynd; i++ {
		var s uint16
		for j := 1; j < paramN1; j++ {
			s ^= gfMul(uint16(cdw[j]), p.alphaIjPow[i][j-1])
		}
		syndromes[i] = s ^ uint16(cdw[0])
	}
}

// computeErrorLocatorPolynomial computes the error-locator polynomial sigma
// (delta+1 coefficients) with constant-time Berlekamp-Massey.
func computeErrorLocatorPolynomial(p *params, sigma []uint16, syndrome []uint16) {
	t := int(p.delta)

	var degSigma uint16
	sigmaMu := make([]uint16, t+1)
	var degSigmaMu uint16
	xSigmaRho := make([]uint16, t+1)
	xSigmaRho[1] = 1
	var degSigmaRho uint16
	rho := uint16(0xFFFF)
	dRho := uint16(1)
	dMu := syndrome[0]

	defer func() {
		ZeroUint16s(sigmaMu)
		ZeroUint16s(xSigmaRho)
	}()

	for i := range sigma[:t+1] {
		sigma[i] = 0
	}
	sigma[0] = 1

	for mu := 0; mu < 2*t; mu++ {
		dNonzeroMask := uint16(0) - ((uint16(0) - dMu) >> 15)

		copy(sigmaMu, sigma[:t+1])
		degSigmaMu = degSigma

		dMuOverDRho := gfMul(dMu, gfInverse(dRho))
		for i := 1; i <= mu+1 && i <= t; i++ {
			sigma[i] ^= gfMul(dMuOverDRho, xSigmaRho[i])
		}

		degXSigmaRho := (uint16(mu) - rho) + degSigmaRho
		degWouldGrowMask := uint16(0) - ((degSigmaMu - degXSigmaRho) >> 15)

		promoteMask := dNonzeroMask & degWouldGrowMask

		degSigma ^= promoteMask & (degXSigmaRho ^ degSigma)

		for i := t; i > 0; i-- {
			xSigmaRho[i] = (promoteMask & sigmaMu[i-1]) ^ (^promoteMask & xSigmaRho[i-1])
		}
		degSigmaRho ^= promoteMask & (degSigmaMu ^ degSigmaRho)
		rho ^= promoteMask & (uint16(mu) ^ rho)
		dRho ^= promoteMask & (dMu ^ dRho)

		if mu+1 < 2*t {
			dMu = syndrome[mu+1]
			for i := 1; i <= mu+1 && i <= t; i++ {
				dMu ^= gfMul(sigma[i], syndrome[mu+1-i])
			}
		}
	}
}

// evaluatePolyAtPowers computes poly[0] + sum_{j=1..delta} poly[j] * betaPows[j-1].
func evaluatePolyAtPowers(poly []uint16, betaPows []uint8) uint16 {
	out := poly[0]
	for j := 1; j < len(poly); j++ {
		out ^= gfMul(poly[j], uint16(betaPows[j-1]))
	}
	return out
}

// computeErrorPositions runs the Chien search on the message positions:
// errorPositions[i] = 1 if sigma vanishes at the evaluation point of
// message byte i, 0 otherwise.
func computeErrorPositions(p *params, errorPositions []uint8, sigma []uint16) {
	for i := 0; i < int(p.k); i++ {
		val := evaluatePolyAtPowers(sigma[:p.delta+1], p.evalAlphaPow[i])
		errorPositions[i] = rsIsZero(uint8(val))
	}
}

// batchInverse inverts all k elements of a with a single field inversion.
// Zero inputs are mapped to 1 so 0 is never inverted.
func batchInverse(inv, a []uint8) {
	n := len(a)
	prefix := make([]uint8, n)
	defer ZeroBytes(prefix)

	acc := uint16(1)
	for i := 0; i < n; i++ {
		safeA := uint16(a[i] | rsIsZero(a[i]))
		prefix[i] = uint8(acc)
		acc = gfMul(acc, safeA)
	}

	invAll := gfInverse(acc)
	suffix := uint16(1)
	for i := n - 1; i >= 0; i-- {
		safeA := uint16(a[i] | rsIsZero(a[i]))
		prodExceptI := gfMul(uint16(prefix[i]), suffix)
		inv[i] = uint8(gfMul(prodExceptI, invAll))
		suffix = gfMul(suffix, safeA)
	}
}

// correctErrors computes the error values on the message positions (Forney)
// and writes the corrected message: msg[i] = cdw[n1-k+i] ^ e_i.
func correctErrors(p *params, msg []uint8, cdw []uint8, syndromes []uint16, sigma []uint16, errorPositions []uint8) {
	t := int(p.delta)
	k := int(p.k)

	z := make([]uint16, t+1)
	sigmaOdd := make([]uint16, t+1)
	numerator := make([]uint8, k)
	denominator := make([]uint8, k)
	invDenominator := make([]uint8, k)
	defer func() {
		ZeroUint16s(z)
		ZeroUint16s(sigmaOdd)
		ZeroBytes(numerator)
		ZeroBytes(denominator)
		ZeroBytes(invDenominator)
	}()

	z[0] = 1
	for i := 0; i < t; i++ {
		z[i+1] = syndromes[i]
		for j := 0; j < i; j++ {
			z[i+1] ^= gfMul(sigma[j+1], syndromes[i-1-j])
		}
		z[i+1] ^= sigma[i+1]
	}

	for i := 1; i <= t; i += 2 {
		sigmaOdd[i] = sigma[i]
	}

	for i := 0; i < k; i++ {
		betaPows := p.evalAlphaPow[i]
		numerator[i] = uint8(evaluatePolyAtPowers(z, betaPows))
		denominator[i] = uint8(evaluatePolyAtPowers(sigmaOdd, betaPows))
	}

	batchInverse(invDenominator, denominator)

	parity := int(p.n1) - k
	for i := 0; i < k; i++ {
		hasError := rsNonzeroMask(uint16(errorPositions[i]))
		denNonzero := rsNonzeroMask(uint16(denominator[i]))
		valid := hasError & denNonzero

		mag := gfMul(uint16(numerator[i]), uint16(invDenominator[i]))
		corr := uint8(valid & mag)
		msg[i] = cdw[parity+i] ^ corr
	}
}

// rsDecode decodes a received RS codeword and writes the k message bytes.
// cdw is not modified.
func rsDecode(p *params, msg []uint8, cdw []uint8) {
	t := int(p.delta)

	syndromes := make([]uint16, 2*t)
	sigma := make([]uint16, t+1)
	errorPositions := make([]uint8, p.k)

	// Zero all intermediate buffers on exit. These contain data derived
	// from the secret key's interaction with the ciphertext (noise pattern).
	defer func() {
		ZeroUint16s(syndromes)
		ZeroUint16s(sigma)
		ZeroBytes(errorPositions)
	}()

	computeSyndromes(p, syndromes, cdw)
	computeErrorLocatorPolynomial(p, sigma, syndromes)
	computeErrorPositions(p, errorPositions, sigma)
	correctErrors(p, msg, cdw, syndromes, sigma, errorPositions)
}
