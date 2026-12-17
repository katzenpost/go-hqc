package hqc

// params holds all HQC parameters for a given security level.
// Three package-level singletons (params128, params192, params256) are
// validated at init time. This type is never exported.
//
// Values follow the official HQC v5.1.1 reference
// (src/ref/hqc-{1,3,5}/parameters.h).
type params struct {
	n       uint32 // ambient polynomial space
	n1      uint32 // RS code length
	n2      uint32 // RM code length (128 * multiplicity)
	n1n2    uint32 // concatenated code length (n1 * n2)
	omega   uint16 // secret key weight
	omegaE  uint16 // error weight
	omegaR  uint16 // encryption randomness weight
	delta   uint16 // RS correcting capacity (PARAM_T)
	k       uint16 // RS information symbols (bytes)
	g       uint16 // RS generator polynomial size (2*delta+1)
	seedLen uint16 // seed byte length (32)
	saltLen uint16 // salt byte length (16)

	// Sampling parameters
	nMu                uint32 // floor(2^32 / n), Barrett multiplier for rejection sampler
	rejectionThreshold uint32 // floor(2^24 / n) * n, rejection bound for sampler1

	// Derived sizes (computed at init)
	vecNSize64       uint32 // ceil(n / 64)
	vecN1N2Size64    uint32 // ceil(n1n2 / 64)
	vecNSizeBytes    uint32 // ceil(n / 8)
	vecN1N2SizeBytes uint32 // ceil(n1n2 / 8)
	redMask          uint64 // bitmask for top word: (1 << (n%64)) - 1
	multiplicity     uint16 // ceil(n2 / 128), RM repetition count

	// Reed-Solomon generator polynomial coefficients
	rsPolyCoefs []uint8

	// Precomputed alpha^((i+1)*(j+1)) table for RS syndrome computation.
	// Dimensions: [2*delta][n1-1]. Computed at init from gfExp.
	alphaIjPow [][]uint16

	// Precomputed powers beta^1..beta^delta for the evaluation point of each
	// message position (Chien search and Forney evaluation on the message
	// part only). beta = alpha^(-pos) with pos = (n1-k) + i for message
	// index i. Dimensions: [k][delta]. Computed at init from gfExp.
	evalAlphaPow [][]uint8
}

// ceilDiv returns ceil(a / b).
func ceilDiv(a, b uint32) uint32 {
	return (a + b - 1) / b
}

var (
	params128 *params
	params192 *params
	params256 *params
)

func init() {
	params128 = &params{
		n: 17669, n1: 46, n2: 384, n1n2: 17664,
		omega: 67, omegaE: 76, omegaR: 76,
		delta: 15, k: 16, g: 31,
		seedLen: 32, saltLen: 16,
		nMu: 243079, rejectionThreshold: 16767881,
		rsPolyCoefs: []uint8{74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1},
	}

	params192 = &params{
		n: 35851, n1: 56, n2: 640, n1n2: 35840,
		omega: 101, omegaE: 114, omegaR: 114,
		delta: 16, k: 24, g: 33,
		seedLen: 32, saltLen: 16,
		nMu: 119800, rejectionThreshold: 16742417,
		rsPolyCoefs: []uint8{56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1},
	}

	params256 = &params{
		n: 57637, n1: 90, n2: 640, n1n2: 57600,
		omega: 132, omegaE: 150, omegaR: 150,
		delta: 29, k: 32, g: 59,
		seedLen: 32, saltLen: 16,
		nMu: 74517, rejectionThreshold: 16772367,
		rsPolyCoefs: []uint8{35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1},
	}

	// Compute derived fields and validate all three param sets.
	for _, p := range []*params{params128, params192, params256} {
		initDerived(p)
		validateParams(p)
	}
}

func initDerived(p *params) {
	p.vecNSize64 = ceilDiv(p.n, 64)
	p.vecN1N2Size64 = ceilDiv(p.n1n2, 64)
	p.vecNSizeBytes = ceilDiv(p.n, 8)
	p.vecN1N2SizeBytes = ceilDiv(p.n1n2, 8)

	nbits := p.n % 64
	if nbits == 0 {
		p.redMask = ^uint64(0)
	} else {
		p.redMask = (1 << nbits) - 1
	}

	p.multiplicity = uint16(ceilDiv(p.n2, 128))

	// alpha_ij_pow[i][j] = alpha^((i+1)*(j+1)).
	rows := int(2 * p.delta)
	cols := int(p.n1 - 1)
	p.alphaIjPow = make([][]uint16, rows)
	for i := 0; i < rows; i++ {
		p.alphaIjPow[i] = make([]uint16, cols)
		for j := 0; j < cols; j++ {
			p.alphaIjPow[i][j] = gfExp[((i+1)*(j+1))%paramGFMulOrd]
		}
	}

	// eval_alpha_pow[i][j-1] = beta^j with beta = alpha^(-pos mod 255),
	// pos = (n1 - k) + i.
	p.evalAlphaPow = make([][]uint8, p.k)
	for i := 0; i < int(p.k); i++ {
		pos := int(p.n1) - int(p.k) + i
		eBeta := (paramGFMulOrd - pos%paramGFMulOrd) % paramGFMulOrd
		p.evalAlphaPow[i] = make([]uint8, p.delta)
		for j := 1; j <= int(p.delta); j++ {
			p.evalAlphaPow[i][j-1] = uint8(gfExp[(eBeta*j)%paramGFMulOrd])
		}
	}
}

func validateParams(p *params) {
	if p.n1*p.n2 != p.n1n2 {
		panic("hqc: n1*n2 != n1n2")
	}
	if p.g != 2*p.delta+1 {
		panic("hqc: g != 2*delta+1")
	}
	if uint32(p.g) != p.n1-uint32(p.k)+1 {
		panic("hqc: g != n1-k+1")
	}
	if p.n <= p.n1n2 {
		panic("hqc: n must be > n1n2")
	}
	if p.n%64 == 0 {
		panic("hqc: n must not be divisible by 64")
	}
	if uint16(len(p.rsPolyCoefs)) != p.g {
		panic("hqc: rsPolyCoefs length must equal g")
	}
	if p.seedLen != 32 {
		panic("hqc: seedLen must be 32")
	}
	if p.omegaR < p.omegaE || p.omegaR < p.omega {
		panic("hqc: omegaR must be the largest weight")
	}

	// Verify nMu = floor(2^32 / n).
	expectedNMu := uint32(uint64(1<<32) / uint64(p.n))
	if p.nMu != expectedNMu {
		panic("hqc: nMu does not match floor(2^32 / n)")
	}

	// Verify rejectionThreshold = floor(2^24 / n) * n.
	expectedThresh := uint32((uint64(1<<24) / uint64(p.n)) * uint64(p.n))
	if p.rejectionThreshold != expectedThresh {
		panic("hqc: rejectionThreshold does not match floor(2^24 / n) * n")
	}

	// Verify alpha_ij_pow / eval_alpha_pow dimensions.
	if len(p.alphaIjPow) != int(2*p.delta) {
		panic("hqc: alphaIjPow row count != 2*delta")
	}
	for i := range p.alphaIjPow {
		if len(p.alphaIjPow[i]) != int(p.n1-1) {
			panic("hqc: alphaIjPow column count != n1-1")
		}
	}
	if len(p.evalAlphaPow) != int(p.k) {
		panic("hqc: evalAlphaPow row count != k")
	}
}
