package hqc

// HQC-PKE IND-CPA scheme: keygen, encrypt, decrypt (HQC v5.1.1 src/ref/hqc.c).
// Internal functions only. The public API is in hqc128.go/192/256.

// hqcPKEKeygen generates a PKE keypair from seed_pke.
// I(seed_pke) -> seed_dk || seed_ek; (y, x) <- XOF(seed_dk); h <- XOF(seed_ek);
// s = x + y*h; ek_pke = seed_ek || s.
// Returns the serialized ek_pke and the secret vector y (the only part of
// dk_pke that decryption needs). The caller owns y and must zero it.
func hqcPKEKeygen(p *params, seedPKE []byte) (pk []byte, y []uint64) {
	// hash_i: SHA3-512(seed_pke || domain=2) -> 64 bytes.
	keypairSeed := hashI(seedPKE)
	seedDK := keypairSeed[:32]
	seedEK := keypairSeed[32:]

	x := make([]uint64, p.vecNSize64)
	y = make([]uint64, p.vecNSize64)
	h := make([]uint64, p.vecNSize64)
	s := make([]uint64, p.vecNSize64)

	defer func() {
		ZeroUint64s(x)
		ZeroBytes(keypairSeed[:])
	}()

	// Secret key vectors from seed_dk: y FIRST, then x.
	dkXOF := newSeedExpander(seedDK)
	sampleFixedWeightKeygen(p, dkXOF, y, p.omega)
	sampleFixedWeightKeygen(p, dkXOF, x, p.omega)
	dkXOF.Release()

	// Public key: h from seed_ek, s = x + y*h.
	ekXOF := newSeedExpander(seedEK)
	sampleRandomVector(p, ekXOF, h)
	ekXOF.Release()

	polyMul(p, s, y, h)
	polyAdd(s, x, s, int(p.vecNSize64))

	// pk = seed_ek || store8(s)
	pk = make([]byte, int(p.seedLen)+int(p.vecNSizeBytes))
	copy(pk[:p.seedLen], seedEK)
	store8Arr(pk[p.seedLen:], s[:p.vecNSize64])

	return pk, y
}

// hqcPKEEncryptCached encrypts using pre-parsed h, s vectors.
// theta is 32 bytes (seed for the encryption XOF).
// Sampling order: r2, e, r1 (NOT r1, r2, e).
// u receives vecNSize64 words; v receives vecN1N2Size64 words (it must hold
// at least vecN1N2Size64 words).
func hqcPKEEncryptCached(p *params, u, v []uint64, m, theta []byte, h, s []uint64) {
	if len(theta) < int(p.seedLen) {
		panic("hqc: theta too short for seedexpander")
	}
	r1 := make([]uint64, p.vecNSize64)
	r2 := make([]uint64, p.vecNSize64)
	e := make([]uint64, p.vecNSize64)
	tmp := make([]uint64, p.vecNSize64)

	defer func() {
		ZeroUint64s(r1)
		ZeroUint64s(r2)
		ZeroUint64s(e)
		ZeroUint64s(tmp)
	}()

	vecSE := newSeedExpander(theta[:p.seedLen])
	defer vecSE.Release()

	// r2 FIRST, then e, then r1.
	sampleFixedWeightEncrypt(p, vecSE, r2, p.omegaR)
	sampleFixedWeightEncrypt(p, vecSE, e, p.omegaE)
	sampleFixedWeightEncrypt(p, vecSE, r1, p.omegaR)

	// u = r1 + r2*h
	polyMul(p, u, r2, h)
	polyAdd(u, r1, u, int(p.vecNSize64))

	// v = C.encode(m)
	codeEncode(p, v, m)

	// v = C.encode(m) + Truncate(s*r2 + e)
	polyMul(p, tmp, r2, s)
	polyAdd(tmp, e, tmp, int(p.vecNSize64))
	vectTruncate(p, tmp)
	polyAdd(v, v, tmp, int(p.vecN1N2Size64))
}

// hqcPKEDecryptCached decrypts a ciphertext (u, v) using the secret vector y.
func hqcPKEDecryptCached(p *params, m []byte, y, u, v []uint64) {
	tmp1 := make([]uint64, p.vecNSize64)
	tmp2 := make([]uint64, p.vecNSize64)

	defer func() {
		ZeroUint64s(tmp1)
		ZeroUint64s(tmp2)
	}()

	// tmp1 = u*y (full N-bit product), truncated to N1N2 bits.
	polyMul(p, tmp1, y, u)
	vectTruncate(p, tmp1)
	// tmp2 = v - Truncate(u*y) (XOR in GF(2)).
	polyAdd(tmp2, v, tmp1, int(p.vecN1N2Size64))

	// Decode to recover m.
	codeDecode(p, m, tmp2)
}
