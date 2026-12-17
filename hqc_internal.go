package hqc

import (
	"crypto/rand"
	"crypto/sha3"
	"io"
	"sync"
)

// Domain separation bytes (HQC v5.1.1 src/common/symmetric.h).
const (
	gFctDomain = 0 // hash_g: SHA3-512
	hFctDomain = 1 // hash_h: SHA3-256
	iFctDomain = 2 // hash_i: SHA3-512
	jFctDomain = 3 // hash_j: SHA3-256
)

// hashG computes G(h_ek, m, salt) = SHA3-512(h_ek || m || salt || domain=0).
// Returns 64 bytes: K = output[0:32], theta = output[32:64].
func hashG(hEK, m, salt []byte) [64]byte {
	h := sha3.New512()
	h.Write(hEK)
	h.Write(m)
	h.Write(salt)
	h.Write([]byte{gFctDomain})
	var out [64]byte
	result := h.Sum(nil)
	if len(result) != 64 {
		panic("hqc: SHA3-512 produced wrong output length")
	}
	copy(out[:], result)
	return out
}

// hashH computes H(ek) = SHA3-256(ek || domain=1).
// Returns 32 bytes. Compresses the full public key to a fixed-size hash.
func hashH(pk []byte) [32]byte {
	h := sha3.New256()
	h.Write(pk)
	h.Write([]byte{hFctDomain})
	var out [32]byte
	result := h.Sum(nil)
	if len(result) != 32 {
		panic("hqc: SHA3-256 produced wrong output length")
	}
	copy(out[:], result)
	return out
}

// hashI computes I(seed) = SHA3-512(seed || domain=2).
// Returns 64 bytes: seed_dk = output[0:32], seed_ek = output[32:64].
func hashI(seed []byte) [64]byte {
	h := sha3.New512()
	h.Write(seed)
	h.Write([]byte{iFctDomain})
	var out [64]byte
	result := h.Sum(nil)
	if len(result) != 64 {
		panic("hqc: SHA3-512 produced wrong output length")
	}
	copy(out[:], result)
	return out
}

// hashJ computes J(h_ek, sigma, u_bytes, v_bytes, salt) = SHA3-256(...||domain=3).
// Returns 32 bytes. This is the rejection key hash for implicit rejection.
func hashJ(hEK, sigma, uBytes, vBytes, salt []byte) [32]byte {
	h := sha3.New256()
	h.Write(hEK)
	h.Write(sigma)
	h.Write(uBytes)
	h.Write(vBytes)
	h.Write(salt)
	h.Write([]byte{jFctDomain})
	var out [32]byte
	result := h.Sum(nil)
	if len(result) != 32 {
		panic("hqc: SHA3-256 produced wrong output length")
	}
	copy(out[:], result)
	return out
}

// encapsulationKey holds the parsed public key data (immutable after construction).
type encapsulationKey struct {
	p   *params
	h   []uint64 // expanded from seed_ek
	s   []uint64 // loaded from pk bytes
	hEK [32]byte // H(pk) cached at parse time
	pk  []byte   // full serialized public key
}

// decapsulationKey holds a v5.1 decapsulation key and the values derived from
// it. The serialized key (dk_kem) is the 32-byte KEM master seed seed_kem;
// everything else is re-derived from it, exactly as the reference does on
// every decapsulation, and cached here so Decapsulate does not re-run key
// generation.
type decapsulationKey struct {
	p       *params
	seedKem []byte   // dk_kem: the 32-byte KEM master seed
	sigma   []byte   // implicit-rejection value (k bytes)
	y       []uint64 // secret vector y of dk_pke (only y is needed to decrypt)
	ek      *encapsulationKey

	mu        sync.RWMutex
	destroyed bool
}

// generateKey creates a new keypair, reading the 32-byte seed_kem from
// randSource (one read, matching the reference's single randombytes call).
func generateKey(p *params, randSource io.Reader) (*decapsulationKey, error) {
	if p == nil {
		panic("hqc: nil params")
	}

	seedKem := make([]byte, p.seedLen)
	defer ZeroBytes(seedKem)
	if _, err := io.ReadFull(randSource, seedKem); err != nil {
		panic("hqc: system entropy unavailable: " + err.Error())
	}
	return newDecapsulationKeyFromSeed(p, seedKem)
}

// newDecapsulationKeyFromSeed derives the full key from the 32-byte seed_kem
// (HQC-KEM.KeyGen_internal, plus the sigma squeeze of Decaps_internal):
//
//	(seed_pke, sigma) <- XOF(seed_kem || k)
//	(ek_pke, dk_pke)  <- HQC-PKE.KeyGen(seed_pke)
//	ek_kem = ek_pke, dk_kem = seed_kem
func newDecapsulationKeyFromSeed(p *params, seed []byte) (*decapsulationKey, error) {
	if p == nil {
		panic("hqc: nil params")
	}
	if len(seed) != int(p.seedLen) {
		return nil, ErrInvalidKeySize
	}

	seedKem := make([]byte, p.seedLen)
	copy(seedKem, seed)

	kemXOF := newSeedExpanderDomain(seedKem, uint8(p.k))
	seedPKE := make([]byte, p.seedLen)
	kemXOF.Read(seedPKE)
	sigma := make([]byte, p.k)
	kemXOF.Read(sigma)
	kemXOF.Release()

	pk, y := hqcPKEKeygen(p, seedPKE)
	ZeroBytes(seedPKE)

	ek, err := parseEncapsulationKeyInternal(p, pk)
	if err != nil {
		ZeroBytes(seedKem)
		ZeroBytes(sigma)
		ZeroUint64s(y)
		return nil, err
	}

	return &decapsulationKey{
		p:       p,
		seedKem: seedKem,
		sigma:   sigma,
		y:       y,
		ek:      ek,
	}, nil
}

// parseDecapsulationKeyInternal parses a serialized decapsulation key.
// In HQC v5.1 dk_kem is the 32-byte seed_kem, so parsing is key derivation.
func parseDecapsulationKeyInternal(p *params, sk []byte) (*decapsulationKey, error) {
	if len(sk) != int(p.seedLen) {
		return nil, ErrInvalidKeySize
	}
	return newDecapsulationKeyFromSeed(p, sk)
}

// parseEncapsulationKeyInternal parses pk bytes into an encapsulationKey.
// Caches H(pk) at parse time.
func parseEncapsulationKeyInternal(p *params, pk []byte) (*encapsulationKey, error) {
	expectedSize := int(uint32(p.seedLen) + p.vecNSizeBytes)
	if len(pk) != expectedSize {
		return nil, ErrInvalidKeySize
	}

	seedEK := pk[:p.seedLen]
	h := make([]uint64, p.vecNSize64)
	s := make([]uint64, p.vecNSize64)

	// Regenerate h from seed_ek via XOF.
	ekXOF := newSeedExpander(seedEK)
	sampleRandomVector(p, ekXOF, h)
	ekXOF.Release()

	// Load s from pk bytes (as the reference does: a plain copy).
	load8Arr(s[:p.vecNSize64], pk[p.seedLen:uint32(p.seedLen)+p.vecNSizeBytes])

	pkCopy := make([]byte, len(pk))
	copy(pkCopy, pk)

	return &encapsulationKey{
		p:   p,
		h:   h,
		s:   s,
		hEK: hashH(pkCopy),
		pk:  pkCopy,
	}, nil
}

// encapsulate performs KEM encapsulation.
// m (k bytes) then salt (16 bytes) are read from randSource, one read each,
// in the reference's order. (K, theta) <- G(H(ek), m, salt).
func encapsulate(p *params, ek *encapsulationKey, randSource io.Reader) (ct, ss []byte) {
	saltBytes := int(p.saltLen)

	m := make([]byte, p.k)
	salt := make([]byte, saltBytes)

	if _, err := io.ReadFull(randSource, m); err != nil {
		panic("hqc: system entropy unavailable: " + err.Error())
	}
	if _, err := io.ReadFull(randSource, salt); err != nil {
		panic("hqc: system entropy unavailable: " + err.Error())
	}

	u := make([]uint64, p.vecNSize64)
	v := make([]uint64, p.vecN1N2Size64)

	defer func() {
		ZeroBytes(m)
		ZeroUint64s(u)
		ZeroUint64s(v)
	}()

	kTheta := hashG(ek.hEK[:], m, salt)
	defer ZeroBytes(kTheta[:])

	hqcPKEEncryptCached(p, u, v, m, kTheta[32:], ek.h, ek.s)

	// c_kem = u || v || salt.
	ctLen := int(p.vecNSizeBytes) + int(p.vecN1N2SizeBytes) + saltBytes
	ct = make([]byte, ctLen)
	store8Arr(ct[:p.vecNSizeBytes], u)
	store8Arr(ct[p.vecNSizeBytes:p.vecNSizeBytes+p.vecN1N2SizeBytes], v)
	copy(ct[p.vecNSizeBytes+p.vecN1N2SizeBytes:], salt)

	ss = make([]byte, 32)
	copy(ss, kTheta[:32])
	return ct, ss
}

// decapsulate performs KEM decapsulation (HQC-KEM.Decaps_internal).
// Always returns a 32-byte shared secret (implicit rejection via sigma).
func decapsulate(p *params, dk *decapsulationKey, ct []byte) ([]byte, error) {
	dk.mu.RLock()
	if dk.destroyed {
		dk.mu.RUnlock()
		return nil, ErrDestroyed
	}
	defer dk.mu.RUnlock()

	ctLen := int(p.vecNSizeBytes + p.vecN1N2SizeBytes + uint32(p.saltLen))
	if len(ct) != ctLen {
		return nil, ErrInvalidCiphertextSize
	}

	uCT := ct[:p.vecNSizeBytes]
	vCT := ct[p.vecNSizeBytes : p.vecNSizeBytes+p.vecN1N2SizeBytes]
	salt := ct[p.vecNSizeBytes+p.vecN1N2SizeBytes:]

	// Parse ciphertext: u, v.
	u := make([]uint64, p.vecNSize64)
	v := make([]uint64, p.vecN1N2Size64)
	load8Arr(u, uCT)
	load8Arr(v, vCT)

	m := make([]byte, p.k)
	u2 := make([]uint64, p.vecNSize64)
	v2 := make([]uint64, p.vecN1N2Size64)
	u2Bytes := make([]byte, p.vecNSizeBytes)
	v2Bytes := make([]byte, p.vecN1N2SizeBytes)

	defer func() {
		ZeroBytes(m)
		ZeroUint64s(u2)
		ZeroUint64s(v2)
		ZeroBytes(u2Bytes)
		ZeroBytes(v2Bytes)
	}()

	// m' <- HQC-PKE.Decrypt(dk_pke, c).
	hqcPKEDecryptCached(p, m, dk.y, u, v)

	// (K', theta') <- G(H(ek), m', salt); c' <- HQC-PKE.Encrypt(ek, m', theta').
	kThetaPrime := hashG(dk.ek.hEK[:], m, salt)
	defer ZeroBytes(kThetaPrime[:])
	hqcPKEEncryptCached(p, u2, v2, m, kThetaPrime[32:], dk.ek.h, dk.ek.s)
	store8Arr(u2Bytes, u2)
	store8Arr(v2Bytes, v2)

	// K_bar <- J(H(ek), sigma, c).
	kBar := hashJ(dk.ek.hEK[:], dk.sigma, uCT, vCT, salt)
	defer ZeroBytes(kBar[:])

	// result: 0 if c == c' (the salt is compared with itself, as in the
	// reference), 1 otherwise. mask = result - 1: 0xFF on success, 0 on failure.
	var result uint8
	result |= vectCompare(uCT, u2Bytes, int(p.vecNSizeBytes))
	result |= vectCompare(vCT, v2Bytes, int(p.vecN1N2SizeBytes))
	mask := result - 1

	ss := make([]byte, 32)
	for i := range ss {
		ss[i] = (kThetaPrime[i] & mask) ^ (kBar[i] &^ mask)
	}
	return ss, nil
}

// destroy zeroes all secret material in the decapsulation key.
func (dk *decapsulationKey) destroy() {
	dk.mu.Lock()
	defer dk.mu.Unlock()

	if dk.destroyed {
		return
	}

	ZeroBytes(dk.seedKem)
	ZeroBytes(dk.sigma)
	ZeroUint64s(dk.y)
	dk.destroyed = true
}

// seedBytes returns a copy of dk_kem (seed_kem), or nil after destroy.
func (dk *decapsulationKey) seedBytes() []byte {
	dk.mu.RLock()
	defer dk.mu.RUnlock()
	if dk.destroyed {
		return nil
	}
	out := make([]byte, len(dk.seedKem))
	copy(out, dk.seedKem)
	return out
}

// generateKeyFromRand is used by GenerateKeyNNN() functions.
func generateKeyFromRand(p *params) (*decapsulationKey, error) {
	return generateKey(p, rand.Reader)
}

// Version returns the HQC specification/reference version this
// implementation conforms to.
func Version() string {
	return "v5.1.1"
}
