package hqc

import "github.com/katzenpost/go-hqc/internal/shake"

// seedExpander is the HQC XOF: SHAKE256 over a seed, squeezed directly.
//
// HQC v5.1.1 uses two initializations (src/common/symmetric.c):
//   - xof_init: absorbs seed only. Used for seed_dk (x, y), seed_ek (h) and
//     theta (r1, r2, e).
//   - xof_init_dom_sep: absorbs seed || k (one byte, the Reed-Solomon
//     dimension 16/24/32). Used to expand seed_kem into seed_pke and sigma,
//     binding the parameter set into the KEM key derivation.
type seedExpander struct {
	state *shake.State
}

// newSeedExpander creates an XOF from a seed (xof_init: no domain byte).
func newSeedExpander(seed []byte) *seedExpander {
	st := shake.New256()
	if n, _ := st.Write(seed); n != len(seed) {
		panic("hqc: SHAKE256 short write")
	}
	return &seedExpander{state: st}
}

// newSeedExpanderDomain creates an XOF over seed || domain
// (xof_init_dom_sep).
func newSeedExpanderDomain(seed []byte, domain uint8) *seedExpander {
	st := shake.New256()
	if n, _ := st.Write(seed); n != len(seed) {
		panic("hqc: SHAKE256 short write")
	}
	if n, _ := st.Write([]byte{domain}); n != 1 {
		panic("hqc: SHAKE256 short write")
	}
	return &seedExpander{state: st}
}

// Release resets the internal SHAKE state, clearing absorbed seed material.
// After Release, the seedExpander must not be used.
func (se *seedExpander) Release() {
	se.state.Reset()
	se.state = nil
}

// Read squeezes output from the XOF. Direct squeeze with no alignment
// padding - each byte consumed from the SHAKE state maps 1:1 to output bytes.
func (se *seedExpander) Read(output []byte) {
	n, _ := se.state.Read(output)
	if n != len(output) {
		panic("hqc: SHAKE256 short read")
	}
}
