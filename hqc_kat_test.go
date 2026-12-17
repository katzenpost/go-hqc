package hqc

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Official HQC v5.1.1 Known Answer Tests.
//
// The reference KAT generator (tests/kats/test_kat.c with lib/nist-rng/rng.c)
// seeds NIST's AES-256 CTR DRBG with 0..47, draws 100 48-byte seeds and, for
// each seed, re-seeds the DRBG and runs keygen (one 32-byte randombytes call
// for seed_kem) and encaps (one call for m, one for the salt), printing
// count/seed/pk/sk/ct/ss. TestOfficialKAT regenerates that output byte for
// byte and compares it with SHA-256 hashes of the official
// kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp files (testdata/kat/kat.json, made
// by tools/kat-hashes). Each record is also decapsulated.
//
// Set HQC_KAT_DIR to a checkout of https://gitlab.com/pqc-hqc/hqc to also
// diff against the full .rsp files and report the first differing line.

// nistDRBG is the NIST AES-256 CTR DRBG used by the NIST PQC KAT
// generators (randombytes_init / randombytes in rng.c), without
// derivation function or reseeding.
type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func newNISTDRBG(entropy []byte) *nistDRBG {
	if len(entropy) != 48 {
		panic("nistDRBG: entropy must be 48 bytes")
	}
	d := &nistDRBG{}
	d.update(entropy)
	return d
}

func (d *nistDRBG) incV() {
	for j := 15; j >= 0; j-- {
		d.v[j]++
		if d.v[j] != 0 {
			return
		}
	}
}

func (d *nistDRBG) block(out []byte) {
	c, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	c.Encrypt(out, d.v[:])
}

func (d *nistDRBG) update(provided []byte) {
	var temp [48]byte
	for i := 0; i < 3; i++ {
		d.incV()
		d.block(temp[16*i : 16*i+16])
	}
	if provided != nil {
		for i := range temp {
			temp[i] ^= provided[i]
		}
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:])
}

// Read implements one randombytes(x, len(x)) call. Callers must request the
// exact length of each reference randombytes call: the DRBG state update
// after every call makes the split significant.
func (d *nistDRBG) Read(x []byte) (int, error) {
	var blk [16]byte
	n := len(x)
	for off := 0; off < n; off += 16 {
		d.incV()
		d.block(blk[:])
		copy(x[off:], blk[:])
	}
	d.update(nil)
	return n, nil
}

type katSet struct {
	Name    string   `json:"name"`
	File    string   `json:"file"`
	SHA256  string   `json:"sha256"`
	Records []string `json:"records"`
}

type katHashes struct {
	Tag  string   `json:"tag"`
	Sets []katSet `json:"sets"`
}

func loadKATHashes(t *testing.T) katHashes {
	t.Helper()
	data, err := os.ReadFile("testdata/kat/kat.json")
	if err != nil {
		t.Fatalf("read kat.json: %v", err)
	}
	var kh katHashes
	if err := json.Unmarshal(data, &kh); err != nil {
		t.Fatalf("parse kat.json: %v", err)
	}
	if kh.Tag != "v5.1.1" {
		t.Fatalf("kat.json tag = %q, want v5.1.1", kh.Tag)
	}
	return kh
}

// katOps abstracts one parameter set for the KAT generator.
type katOps struct {
	name   string
	keygen func(seed []byte) (pk, sk []byte, decaps func(ct []byte) []byte)
	encaps func(pk []byte, r *nistDRBG) (ct, ss []byte)
	pkSize int
	ctSize int
}

var katParamSets = []katOps{
	{
		name: "HQC-1", pkSize: PublicKeySize128, ctSize: CiphertextSize128,
		keygen: func(seed []byte) ([]byte, []byte, func([]byte) []byte) {
			dk, err := NewDecapsulationKey128(seed)
			if err != nil {
				panic(err)
			}
			return dk.EncapsulationKey().Bytes(), dk.Bytes(), func(ct []byte) []byte {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					panic(err)
				}
				return ss
			}
		},
		encaps: func(pk []byte, r *nistDRBG) ([]byte, []byte) {
			ek, err := ParseEncapsulationKey128(pk)
			if err != nil {
				panic(err)
			}
			ss, ct := ek.EncapsulateWithEntropy(r)
			return ct, ss
		},
	},
	{
		name: "HQC-3", pkSize: PublicKeySize192, ctSize: CiphertextSize192,
		keygen: func(seed []byte) ([]byte, []byte, func([]byte) []byte) {
			dk, err := NewDecapsulationKey192(seed)
			if err != nil {
				panic(err)
			}
			return dk.EncapsulationKey().Bytes(), dk.Bytes(), func(ct []byte) []byte {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					panic(err)
				}
				return ss
			}
		},
		encaps: func(pk []byte, r *nistDRBG) ([]byte, []byte) {
			ek, err := ParseEncapsulationKey192(pk)
			if err != nil {
				panic(err)
			}
			ss, ct := ek.EncapsulateWithEntropy(r)
			return ct, ss
		},
	},
	{
		name: "HQC-5", pkSize: PublicKeySize256, ctSize: CiphertextSize256,
		keygen: func(seed []byte) ([]byte, []byte, func([]byte) []byte) {
			dk, err := NewDecapsulationKey256(seed)
			if err != nil {
				panic(err)
			}
			return dk.EncapsulationKey().Bytes(), dk.Bytes(), func(ct []byte) []byte {
				ss, err := dk.Decapsulate(ct)
				if err != nil {
					panic(err)
				}
				return ss
			}
		},
		encaps: func(pk []byte, r *nistDRBG) ([]byte, []byte) {
			ek, err := ParseEncapsulationKey256(pk)
			if err != nil {
				panic(err)
			}
			ss, ct := ek.EncapsulateWithEntropy(r)
			return ct, ss
		},
	},
}

func katHex(label string, b []byte) string {
	return label + strings.ToUpper(hex.EncodeToString(b)) + "\n"
}

// generateKATRecords reproduces test_kat.c and returns the 100 records and
// the full .rsp text.
func generateKATRecords(t *testing.T, ops katOps) ([]string, string) {
	t.Helper()
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	master := newNISTDRBG(entropy[:])
	seeds := make([][]byte, 100)
	for i := range seeds {
		seeds[i] = make([]byte, 48)
		master.Read(seeds[i])
	}

	var full strings.Builder
	full.WriteString("# " + ops.name + "\n\n")
	records := make([]string, 100)
	for i, seed := range seeds {
		rng := newNISTDRBG(seed)

		seedKem := make([]byte, 32)
		rng.Read(seedKem)
		pk, sk, decaps := ops.keygen(seedKem)
		if len(pk) != ops.pkSize || len(sk) != 32 {
			t.Fatalf("%s count %d: pk/sk sizes %d/%d", ops.name, i, len(pk), len(sk))
		}

		ct, ss := ops.encaps(pk, rng)
		if len(ct) != ops.ctSize || len(ss) != 32 {
			t.Fatalf("%s count %d: ct/ss sizes %d/%d", ops.name, i, len(ct), len(ss))
		}
		if got := decaps(ct); !bytes.Equal(got, ss) {
			t.Fatalf("%s count %d: decapsulated shared secret differs", ops.name, i)
		}

		var rec strings.Builder
		fmt.Fprintf(&rec, "count = %d\n", i)
		rec.WriteString(katHex("seed = ", seed))
		rec.WriteString(katHex("pk = ", pk))
		rec.WriteString(katHex("sk = ", sk))
		rec.WriteString(katHex("ct = ", ct))
		rec.WriteString(katHex("ss = ", ss))
		rec.WriteString("\n")
		records[i] = rec.String()
		full.WriteString(records[i])
	}
	return records, full.String()
}

func TestNISTDRBGKnownSeed(t *testing.T) {
	// First 48-byte seed of every NIST PQC KAT (count = 0).
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	seed := make([]byte, 48)
	newNISTDRBG(entropy[:]).Read(seed)
	want := "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1"
	if got := strings.ToUpper(hex.EncodeToString(seed)); got != want {
		t.Fatalf("DRBG seed 0 = %s, want %s", got, want)
	}
}

func TestOfficialKAT(t *testing.T) {
	kh := loadKATHashes(t)
	if len(kh.Sets) != len(katParamSets) {
		t.Fatalf("kat.json has %d sets, want %d", len(kh.Sets), len(katParamSets))
	}
	katDir := os.Getenv("HQC_KAT_DIR")

	for i, ops := range katParamSets {
		want := kh.Sets[i]
		t.Run(ops.name, func(t *testing.T) {
			if want.Name != ops.name {
				t.Fatalf("kat.json set %d is %s, want %s", i, want.Name, ops.name)
			}
			if len(want.Records) != 100 {
				t.Fatalf("kat.json %s has %d records, want 100", ops.name, len(want.Records))
			}
			records, full := generateKATRecords(t, ops)

			if katDir != "" {
				official, err := os.ReadFile(filepath.Join(katDir, filepath.FromSlash(want.File)))
				if err != nil {
					t.Fatalf("HQC_KAT_DIR: %v", err)
				}
				gotLines := strings.Split(full, "\n")
				for n, line := range strings.Split(string(official), "\n") {
					if n >= len(gotLines) || gotLines[n] != line {
						got := ""
						if n < len(gotLines) {
							got = gotLines[n]
						}
						t.Fatalf("%s line %d differs:\n got: %.120s\nwant: %.120s", want.File, n+1, got, line)
					}
				}
			}

			bad := 0
			for n, rec := range records {
				sum := sha256.Sum256([]byte(rec))
				if hex.EncodeToString(sum[:]) != want.Records[n] {
					bad++
					if bad <= 3 {
						t.Errorf("%s count %d: record hash mismatch", ops.name, n)
					}
				}
			}
			if bad > 0 {
				t.Fatalf("%s: %d/100 records differ from the official v5.1.1 KAT", ops.name, bad)
			}

			sum := sha256.Sum256([]byte(full))
			if got := hex.EncodeToString(sum[:]); got != want.SHA256 {
				t.Fatalf("%s: PQCkemKAT_32.rsp SHA-256 = %s, want %s", ops.name, got, want.SHA256)
			}
		})
	}
}
