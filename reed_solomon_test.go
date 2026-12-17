package hqc

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// Official Reed-Solomon test vectors: kats/rs/hqc-{1,3,5}/rs.tv of the HQC
// v5.1.1 reference, stored gzip-compressed in testdata/rs. Each of the 800
// samples per parameter set gives message, codeword (its encoding),
// corrupted, syndromes, sigma, error_positions and decoded, across eight
// scenarios from clean codewords to full corruption (beyond the correction
// capacity, where the decoder's exact output is pinned too).
var rsTVSHA256 = map[string]string{
	"hqc-1": "745b727bbbd679649346d41e799bd8d07afd9fab1e955c5a4c8371786b41c2a3",
	"hqc-3": "57b316d844a53d47dcdc9ee6e120cbe30d815bec4ac0aa753d8c10d0dcc81f76",
	"hqc-5": "c84b656037b87e1d880ddbee6297a06bb23ebcf4a715da738835947c0be07785",
}

type rsSample struct {
	scenario string
	fields   map[string][]byte
}

func parseHexBytes(s string) ([]byte, error) {
	return hex.DecodeString(strings.ReplaceAll(s, " ", ""))
}

func loadRSTV(t *testing.T, name string) []rsSample {
	t.Helper()
	f, err := os.Open("testdata/rs/" + name + ".rs.tv.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != rsTVSHA256[name] {
		t.Fatalf("%s rs.tv SHA-256 = %s, want %s", name, got, rsTVSHA256[name])
	}

	var samples []rsSample
	var cur *rsSample
	scenario := ""
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "# ===== BEGIN SCENARIO: "):
			scenario = strings.Fields(strings.TrimPrefix(line, "# ===== BEGIN SCENARIO: "))[0]
		case line == "---":
			samples = append(samples, rsSample{scenario: scenario, fields: map[string][]byte{}})
			cur = &samples[len(samples)-1]
		case cur != nil && strings.Contains(line, " = "):
			k, v, _ := strings.Cut(line, " = ")
			b, err := parseHexBytes(v)
			if err != nil {
				t.Fatalf("%s: bad hex in %q: %v", name, line, err)
			}
			cur.fields[k] = b
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return samples
}

func lowBytes(v []uint16) []byte {
	out := make([]byte, len(v))
	for i, x := range v {
		out[i] = byte(x)
	}
	return out
}

func TestRSOfficialVectors(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *params
	}{
		{"hqc-1", params128},
		{"hqc-3", params192},
		{"hqc-5", params256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			samples := loadRSTV(t, tc.name)
			if len(samples) != 800 {
				t.Fatalf("%d samples, want 800", len(samples))
			}
			scenarios := map[string]int{}
			for n, s := range samples {
				where := fmt.Sprintf("%s sample %d (%s)", tc.name, n, s.scenario)
				f := s.fields
				for _, k := range []string{"message", "codeword", "corrupted", "syndromes", "sigma", "error_positions", "decoded"} {
					if _, ok := f[k]; !ok {
						t.Fatalf("%s: missing %s", where, k)
					}
				}
				scenarios[s.scenario]++

				cw := make([]uint8, p.n1)
				rsEncode(p, cw, f["message"])
				if !bytes.Equal(cw, f["codeword"]) {
					t.Fatalf("%s: encode\n got %x\nwant %x", where, cw, f["codeword"])
				}

				corrupted := f["corrupted"]
				syn := make([]uint16, 2*p.delta)
				computeSyndromes(p, syn, corrupted)
				if !bytes.Equal(lowBytes(syn), f["syndromes"]) {
					t.Fatalf("%s: syndromes\n got %x\nwant %x", where, lowBytes(syn), f["syndromes"])
				}

				sigma := make([]uint16, p.delta+1)
				computeErrorLocatorPolynomial(p, sigma, syn)
				if !bytes.Equal(lowBytes(sigma), f["sigma"]) {
					t.Fatalf("%s: sigma\n got %x\nwant %x", where, lowBytes(sigma), f["sigma"])
				}

				pos := make([]uint8, p.k)
				computeErrorPositions(p, pos, sigma)
				if !bytes.Equal(pos, f["error_positions"]) {
					t.Fatalf("%s: error positions\n got %x\nwant %x", where, pos, f["error_positions"])
				}

				in := bytes.Clone(corrupted)
				decoded := make([]uint8, p.k)
				rsDecode(p, decoded, in)
				if !bytes.Equal(decoded, f["decoded"]) {
					t.Fatalf("%s: decoded\n got %x\nwant %x", where, decoded, f["decoded"])
				}
				if !bytes.Equal(in, corrupted) {
					t.Fatalf("%s: rsDecode modified its input", where)
				}
			}
			if len(scenarios) != 8 {
				t.Fatalf("%d scenarios, want 8: %v", len(scenarios), scenarios)
			}
		})
	}
}

func TestRSRoundTrip(t *testing.T) {
	// Encode then decode with no errors. Must recover the original message.
	for _, p := range []*params{params128, params192, params256} {
		msg := make([]uint8, p.k)
		for i := range msg {
			msg[i] = uint8(i*37 + 13) // arbitrary non-zero pattern
		}

		cdw := make([]uint8, p.n1)
		rsEncode(p, cdw, msg)

		decoded := make([]uint8, p.k)
		rsDecode(p, decoded, cdw)

		if !bytes.Equal(decoded, msg) {
			t.Fatalf("param_n=%d: RS round-trip: got %x, want %x", p.n, decoded, msg)
		}
	}
}

func TestRSAlphaIjPowRecompute(t *testing.T) {
	// Anti-tamper: independently recompute alpha_ij_pow and verify against
	// the precomputed table in params.
	for _, p := range []*params{params128, params192, params256} {
		rows := int(2 * p.delta)
		cols := int(p.n1 - 1)

		for i := 0; i < rows; i++ {
			for j := 0; j < cols; j++ {
				expected := gfExp[((i+1)*(j+1))%paramGFMulOrd]
				got := p.alphaIjPow[i][j]
				if got != expected {
					t.Fatalf("param_n=%d: alphaIjPow[%d][%d] = %d, recomputed = %d",
						p.n, i, j, got, expected)
				}
			}
		}
	}

	// Cross-check against the reference table (src/ref/hqc-1/reed_solomon.h).
	// Row 0: alpha^(j+1) with alpha = 3 under 0x11B.
	refRow0 := []uint16{3, 5, 15, 17, 51}
	for j, want := range refRow0 {
		if params128.alphaIjPow[0][j] != want {
			t.Fatalf("HQC-128 alphaIjPow[0][%d] = %d, reference = %d",
				j, params128.alphaIjPow[0][j], want)
		}
	}
	// Row 14 (last for delta=15) starts with alpha^15 = 53 and has period 17.
	if params128.alphaIjPow[14][0] != 53 {
		t.Fatalf("HQC-128 alphaIjPow[14][0] = %d, reference = 53",
			params128.alphaIjPow[14][0])
	}
	if params128.alphaIjPow[14][16] != 1 {
		t.Fatalf("HQC-128 alphaIjPow[14][16] = %d, want 1 (period 17)",
			params128.alphaIjPow[14][16])
	}
}

func TestRSEvalAlphaPowReference(t *testing.T) {
	// Rows 0 and 15 of eval_alpha_pow in src/ref/hqc-1/reed_solomon.h
	// (beta = alpha^225 and alpha^210).
	want0 := []uint8{0x36, 0x63, 0xEF, 0xC2, 0x1D, 0x08, 0xAB, 0x35, 0x39, 0x4A, 0xE8, 0x40, 0x2F, 0xB3, 0xD3}
	want15 := []uint8{0x4A, 0xEF, 0x2F, 0x08, 0x66, 0x39, 0x63, 0x40, 0x1D, 0xD3, 0x35, 0x36, 0xE8, 0xC2, 0xB3}
	if !bytes.Equal(params128.evalAlphaPow[0], want0) {
		t.Fatalf("evalAlphaPow[0] = %x, want %x", params128.evalAlphaPow[0], want0)
	}
	if !bytes.Equal(params128.evalAlphaPow[15], want15) {
		t.Fatalf("evalAlphaPow[15] = %x, want %x", params128.evalAlphaPow[15], want15)
	}
	// Each beta must be the inverse of alpha^pos for its message position.
	for _, p := range []*params{params128, params192, params256} {
		for i := 0; i < int(p.k); i++ {
			pos := int(p.n1) - int(p.k) + i
			if gfMul(uint16(p.evalAlphaPow[i][0]), gfExp[pos%paramGFMulOrd]) != 1 {
				t.Fatalf("param_n=%d: evalAlphaPow[%d][0] is not alpha^-%d", p.n, i, pos)
			}
		}
	}
}

func TestRSPolyRootVerification(t *testing.T) {
	// Anti-tamper: the RS generator polynomial g(x) must have g(alpha^r) = 0
	// for r = 1, 2, ..., 2*delta.
	for _, p := range []*params{params128, params192, params256} {
		paramG := int(p.g)
		for r := 1; r <= int(2*p.delta); r++ {
			val := uint16(0)
			alphaR := gfExp[r]
			xpow := uint16(1)
			for i := 0; i < paramG; i++ {
				val ^= gfMul(uint16(p.rsPolyCoefs[i]), xpow)
				xpow = gfMul(xpow, alphaR)
			}
			if val != 0 {
				t.Fatalf("param_n=%d: g(alpha^%d) = %d, want 0", p.n, r, val)
			}
		}
	}
}

func TestRSDecodeVaryingErrorCounts(t *testing.T) {
	// Up to delta errors anywhere in the codeword are corrected.
	for _, p := range []*params{params128, params192, params256} {
		for _, nErr := range []int{1, int(p.delta) / 2, int(p.delta)} {
			msg := make([]uint8, p.k)
			for i := range msg {
				msg[i] = uint8(i*41 + 7)
			}

			cdw := make([]uint8, p.n1)
			rsEncode(p, cdw, msg)

			// Place errors at spread-out positions across the codeword.
			for e := 0; e < nErr; e++ {
				pos := (e * int(p.n1)) / nErr
				cdw[pos] ^= uint8(e + 1)
			}

			decoded := make([]uint8, p.k)
			rsDecode(p, decoded, cdw)
			if !bytes.Equal(decoded, msg) {
				t.Fatalf("param_n=%d nErr=%d: got %x, want %x", p.n, nErr, decoded, msg)
			}
		}
	}
}
