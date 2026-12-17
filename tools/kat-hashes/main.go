//go:build ignore

// Command kat-hashes reads the official HQC KAT response files
// (kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp of https://gitlab.com/pqc-hqc/hqc)
// and writes testdata/kat/kat.json: the SHA-256 of each whole file and of
// each of its 100 records. The full files (8.4 MB) are not committed; the Go
// KAT test regenerates every record and compares against these hashes.
//
// Usage (from the repository root):
//
//	git clone https://gitlab.com/pqc-hqc/hqc /tmp/hqc
//	git -C /tmp/hqc checkout v5.1.1
//	go run tools/kat-hashes/main.go /tmp/hqc > testdata/kat/kat.json
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type katSet struct {
	Name    string   `json:"name"`
	File    string   `json:"file"`
	SHA256  string   `json:"sha256"`
	Records []string `json:"records"`
}

type katFile struct {
	Reference string   `json:"reference"`
	Tag       string   `json:"tag"`
	Commit    string   `json:"commit"`
	Note      string   `json:"note"`
	Sets      []katSet `json:"sets"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: kat-hashes <path to pqc-hqc/hqc checkout at v5.1.1>")
		os.Exit(2)
	}
	root := os.Args[1]
	out := katFile{
		Reference: "https://gitlab.com/pqc-hqc/hqc",
		Tag:       "v5.1.1",
		Commit:    "0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f",
		Note:      "SHA-256 of kats/ref/hqc-N/PQCkemKAT_32.rsp and of each record (\"count = i\" line through the blank line that ends it). The x86_64/avx256 files are identical.",
	}
	for _, lvl := range []string{"1", "3", "5"} {
		rel := filepath.Join("kats", "ref", "hqc-"+lvl, "PQCkemKAT_32.rsp")
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sum := sha256.Sum256(data)
		set := katSet{Name: "HQC-" + lvl, File: filepath.ToSlash(rel), SHA256: hex.EncodeToString(sum[:])}
		text := string(data)
		idx := strings.Index(text, "count = ")
		if idx < 0 {
			fmt.Fprintln(os.Stderr, "no records in", rel)
			os.Exit(1)
		}
		for _, rec := range strings.SplitAfter(text[idx:], "\n\n") {
			if rec == "" {
				continue
			}
			rs := sha256.Sum256([]byte(rec))
			set.Records = append(set.Records, hex.EncodeToString(rs[:]))
		}
		out.Sets = append(out.Sets, set)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
