// Command verifysig checks a release: SHA256SUMS.txt.sig must be a valid
// signature of SHA256SUMS.txt by a key embedded in this build
// (internal/updater/trusted_keys.txt) — the same check installed copies run
// before an update. Used by .github/workflows/release-check.yml.
//
//	go run ./tools/verifysig <version> SHA256SUMS.txt SHA256SUMS.txt.sig
package main

import (
	"fmt"
	"os"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: verifysig <version> SHA256SUMS.txt SHA256SUMS.txt.sig")
		os.Exit(2)
	}
	ver := os.Args[1]
	sums, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sig, err := os.ReadFile(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if v, err := updater.SumsVersion(sums); err != nil || v != ver {
		fmt.Fprintf(os.Stderr, "SHA256SUMS.txt is for version %q, release is %s (%v)\n", v, ver, err)
		os.Exit(1)
	}
	if err := updater.VerifySums(updater.TrustedKeys, ver, sums, sig); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ids := ""
	for _, k := range updater.TrustedKeys {
		ids += " " + updater.KeyID(k)
	}
	fmt.Printf("signature OK, version %s, trusted keys:%s\n", ver, ids)
}
