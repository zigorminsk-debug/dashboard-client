// Command verifysig checks SHA256SUMS.txt.sig of a release with the keys
// built into the programs (temporary check of a published release).
package main

import (
	"fmt"
	"os"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func main() {
	ver, sums, sig := os.Args[1], os.Args[2], os.Args[3]
	s, err := os.ReadFile(sums)
	if err != nil {
		fmt.Println("::error::", err)
		os.Exit(1)
	}
	g, err := os.ReadFile(sig)
	if err != nil {
		fmt.Println("::error::", err)
		os.Exit(1)
	}
	if len(updater.TrustedKeys) == 0 {
		fmt.Println("::error::no trusted keys")
		os.Exit(1)
	}
	if err := updater.VerifySums(updater.TrustedKeys, ver, s, g); err != nil {
		fmt.Printf("::error::signature of %s: %v\n", ver, err)
		os.Exit(1)
	}
	fmt.Printf("::notice::signature of %s is valid (key %s)\n", ver, updater.KeyID(updater.TrustedKeys[0]))
}
