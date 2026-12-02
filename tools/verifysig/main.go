// Temporary: verifies the signature of a published release (removed after the check).
package main

import (
	"fmt"
	"os"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func main() {
	sums, _ := os.ReadFile(os.Args[1])
	sig, _ := os.ReadFile(os.Args[2])
	if err := updater.VerifySums(updater.TrustedKeys, os.Args[3], sums, sig); err != nil {
		fmt.Printf("::error::v%s: подпись НЕ подходит: %v\n", os.Args[3], err)
		os.Exit(1)
	}
	fmt.Printf("::notice::v%s: подпись SHA256SUMS.txt верна (ключ %s)\n", os.Args[3], updater.KeyID(updater.TrustedKeys[0]))
}
