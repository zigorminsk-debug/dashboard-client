// Command genicon renders the application icons into assets/.
//
//	go run ./tools/genicon [outdir]
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/zigorminsk-debug/dashboard-client/internal/assets"
)

func main() {
	out := "assets"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	os.MkdirAll(out, 0755)
	sizes := []int{16, 20, 24, 32, 40, 48, 64, 128, 256}
	files := map[string][]byte{
		"netmonitor.ico": assets.ICO(assets.StyleApp, sizes...),
		"agent.ico":      assets.ICO(assets.StyleAgent, sizes...),
		"netmonitor.png": assets.PNG(256, assets.StyleApp),
		"agent.png":      assets.PNG(256, assets.StyleAgent),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(out, name), data, 0644); err != nil {
			log.Fatal(err)
		}
	}
}
