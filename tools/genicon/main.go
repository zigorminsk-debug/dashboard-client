// Command genicon renders the application icons into assets/.
//
//	go run ./tools/genicon
package main

import (
	"image/color"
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
	agent := color.RGBA{0x12, 0x9c, 0x8a, 0xff}
	files := map[string][]byte{
		"netmonitor.ico": assets.ICO(assets.ColorBrand, 16, 24, 32, 48, 64, 128, 256),
		"agent.ico":      assets.ICO(agent, 16, 24, 32, 48, 64, 128, 256),
		"netmonitor.png": assets.PNG(256, assets.ColorBrand),
		"agent.png":      assets.PNG(256, agent),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(out, name), data, 0644); err != nil {
			log.Fatal(err)
		}
	}
}
