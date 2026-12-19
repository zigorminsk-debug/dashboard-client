package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// TestInstallAgentScriptInSync keeps the console copy of install-agent.sh
// (the source of agentInfo.linuxScriptSha256) identical to the release file.
func TestInstallAgentScriptInSync(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "linux", "install-agent.sh"))
	if err != nil {
		t.Fatalf("installer/linux/install-agent.sh: %v", err)
	}
	if string(b) != installAgentScript {
		t.Fatal("installer/linux/install-agent.sh и installAgentScript (install_linux_script.go) разошлись — перегенерируйте копию из файла")
	}
	h := sha256.Sum256(b)
	if got, want := linuxScriptSHA256(), hex.EncodeToString(h[:]); got != want {
		t.Fatalf("linuxScriptSHA256() = %s, нужно %s", got, want)
	}
	if len(linuxScriptSHA256()) != 64 {
		t.Fatalf("len(linuxScriptSHA256()) = %d", len(linuxScriptSHA256()))
	}
}
