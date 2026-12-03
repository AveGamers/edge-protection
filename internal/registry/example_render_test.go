package registry

import (
	"os"
	"testing"
)

// TestWriteExamples renders all three artifacts from the live-shaped node to
// testdata, so they can be eyeballed and validated against the real tools.
// EDGE_WRITE_GOLDEN=1 go test -run TestWriteExamples ./internal/registry/
func TestWriteExamples(t *testing.T) {
	if os.Getenv("EDGE_WRITE_GOLDEN") == "" {
		t.Skip("set EDGE_WRITE_GOLDEN=1 to regenerate examples")
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	n := exampleNode()

	fw, err := n.Firewall()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := fw.Render()
	if err != nil {
		t.Fatal(err)
	}
	must(t, "generated.nft", []byte(rules))

	gf, err := n.Gate()
	if err != nil {
		t.Fatal(err)
	}
	gyaml, err := gf.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	must(t, "generated-gate.yml", gyaml)
}

func must(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile("testdata/"+name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote testdata/%s (%d bytes)", name, len(data))
}
