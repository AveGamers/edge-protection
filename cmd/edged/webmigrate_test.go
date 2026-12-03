package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AveGamers/edge-protection/internal/model"
)

func TestLegacyWeb(t *testing.T) {
	dir := t.TempDir()
	ov, ti := filepath.Join(dir, "override.conf"), filepath.Join(dir, "tls.import")
	write := func(site, tls string) {
		_ = os.WriteFile(ov, []byte("[Service]\nEnvironment=EDGE_SITE="+site+"\n"), 0o644)
		_ = os.WriteFile(ti, []byte(tls+"\n"), 0o644)
	}
	write("Edge.Example.net", "tls ops@example.net")
	if w, ok := legacyWeb(ov, ti); !ok || w.Domain != "edge.example.net" || w.ACME.Email != "ops@example.net" || w.TLS != (model.TLS{}) {
		t.Fatalf("acme: %+v %v", w, ok)
	}
	write("edge.intern", "tls internal")
	if w, ok := legacyWeb(ov, ti); !ok || w.TLS.Mode != model.TLSInternal {
		t.Fatalf("internal: %+v %v", w, ok)
	}
	write(":80", "")
	if _, ok := legacyWeb(ov, ti); ok {
		t.Fatal("plain HTTP taken over as a domain")
	}
	if _, ok := legacyWeb(filepath.Join(dir, "missing"), ti); ok {
		t.Fatal("missing override taken over")
	}
}
