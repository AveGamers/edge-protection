package proxy

import (
	"encoding/json"
	"testing"
)

func TestWithClientProtocol(t *testing.T) {
	orig := []byte(`{"version":{"name":"Velocity 1.21","protocol":774},` +
		`"players":{"max":64,"online":3,"sample":[]},` +
		`"description":{"text":"Example"},"favicon":"data:image/png;base64,AAAA"}`)

	out := withClientProtocol(orig, 763)

	var doc struct {
		Version struct {
			Name     string `json:"name"`
			Protocol int32  `json:"protocol"`
		} `json:"version"`
		Favicon string `json:"favicon"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("result is not valid JSON: %v\n%s", err, out)
	}
	if doc.Version.Protocol != 763 {
		t.Errorf("protocol = %d, want 763 (the client's)", doc.Version.Protocol)
	}
	if doc.Version.Name != "Velocity 1.21" {
		t.Errorf("version name changed to %q — must pass through from the backend", doc.Version.Name)
	}
	if doc.Favicon != "data:image/png;base64,AAAA" {
		t.Errorf("favicon changed — must pass through byte-for-byte")
	}

	// An implausible protocol (a scanner's 0) leaves the payload untouched.
	if got := withClientProtocol(orig, 0); string(got) != string(orig) {
		t.Errorf("protocol 0 should leave the status unchanged")
	}
}
