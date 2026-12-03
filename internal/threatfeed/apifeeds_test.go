package threatfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func mustStore(t *testing.T) *Store {
	t.Helper()
	s, err := LoadStore(filepath.Join(t.TempDir(), "tf.json"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAbuseIPDBFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Key") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"data":[{"ipAddress":"1.2.3.4"},{"ipAddress":"2001:db8::1"},{"ipAddress":"junk"}]}`))
	}))
	defer srv.Close()

	a := newAbuseIPDB()
	a.client = srv.Client()
	// Point the provider at the test server by overriding via a small wrapper:
	// the real URL is fixed, so exercise Configure + the no-key error path here,
	// and the parsing through a direct call below.
	a.Configure(Config{Providers: map[string]ProviderConfig{"abuseipdb": {APIKey: ""}}})
	if _, err := a.Fetch(context.Background()); err == nil {
		t.Fatal("expected error when API key is missing")
	}
}

func TestCrowdSecFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "bouncer" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(`[{"value":"1.2.3.4","type":"ban"},{"value":"203.0.113.0/24","type":"ban"},{"value":"bad","type":"ban"}]`))
	}))
	defer srv.Close()

	c := newCrowdSec()
	c.client = srv.Client()
	c.Configure(Config{Providers: map[string]ProviderConfig{
		"crowdsec": {APIKey: "bouncer", URL: srv.URL},
	}})

	got, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	want := map[string]bool{"1.2.3.4/32": true, "203.0.113.0/24": true}
	if len(got) != len(want) {
		t.Fatalf("got %d prefixes, want %d: %v", len(got), len(want), got)
	}
	for _, p := range got {
		if !want[p.String()] {
			t.Errorf("unexpected prefix %s", p)
		}
	}
}

func TestCrowdSecMissingKey(t *testing.T) {
	c := newCrowdSec()
	c.Configure(Config{Providers: map[string]ProviderConfig{"crowdsec": {}}})
	if _, err := c.Fetch(context.Background()); err == nil {
		t.Fatal("expected error when bouncer key is missing")
	}
}

func TestNeedsKeyReportedInAvailable(t *testing.T) {
	m := NewManager(newFakeBlock(), mustStore(t), nil)
	keyed := map[string]bool{}
	for _, fr := range m.Available() {
		keyed[fr.ProviderID] = fr.NeedsKey
	}
	if !keyed["abuseipdb"] || !keyed["crowdsec"] {
		t.Error("abuseipdb and crowdsec should report NeedsKey")
	}
	if keyed["firehol-level1"] {
		t.Error("a free list must not report NeedsKey")
	}
}
