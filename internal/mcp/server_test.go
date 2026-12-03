package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeEdged stands in for edged: it checks the session cookie and CSRF header
// the way the real API does, so the test exercises the client's auth handling.
func fakeEdged(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "edge_session", Value: "tok", Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"username": "bot", "role": "editor", "csrfToken": "csrf123"})
	})
	mux.HandleFunc("GET /api/analysis", func(w http.ResponseWriter, r *http.Request) {
		if c, _ := r.Cookie("edge_session"); c == nil || c.Value != "tok" {
			http.Error(w, `{"error":"not signed in"}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"windowPps":1234,"findings":[]}`))
	})
	mux.HandleFunc("POST /api/proposals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") != "csrf123" {
			http.Error(w, `{"error":"missing or invalid CSRF token"}`, http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"id":"` + r.PathValue("id") + `","state":"applied"}`))
	})
	return httptest.NewServer(mux)
}

// run drives the server with a canned sequence of JSON-RPC lines and returns the
// decoded responses in order.
func run(t *testing.T, srv *Server, lines ...string) []map[string]any {
	t.Helper()
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out strings.Builder
	if err := srv.Serve(in, &out, io.Discard); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resps []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("decode response %q: %v", l, err)
		}
		resps = append(resps, m)
	}
	return resps
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	backend := fakeEdged(t)
	t.Cleanup(backend.Close)
	c, err := NewClient(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login("bot", "pw", ""); err != nil {
		t.Fatalf("login: %v", err)
	}
	return NewServer(c, "test")
}

func TestInitializeAndToolsList(t *testing.T) {
	srv := newTestServer(t)
	resps := run(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	// The notification must NOT produce a response, so we expect exactly two.
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses (notification is silent), got %d: %v", len(resps), resps)
	}
	init := resps[0]["result"].(map[string]any)
	if init["protocolVersion"] != protocolVersion {
		t.Fatalf("bad protocolVersion: %v", init["protocolVersion"])
	}
	tools := resps[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) == 0 {
		t.Fatal("tools/list returned no tools")
	}
}

func TestToolCallReadThrough(t *testing.T) {
	srv := newTestServer(t)
	resps := run(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_traffic_analysis","arguments":{}}}`,
	)
	content := resps[0]["result"].(map[string]any)["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"windowPps":1234`) {
		t.Fatalf("tool did not pass through the API response: %s", text)
	}
}

func TestApproveCarriesCSRF(t *testing.T) {
	srv := newTestServer(t)
	resps := run(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"approve_proposal","arguments":{"id":"high:203.0.113.7"}}}`,
	)
	result := resps[0]["result"].(map[string]any)
	if isErr, _ := result["isError"].(bool); isErr {
		t.Fatalf("approve failed (CSRF not carried?): %v", result)
	}
	text := result["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"state":"applied"`) {
		t.Fatalf("unexpected approve result: %s", text)
	}
}

func TestApproveRequiresID(t *testing.T) {
	srv := newTestServer(t)
	resps := run(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"approve_proposal","arguments":{}}}`,
	)
	result := resps[0]["result"].(map[string]any)
	if isErr, _ := result["isError"].(bool); !isErr {
		t.Fatal("approve without id should be a tool error")
	}
}

func TestUnknownMethod(t *testing.T) {
	srv := newTestServer(t)
	resps := run(t, srv, `{"jsonrpc":"2.0","id":9,"method":"does/not/exist"}`)
	if resps[0]["error"] == nil {
		t.Fatal("unknown method should return a JSON-RPC error")
	}
}
