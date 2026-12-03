package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func newTestAlerts(t *testing.T, reloadStatus *atomic.Int32) *EnvAlerts {
	t.Helper()
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "alertmanager.tmpl.yml")
	if err := os.WriteFile(tmpl, []byte(`url: "${DISCORD_WEBHOOK_URL}"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(reloadStatus.Load()))
	}))
	t.Cleanup(srv.Close)
	return &EnvAlerts{
		EnvPath:        filepath.Join(dir, "monitoring.env"),
		Template:       tmpl,
		RenderedConfig: filepath.Join(dir, "alertmanager.yml"),
		ReloadURL:      srv.URL,
	}
}

func TestWebhookRejectsUnsafeValues(t *testing.T) {
	var ok atomic.Int32
	ok.Store(http.StatusOK)
	a := newTestAlerts(t, &ok)
	for _, bad := range []string{"http://x.example/hook", "https://x.example/a'b", "https://x.example/a\nb", "https://user@x.example/"} {
		if err := a.SetWebhook(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestWebhookFailedReloadRestoresEverything(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	a := newTestAlerts(t, &status)
	if err := a.SetWebhook("https://x.example/first?a=1&b=2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.EnvPath, []byte("OTHER=keep\nDISCORD_WEBHOOK_URL='https://x.example/first?a=1&b=2'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	status.Store(http.StatusInternalServerError)
	if err := a.SetWebhook("https://x.example/second"); err == nil {
		t.Fatal("a failed reload must be reported")
	}
	rendered, _ := os.ReadFile(a.RenderedConfig)
	if !strings.Contains(string(rendered), "first?a=1&b=2") {
		t.Fatalf("rendered config must be restored, got %q", rendered)
	}
	env, _ := os.ReadFile(a.EnvPath)
	if strings.Contains(string(env), "second") || !strings.Contains(string(env), "OTHER=keep") {
		t.Fatalf("env file must be unchanged, got %q", env)
	}

	status.Store(http.StatusOK)
	if err := a.SetWebhook("https://x.example/second"); err != nil {
		t.Fatal(err)
	}
	env, _ = os.ReadFile(a.EnvPath)
	if !strings.Contains(string(env), "OTHER=keep") || !strings.Contains(string(env), "DISCORD_WEBHOOK_URL='https://x.example/second'") {
		t.Fatalf("other keys must survive and the value must be quoted, got %q", env)
	}
}

func TestWebhookFirstFailedReloadLeavesNoConfig(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusInternalServerError)
	a := newTestAlerts(t, &status)
	if err := a.SetWebhook("https://x.example/hook"); err == nil {
		t.Fatal("a failed reload must be reported")
	}
	if _, err := os.Stat(a.RenderedConfig); !os.IsNotExist(err) {
		t.Fatal("a rejected first config must not stay on disk for the next restart")
	}
}
