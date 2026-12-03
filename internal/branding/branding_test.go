package branding

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var png1x1 = []byte("\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0b\x49\x44\x41\x54\x78\x9c\x63\x60\x00\x02\x00\x00\x05\x00\x01\x7a\x5e\xab\x3f\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82")

func TestSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Get(); got != (Settings{}) {
		t.Fatalf("fresh store not empty: %+v", got)
	}
	if err := s.SetText(" HolySMP Edge ", "#AABBCC", "Welcome.\nAdmins only."); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLogo(png1x1); err != nil {
		t.Fatal(err)
	}

	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := r.Get()
	if got.Name != "HolySMP Edge" || got.Accent != "#aabbcc" || got.LoginText != "Welcome.\nAdmins only." {
		t.Fatalf("text not persisted: %+v", got)
	}
	logo, ct := r.Logo()
	if ct != "image/png" || !bytes.Equal(logo, png1x1) || got.LogoVersion == 0 {
		t.Fatalf("logo not persisted: %q %d %d", ct, len(logo), got.LogoVersion)
	}

	if err := r.ClearLogo(); err != nil {
		t.Fatal(err)
	}
	if logo, ct := r.Logo(); logo != nil || ct != "" {
		t.Fatal("logo not cleared")
	}
	if again, _ := Load(dir); again.Get().LogoType != "" {
		t.Fatal("cleared logo came back after reload")
	}
}

func TestRejectsBadInput(t *testing.T) {
	s, _ := Load(t.TempDir())
	cases := map[string]func() error{
		"long name":       func() error { return s.SetText(strings.Repeat("x", 41), "", "") },
		"newline in name": func() error { return s.SetText("a\nb", "", "") },
		"control in text": func() error { return s.SetText("", "", "a\x1bb") },
		"named colour":    func() error { return s.SetText("", "red", "") },
		"css injection":   func() error { return s.SetText("", "#000000;}", "") },
		"svg logo": func() error {
			return s.SetLogo([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
		},
		"html logo":      func() error { return s.SetLogo([]byte("<html><script>x</script></html>")) },
		"empty logo":     func() error { return s.SetLogo(nil) },
		"oversized logo": func() error { return s.SetLogo(append(append([]byte{}, png1x1...), make([]byte, MaxLogoBytes)...)) },
	}
	for name, fn := range cases {
		if fn() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s.Get() != (Settings{}) {
		t.Fatalf("rejected input changed settings: %+v", s.Get())
	}
}

func TestDamagedFileFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "branding.json"), []byte(`{"name":"trunc`), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err == nil || s == nil {
		t.Fatalf("want defaults plus an error to log, got store=%v err=%v", s, err)
	}
	if s.Get() != (Settings{}) {
		t.Fatalf("damaged file must yield defaults: %+v", s.Get())
	}
	if err := s.SetText("ok", "", ""); err != nil {
		t.Fatalf("store must stay writable: %v", err)
	}
}

func TestFailedSaveKeepsPreviousLogo(t *testing.T) {
	dir := t.TempDir()
	s, _ := Load(dir)
	if err := s.SetLogo(png1x1); err != nil {
		t.Fatal(err)
	}
	// Make the metadata write fail: a directory where the JSON file goes.
	jp := filepath.Join(dir, "branding.json")
	if err := os.Remove(jp); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(jp, 0o755); err != nil {
		t.Fatal(err)
	}
	jpeg := append([]byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00"), make([]byte, 64)...)
	if err := s.SetLogo(jpeg); err == nil {
		t.Fatal("save failure must be reported")
	} else if errors.Is(err, ErrInvalid) {
		t.Fatalf("storage failure reported as invalid input: %v", err)
	}
	onDisk, _ := os.ReadFile(filepath.Join(dir, "branding-logo"))
	if !bytes.Equal(onDisk, png1x1) {
		t.Fatal("previous logo not restored on disk")
	}
	if logo, ct := s.Logo(); ct != "image/png" || !bytes.Equal(logo, png1x1) {
		t.Fatal("in-memory logo changed despite the failure")
	}
}
