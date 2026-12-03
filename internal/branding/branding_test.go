package branding

import (
	"bytes"
	"strings"
	"testing"
)

var png1x1 = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82")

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
