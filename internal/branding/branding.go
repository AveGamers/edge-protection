// Package branding stores the dashboard's look: name, accent colour, login
// text and an optional logo that also serves as the favicon.
package branding

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrInvalid marks input the caller should fix, as opposed to storage failures.
var ErrInvalid = errors.New("invalid branding")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// MaxLogoBytes caps an uploaded logo; a favicon or header logo needs far less.
const MaxLogoBytes = 256 << 10

// Settings is what the dashboard applies. Zero values mean "use the default".
type Settings struct {
	Name      string `json:"name"`
	Accent    string `json:"accent"`
	LoginText string `json:"loginText"`
	// LogoType is the sniffed content type of the stored logo, empty if none.
	LogoType string `json:"logoType,omitempty"`
	// LogoVersion changes with every upload so browsers refetch the logo.
	LogoVersion int64 `json:"logoVersion,omitempty"`
}

var accentRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// SVG is not accepted: served from the dashboard's origin it could run script.
var logoTypes = map[string]bool{
	"image/png":    true,
	"image/jpeg":   true,
	"image/webp":   true,
	"image/x-icon": true,
}

// Store persists Settings in dir/branding.json and the logo in dir/branding-logo.
type Store struct {
	mu   sync.RWMutex
	dir  string
	cur  Settings
	logo []byte
}

func (s *Store) jsonPath() string { return filepath.Join(s.dir, "branding.json") }
func (s *Store) logoPath() string { return filepath.Join(s.dir, "branding-logo") }

// Load reads the stored branding; a missing file means defaults. An unreadable
// file also yields defaults plus an error to log: cosmetics must never keep
// the control plane from starting.
func Load(dir string) (*Store, error) {
	s := &Store{dir: dir}
	data, err := os.ReadFile(s.jsonPath())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("branding: reading settings, using defaults: %w", err)
	}
	if err := json.Unmarshal(data, &s.cur); err != nil {
		s.cur = Settings{}
		return s, fmt.Errorf("branding: parsing settings, using defaults: %w", err)
	}
	if s.cur.LogoType != "" {
		logo, err := os.ReadFile(s.logoPath())
		if err != nil {
			// A lost logo file must not take the dashboard down; fall back to the default.
			s.cur.LogoType, s.cur.LogoVersion = "", 0
		} else {
			s.logo = logo
		}
	}
	return s, nil
}

// Get returns the current settings.
func (s *Store) Get() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Logo returns the stored logo and its content type, or nil if none is set.
func (s *Store) Logo() ([]byte, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.logo, s.cur.LogoType
}

// SetText validates and stores name, accent colour and login text.
func (s *Store) SetText(name, accent, loginText string) error {
	name, accent, loginText = strings.TrimSpace(name), strings.TrimSpace(accent), strings.TrimSpace(loginText)
	if err := checkText("name", name, 40, false); err != nil {
		return err
	}
	if err := checkText("login text", loginText, 300, true); err != nil {
		return err
	}
	if accent != "" && !accentRe.MatchString(accent) {
		return invalid("accent must be a colour like #2563eb")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cur
	next.Name, next.Accent, next.LoginText = name, strings.ToLower(accent), loginText
	if err := s.save(next); err != nil {
		return err
	}
	s.cur = next
	return nil
}

// SetLogo validates and stores a logo. The type is sniffed, never trusted.
func (s *Store) SetLogo(data []byte) error {
	if len(data) == 0 {
		return invalid("logo is empty")
	}
	if len(data) > MaxLogoBytes {
		return invalid("logo is larger than %d KiB", MaxLogoBytes>>10)
	}
	ct := http.DetectContentType(data)
	if !logoTypes[ct] {
		return invalid("logo must be PNG, JPEG, WebP or ICO (got %s)", ct)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeAtomic(s.logoPath(), data); err != nil {
		return fmt.Errorf("branding: writing logo: %w", err)
	}
	next := s.cur
	next.LogoType, next.LogoVersion = ct, time.Now().UnixNano()
	if err := s.save(next); err != nil {
		// Keep disk and metadata consistent: put the previous logo back.
		if s.logo != nil {
			_ = writeAtomic(s.logoPath(), s.logo)
		} else {
			_ = os.Remove(s.logoPath())
		}
		return err
	}
	s.cur, s.logo = next, data
	return nil
}

// ClearLogo removes the logo; the default mark and favicon come back.
func (s *Store) ClearLogo() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cur
	next.LogoType, next.LogoVersion = "", 0
	if err := s.save(next); err != nil {
		return err
	}
	s.cur, s.logo = next, nil
	if err := os.Remove(s.logoPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("branding: removing logo: %w", err)
	}
	return nil
}

func (s *Store) save(v Settings) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.jsonPath(), data); err != nil {
		return fmt.Errorf("branding: writing settings: %w", err)
	}
	return nil
}

func checkText(field, v string, max int, newlines bool) error {
	if utf8.RuneCountInString(v) > max {
		return invalid("%s is longer than %d characters", field, max)
	}
	for _, r := range v {
		if r == '\n' && newlines {
			continue
		}
		if unicode.IsControl(r) {
			return invalid("%s contains control characters", field)
		}
	}
	return nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".branding-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
