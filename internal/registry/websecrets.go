package registry

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// WebSecrets are the certificate settings that must not reach the dashboard:
// the EAB HMAC key, DNS provider options and uploaded private keys. Stored
// root-only next to the node.
type WebSecrets struct {
	EABMACKey string `json:"eabMacKey,omitempty"`
	// DNS maps a DNS provider name to its option values, secret or not.
	DNS map[string]map[string]string `json:"dns,omitempty"`
	// Keys maps a certificate name to its PEM private key.
	Keys map[string]string `json:"keys,omitempty"`
}

// LoadWebSecrets reads the secrets file; a missing file is empty.
func LoadWebSecrets(path string) (WebSecrets, error) {
	var s WebSecrets
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// Save writes the secrets file atomically, readable by root only.
func (s WebSecrets) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".web-secrets-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
