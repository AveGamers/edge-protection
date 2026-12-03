package model

import (
	"errors"
	"fmt"
)

// TLSMode selects how a site gets its certificate.
type TLSMode string

const (
	// TLSAuto issues the certificate from the node's ACME CA with the HTTP or
	// TLS-ALPN challenge. Needs public DNS pointing at the edge. Default.
	TLSAuto TLSMode = ""
	// TLSDNS issues from the ACME CA with the DNS challenge through a named DNS
	// provider. Works for wildcards and without inbound port 80/443.
	TLSDNS TLSMode = "dns"
	// TLSCertificate serves an uploaded certificate.
	TLSCertificate TLSMode = "certificate"
	// TLSInternal uses Caddy's local CA; browsers trust it only after import.
	TLSInternal TLSMode = "internal"
)

// TLS is a site's certificate setting.
type TLS struct {
	Mode TLSMode `json:"mode,omitempty"`
	// DNS names the DNS provider for TLSDNS.
	DNS string `json:"dns,omitempty"`
	// Certificate names the uploaded certificate for TLSCertificate.
	Certificate string `json:"certificate,omitempty"`
}

// Validate checks the setting on its own; whether the named provider or
// certificate exists is checked by the registry.
func (t TLS) Validate() error {
	switch t.Mode {
	case TLSAuto, TLSInternal:
		if t.DNS != "" || t.Certificate != "" {
			return errors.New("tls: dns and certificate are only used by their modes")
		}
	case TLSDNS:
		if t.DNS == "" || t.Certificate != "" {
			return errors.New("tls: the dns mode needs a DNS provider")
		}
	case TLSCertificate:
		if t.Certificate == "" || t.DNS != "" {
			return errors.New("tls: the certificate mode needs a certificate")
		}
	default:
		return fmt.Errorf("tls: unknown mode %q", t.Mode)
	}
	return nil
}

// Wildcards reports whether the mode can cover a wildcard hostname: ACME issues
// wildcards only through the DNS challenge.
func (t TLS) Wildcards() bool { return t.Mode != TLSAuto }
