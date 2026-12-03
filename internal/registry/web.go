package registry

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/AveGamers/edge-protection/internal/model"
)

// Web is the dashboard site and the certificate settings every site shares.
// Secrets (EAB key, DNS credentials, private keys) live in WebSecrets, never
// here: the node is served to the dashboard.
type Web struct {
	// Domain is the dashboard's hostname. The dashboard is also always served
	// on the node's public addresses with an internal certificate, so a domain
	// that does not resolve yet never locks the admin out.
	Domain string    `json:"domain,omitempty"`
	TLS    model.TLS `json:"tls"`

	ACME         ACME          `json:"acme"`
	DNS          []DNSProvider `json:"dns,omitempty"`
	Certificates []Certificate `json:"certificates,omitempty"`
}

// ACME is the account the automatic certificates are issued under.
type ACME struct {
	Email string `json:"email,omitempty"`
	// CA is a key of ACMECAs; empty is Caddy's default (Let's Encrypt with
	// ZeroSSL as fallback). "custom" uses Directory.
	CA        string `json:"ca,omitempty"`
	Directory string `json:"directory,omitempty"`
	// EABKeyID is the external account binding key ID some CAs require; its
	// HMAC key is a secret.
	EABKeyID string `json:"eabKeyId,omitempty"`
}

// ACMECAs maps the selectable CAs to their directory URLs.
var ACMECAs = map[string]string{
	"letsencrypt":         "https://acme-v02.api.letsencrypt.org/directory",
	"letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
	"zerossl":             "https://acme.zerossl.com/v2/DV90",
	"google":              "https://dv.acme-v02.api.pki.goog/directory",
	"buypass":             "https://api.buypass.com/acme/directory",
}

// DirectoryURL is the CA's directory, empty for Caddy's default.
func (a ACME) DirectoryURL() string {
	if a.CA == "custom" {
		return a.Directory
	}
	return ACMECAs[a.CA]
}

// DNSProvider is a named DNS account for the DNS challenge.
type DNSProvider struct {
	Name     string `json:"name"`
	Provider string `json:"provider"` // key of DNSProviders
}

// DNSField is one Caddyfile option of a DNS provider module.
type DNSField struct {
	Key    string `json:"key"`
	Secret bool   `json:"secret,omitempty"`
	// Arg renders the value as the directive's argument instead of a block option.
	Arg bool `json:"-"`
}

// DNSProviders lists the caddy-dns modules built into the shipped Caddy and
// their options, taken from each module's Caddyfile parser.
var DNSProviders = map[string][]DNSField{
	"acmedns":        {{Key: "server_url"}, {Key: "username"}, {Key: "password", Secret: true}, {Key: "subdomain"}},
	"azure":          {{Key: "tenant_id"}, {Key: "client_id"}, {Key: "client_secret", Secret: true}, {Key: "subscription_id"}, {Key: "resource_group_name"}},
	"bunny":          {{Key: "access_key", Secret: true}},
	"cloudflare":     {{Key: "api_token", Secret: true}, {Key: "zone_token", Secret: true}},
	"desec":          {{Key: "token", Secret: true}},
	"digitalocean":   {{Key: "api_token", Secret: true}},
	"duckdns":        {{Key: "api_token", Secret: true}, {Key: "override_domain"}},
	"gandi":          {{Key: "bearer_token", Secret: true}, {Key: "sharing_id"}},
	"godaddy":        {{Key: "api_token", Secret: true}},
	"googleclouddns": {{Key: "gcp_project"}, {Key: "gcp_application_default"}},
	// Its v1.0.0 block parser stores the option name, not the token.
	"hetzner":   {{Key: "api_token", Secret: true, Arg: true}},
	"inwx":      {{Key: "username"}, {Key: "password", Secret: true}, {Key: "shared_secret", Secret: true}, {Key: "endpoint_url"}},
	"ionos":     {{Key: "api_token", Secret: true}},
	"linode":    {{Key: "api_token", Secret: true}, {Key: "api_url"}, {Key: "api_version"}},
	"namecheap": {{Key: "api_key", Secret: true}, {Key: "user"}, {Key: "api_endpoint"}, {Key: "client_ip"}},
	"netcup":    {{Key: "customer_number"}, {Key: "api_key", Secret: true}, {Key: "api_password", Secret: true}},
	"ovh":       {{Key: "endpoint"}, {Key: "application_key"}, {Key: "application_secret", Secret: true}, {Key: "consumer_key", Secret: true}},
	"porkbun":   {{Key: "api_key", Secret: true}, {Key: "api_secret_key", Secret: true}},
	"powerdns":  {{Key: "server_url"}, {Key: "server_id"}, {Key: "api_token", Secret: true}},
	"rfc2136":   {{Key: "server"}, {Key: "key_name"}, {Key: "key_alg"}, {Key: "key", Secret: true}},
	"route53":   {{Key: "access_key_id"}, {Key: "secret_access_key", Secret: true}, {Key: "session_token", Secret: true}, {Key: "region"}, {Key: "profile"}, {Key: "hosted_zone_id"}},
	"vultr":     {{Key: "api_token", Secret: true, Arg: true}}, // same parser bug as hetzner
}

// Certificate is an uploaded certificate. The chain is public; its private
// key is a secret.
type Certificate struct {
	Name     string    `json:"name"`
	Chain    string    `json:"chain"`
	Names    []string  `json:"names"`
	NotAfter time.Time `json:"notAfter"`
}

// ParseCertificate checks a PEM chain against its private key and returns the
// certificate with the names and expiry of its leaf.
func ParseCertificate(name, chain, key string) (Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(chain), []byte(key))
	if err != nil {
		return Certificate{}, fmt.Errorf("certificate and key do not form a valid pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Certificate{}, err
	}
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	// Re-encode so only certificates reach the rendered file, never stray text.
	var b strings.Builder
	for _, der := range pair.Certificate {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return Certificate{Name: name, Chain: b.String(), Names: names, NotAfter: leaf.NotAfter}, nil
}

// Covers reports whether the certificate is valid for host, honouring a
// leading wildcard label.
func (c Certificate) Covers(host string) bool {
	host = strings.ToLower(host)
	for _, n := range c.Names {
		n = strings.ToLower(n)
		if n == host {
			return true
		}
		if strings.HasPrefix(n, "*.") && !strings.HasPrefix(host, "*.") {
			if _, rest, ok := strings.Cut(host, "."); ok && rest == n[2:] {
				return true
			}
		}
	}
	return false
}

// validate checks the web settings and every site's reference to them.
func (w Web) validate(services []model.Service) []error {
	var errs []error
	if w.Domain != "" {
		if net.ParseIP(w.Domain) != nil || strings.HasPrefix(w.Domain, "*.") || !validDNSName(w.Domain) {
			errs = append(errs, fmt.Errorf("web: dashboard domain %q is not a valid hostname", w.Domain))
		}
	} else if w.TLS != (model.TLS{}) {
		errs = append(errs, errors.New("web: a dashboard certificate needs a domain"))
	}
	if err := w.TLS.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("web: %w", err))
	}
	switch {
	case w.ACME.CA == "custom":
		if u, err := url.Parse(w.ACME.Directory); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, errors.New("web: a custom ACME CA needs an https directory URL"))
		}
	case w.ACME.CA != "" && ACMECAs[w.ACME.CA] == "":
		errs = append(errs, fmt.Errorf("web: unknown ACME CA %q", w.ACME.CA))
	}
	if w.ACME.Email != "" && (!strings.Contains(w.ACME.Email, "@") || !safeToken(w.ACME.Email)) {
		errs = append(errs, fmt.Errorf("web: %q is not an email address", w.ACME.Email))
	}
	if !safeToken(w.ACME.EABKeyID) || !safeToken(w.ACME.Directory) {
		errs = append(errs, errors.New("web: ACME settings contain characters Caddy cannot read"))
	}

	dns := map[string]bool{}
	for _, d := range w.DNS {
		if err := validateLabel(d.Name); err != nil {
			errs = append(errs, fmt.Errorf("web: DNS provider name: %w", err))
		}
		if _, ok := DNSProviders[d.Provider]; !ok {
			errs = append(errs, fmt.Errorf("web: unknown DNS provider %q", d.Provider))
		}
		if dns[d.Name] {
			errs = append(errs, fmt.Errorf("web: DNS provider %q is defined twice", d.Name))
		}
		dns[d.Name] = true
	}
	certs := map[string]Certificate{}
	for _, c := range w.Certificates {
		if err := validateLabel(c.Name); err != nil {
			errs = append(errs, fmt.Errorf("web: certificate name: %w", err))
		}
		if _, dup := certs[c.Name]; dup {
			errs = append(errs, fmt.Errorf("web: certificate %q is defined twice", c.Name))
		}
		certs[c.Name] = c
	}

	check := func(site string, t model.TLS, hosts []string) {
		switch t.Mode {
		case model.TLSDNS:
			if !dns[t.DNS] {
				errs = append(errs, fmt.Errorf("%s: DNS provider %q does not exist", site, t.DNS))
			}
		case model.TLSCertificate:
			c, ok := certs[t.Certificate]
			if !ok {
				errs = append(errs, fmt.Errorf("%s: certificate %q does not exist", site, t.Certificate))
				return
			}
			for _, h := range hosts {
				if !c.Covers(h) {
					errs = append(errs, fmt.Errorf("%s: certificate %q does not cover %s", site, c.Name, h))
				}
			}
		}
	}
	if w.Domain != "" {
		check("web: dashboard", w.TLS, []string{w.Domain})
	}
	for _, s := range services {
		if s.Enabled && s.Protocol == model.ProtocolHTTP {
			check(fmt.Sprintf("service %q", s.Name), s.TLS, s.Hostnames)
			for _, h := range s.Hostnames {
				if w.Domain != "" && strings.EqualFold(h, w.Domain) {
					errs = append(errs, fmt.Errorf("service %q: hostname %s is the dashboard's", s.Name, h))
				}
			}
		}
	}
	return errs
}

// DNSProviderNames returns the supported provider keys, sorted.
func DNSProviderNames() []string {
	out := make([]string, 0, len(DNSProviders))
	for k := range DNSProviders {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// validLabel accepts the names used for DNS providers and certificates.
func validateLabel(s string) error {
	if s == "" || len(s) > 63 {
		return fmt.Errorf("%q must be 1 to 63 characters", s)
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return fmt.Errorf("%q may only use lowercase letters, digits and hyphens", s)
		}
	}
	return nil
}

func validDNSName(h string) bool {
	// Single labels are fine for an internal CA; ACME rejects them itself.
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(strings.ToLower(h), ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// safeToken reports whether s can be written into the Caddyfile as one raw
// (backtick) token: no backtick, no line break and no "{$", which Caddy
// expands as an environment variable even inside quotes.
func safeToken(s string) bool {
	return !strings.ContainsAny(s, "`\r\n") && !strings.Contains(s, "{$")
}
