package model

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Service is one protected application behind the edge: a public listener, a
// set of backends, and the policy applied to clients reaching it.
type Service struct {
	// Name identifies the service in the API, in metrics and in generated
	// config. Must be a DNS-safe label.
	Name string `json:"name"`

	// Enabled services are rendered into the running configuration. Disabled
	// ones are kept but produce no rules, which makes it possible to park a
	// service without losing its definition.
	Enabled bool `json:"enabled"`

	Protocol Protocol `json:"protocol"`

	// Listen holds the public-facing bind addresses.
	Listen []ListenAddr `json:"listen"`

	// Hostnames routes host-aware protocols. A leading "*." matches one or
	// more leading labels.
	//
	// A bare "*" is deliberately NOT special-cased into a catch-all: an
	// unmatched hostname must be rejected, not silently forwarded. That
	// permissiveness is exactly the origin-exposure hole found in the
	// pre-existing gate configuration.
	Hostnames []string `json:"hostnames,omitempty"`

	Endpoints []Endpoint `json:"endpoints"`

	// Policy names the filter policy applied to this service. An empty value
	// means the default policy.
	Policy string `json:"policy,omitempty"`

	// OfflineMessage is shown to joining Minecraft Java players while the
	// backend is down. Supports § color codes.
	OfflineMessage string `json:"offlineMessage,omitempty"`

	// TLS is the certificate setting of an HTTP service.
	TLS TLS `json:"tls,omitempty"`
}

// MaxOfflineMessage is the longest offline message accepted, in characters.
const MaxOfflineMessage = 1024

// ListenAddr is a public bind address on the edge.
type ListenAddr struct {
	// Address is the bind IP. Empty means all addresses, both families.
	Address string `json:"address,omitempty"`
	Port    uint16 `json:"port"`
}

func (l ListenAddr) String() string {
	if l.Address == "" {
		return ":" + strconv.Itoa(int(l.Port))
	}
	return net.JoinHostPort(l.Address, strconv.Itoa(int(l.Port)))
}

// Endpoint is a single backend a service forwards to.
type Endpoint struct {
	Name string `json:"name"`

	// Host is an IP or DNS name, Port the backend port.
	Host string `json:"host"`
	Port uint16 `json:"port"`

	Transport Transport `json:"transport"`

	// Tunnel names the interface to route through. Required when Transport
	// needs one, forbidden otherwise.
	Tunnel string `json:"tunnel,omitempty"`

	// ProxyProtocol prepends a PROXY v2 header so the backend sees the real
	// client address.
	ProxyProtocol bool `json:"proxyProtocol"`

	// Weight biases load balancing. Zero is treated as one.
	Weight int `json:"weight,omitempty"`

	// HTTPS makes an HTTP service talk TLS to this backend; Insecure skips
	// verifying its certificate (self-signed backends).
	HTTPS    bool `json:"https,omitempty"`
	Insecure bool `json:"insecure,omitempty"`

	Health HealthCheck `json:"health"`
}

// Addr returns the dial target.
func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// HealthCheck describes how an endpoint's availability is probed. Probing is
// transport-independent: it dials Endpoint.Addr() over whatever path the
// transport establishes.
type HealthCheck struct {
	// Disabled turns probing off. The endpoint is then always considered up.
	Disabled bool `json:"disabled,omitempty"`

	Interval time.Duration `json:"interval,omitempty"`
	Timeout  time.Duration `json:"timeout,omitempty"`

	// Rise and Fall are the consecutive probe counts needed to change state.
	// Requiring more than one of each keeps a single dropped packet from
	// flapping a backend out of rotation.
	Rise int `json:"rise,omitempty"`
	Fall int `json:"fall,omitempty"`
}

// Defaults for health checking, applied when a field is left at zero.
const (
	DefaultHealthInterval = 10 * time.Second
	DefaultHealthTimeout  = 3 * time.Second
	DefaultHealthRise     = 2
	DefaultHealthFall     = 3
)

// WithDefaults returns h with zero-valued fields replaced by defaults.
func (h HealthCheck) WithDefaults() HealthCheck {
	if h.Interval == 0 {
		h.Interval = DefaultHealthInterval
	}
	if h.Timeout == 0 {
		h.Timeout = DefaultHealthTimeout
	}
	if h.Rise == 0 {
		h.Rise = DefaultHealthRise
	}
	if h.Fall == 0 {
		h.Fall = DefaultHealthFall
	}
	return h
}

// Validate checks the service for internal consistency.
//
// It reports every problem it finds rather than the first, because these
// configurations are edited in a web UI where fixing one error at a time is
// tedious.
func (s *Service) Validate() error {
	var errs []error

	if err := validateName(s.Name); err != nil {
		errs = append(errs, fmt.Errorf("name: %w", err))
	}
	if !s.Protocol.Valid() {
		errs = append(errs, errf("protocol", s.Protocol, "is not a known protocol"))
	}
	if len(s.Listen) == 0 {
		errs = append(errs, errors.New("listen: at least one address required"))
	}
	for i, l := range s.Listen {
		if l.Port == 0 {
			errs = append(errs, errf(fmt.Sprintf("listen[%d].port", i), l.Port, "must be non-zero"))
		}
		if l.Address != "" && net.ParseIP(l.Address) == nil {
			errs = append(errs, errf(fmt.Sprintf("listen[%d].address", i), l.Address, "is not a valid IP"))
		}
	}

	if s.OfflineMessage != "" && s.Protocol != ProtocolMinecraftJava {
		errs = append(errs, errf("offlineMessage", s.Protocol, "is only shown to Minecraft Java players"))
	}
	if n := utf8.RuneCountInString(s.OfflineMessage); n > MaxOfflineMessage {
		errs = append(errs, fmt.Errorf("offlineMessage: %d characters, at most %d allowed", n, MaxOfflineMessage))
	}

	if len(s.Hostnames) > 0 && !s.Protocol.HostRouted() {
		errs = append(errs, errf("hostnames", s.Protocol,
			"does not carry a routable hostname; remove hostnames or change protocol"))
	}
	for i, h := range s.Hostnames {
		if err := validateHostname(h); err != nil {
			errs = append(errs, fmt.Errorf("hostnames[%d]: %w", i, err))
		}
	}

	// Disabled drafts may stay incomplete; Caddy only serves enabled ones.
	if s.Protocol == ProtocolHTTP && s.Enabled {
		errs = append(errs, s.validateHTTP()...)
	}
	if s.Protocol != ProtocolHTTP {
		if s.TLS != (TLS{}) {
			errs = append(errs, errf("tls", s.Protocol, "is only used by HTTP services"))
		}
		for i, e := range s.Endpoints {
			if e.HTTPS || e.Insecure {
				errs = append(errs, errf(fmt.Sprintf("endpoints[%d].https", i), s.Protocol, "is only used by HTTP services"))
			}
		}
	}

	if len(s.Endpoints) == 0 {
		errs = append(errs, errors.New("endpoints: at least one endpoint required"))
	}
	seen := make(map[string]struct{}, len(s.Endpoints))
	for i, e := range s.Endpoints {
		if err := e.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("endpoints[%d]: %w", i, err))
		}
		if _, dup := seen[e.Name]; dup {
			errs = append(errs, errf(fmt.Sprintf("endpoints[%d].name", i), e.Name, "is duplicated"))
		}
		seen[e.Name] = struct{}{}
	}

	return errors.Join(errs...)
}

// validateHTTP holds the rules for services Caddy serves: a site needs a name
// for its certificate, and the rendered site block has no per-listener bind or
// per-backend PROXY header.
func (s *Service) validateHTTP() []error {
	var errs []error
	if len(s.Hostnames) == 0 {
		errs = append(errs, errors.New("hostnames: an HTTP service needs at least one hostname for its certificate"))
	}
	for i, h := range s.Hostnames {
		if net.ParseIP(h) != nil {
			// An IP site would outrank the IP-only dashboard's catch-all and take it over.
			errs = append(errs, errf(fmt.Sprintf("hostnames[%d]", i), h, "must be a DNS name; an IP address cannot get a certificate and would shadow the dashboard"))
		}
		if strings.HasPrefix(h, "*.") && !s.TLS.Wildcards() {
			errs = append(errs, errf(fmt.Sprintf("hostnames[%d]", i), h, "a wildcard needs the DNS challenge or an uploaded certificate"))
		}
	}
	for i, l := range s.Listen {
		if l.Address != "" {
			errs = append(errs, errf(fmt.Sprintf("listen[%d].address", i), l.Address, "HTTP services listen on all addresses; leave it empty"))
		}
	}
	if err := s.TLS.Validate(); err != nil {
		errs = append(errs, err)
	}
	for i, e := range s.Endpoints {
		if i > 0 && (e.HTTPS != s.Endpoints[0].HTTPS || e.Insecure != s.Endpoints[0].Insecure) {
			errs = append(errs, errf(fmt.Sprintf("endpoints[%d].https", i), e.HTTPS, "all backends of a site must use the same scheme"))
		}
		if e.Insecure && !e.HTTPS {
			errs = append(errs, errf(fmt.Sprintf("endpoints[%d].insecure", i), true, "only applies to HTTPS backends"))
		}
		if e.ProxyProtocol {
			errs = append(errs, errf(fmt.Sprintf("endpoints[%d].proxyProtocol", i), true, "HTTP backends get the client address in X-Forwarded-For instead"))
		}
	}
	return errs
}

// Validate checks a single endpoint.
func (e *Endpoint) Validate() error {
	var errs []error

	if err := validateName(e.Name); err != nil {
		errs = append(errs, fmt.Errorf("name: %w", err))
	}
	if e.Host == "" {
		errs = append(errs, errors.New("host: must not be empty"))
	} else if net.ParseIP(e.Host) == nil {
		// Not an IP, so it has to be a resolvable name. Resolution itself is
		// deferred to connect time; here we only reject syntactic nonsense.
		if err := validateHostname(e.Host); err != nil {
			errs = append(errs, fmt.Errorf("host: %w", err))
		}
	}
	if e.Port == 0 {
		errs = append(errs, errf("port", e.Port, "must be non-zero"))
	}

	if !e.Transport.Valid() {
		errs = append(errs, errf("transport", e.Transport, "is not a known transport"))
	} else {
		switch {
		case e.Transport.NeedsTunnel() && e.Tunnel == "":
			errs = append(errs, errf("tunnel", "", "is required for transport "+e.Transport.String()))
		case !e.Transport.NeedsTunnel() && e.Tunnel != "":
			errs = append(errs, errf("tunnel", e.Tunnel,
				"must be empty for transport "+e.Transport.String()))
		}
	}

	if e.Weight < 0 {
		errs = append(errs, errf("weight", e.Weight, "must not be negative"))
	}

	h := e.Health
	if !h.Disabled {
		if h.Timeout > 0 && h.Interval > 0 && h.Timeout >= h.Interval {
			// Overlapping probes pile up and turn a slow backend into a
			// resource problem on the edge.
			errs = append(errs, errf("health.timeout", h.Timeout, "must be shorter than health.interval"))
		}
		if h.Rise < 0 || h.Fall < 0 {
			errs = append(errs, errors.New("health: rise and fall must not be negative"))
		}
	}

	return errors.Join(errs...)
}

// validateName accepts DNS-safe labels: lowercase alphanumerics and hyphens,
// not starting or ending with a hyphen. Names end up in metric labels, file
// names and nftables set names, so the strictness is deliberate.
func validateName(name string) error {
	if name == "" {
		return errors.New("must not be empty")
	}
	if len(name) > 63 {
		return fmt.Errorf("must be at most 63 characters, got %d", len(name))
	}
	if strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-") {
		return fmt.Errorf("%q must not start or end with a hyphen", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return fmt.Errorf("%q contains invalid character %q; use lowercase letters, digits and hyphens", name, r)
		}
	}
	return nil
}

// validateHostname accepts DNS names, optionally with a leading "*." wildcard.
//
// A bare "*" is rejected on purpose. Matching everything is what let raw-IP
// connections through to the origin in the configuration this project
// replaces; if an operator wants that, they have to say so somewhere far more
// visible than a hostname list.
func validateHostname(h string) error {
	if h == "" {
		return errors.New("must not be empty")
	}
	if h == "*" {
		return errors.New(`bare "*" is not allowed; unmatched hostnames are rejected by design`)
	}

	rest := strings.TrimPrefix(h, "*.")
	if rest == "" {
		return fmt.Errorf("%q has a wildcard but no domain", h)
	}
	if strings.Contains(rest, "*") {
		return fmt.Errorf("%q may only use a wildcard as the leading label", h)
	}
	if len(rest) > 253 {
		return fmt.Errorf("%q is longer than 253 characters", h)
	}

	for _, label := range strings.Split(rest, ".") {
		if label == "" {
			return fmt.Errorf("%q contains an empty label", h)
		}
		if len(label) > 63 {
			return fmt.Errorf("%q contains a label longer than 63 characters", h)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%q contains a label starting or ending with a hyphen", h)
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
				r >= '0' && r <= '9', r == '-':
			default:
				return fmt.Errorf("%q contains invalid character %q", h, r)
			}
		}
	}
	return nil
}
