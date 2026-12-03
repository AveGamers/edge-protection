package model

import (
	"strings"
	"testing"
	"time"
)

// validService mirrors a realistic production network so the tests exercise a
// shape we actually deploy, not an invented one.
func validService() Service {
	return Service{
		Name:      "mc-main",
		Enabled:   true,
		Protocol:  ProtocolMinecraftJava,
		Listen:    []ListenAddr{{Port: 25565}},
		Hostnames: []string{"mc.example.com", "*.play.example.com"},
		Endpoints: []Endpoint{{
			Name:          "velocity",
			Host:          "10.200.0.2",
			Port:          25565,
			Transport:     TransportWireGuard,
			Tunnel:        "wg0",
			ProxyProtocol: true,
		}},
	}
}

func TestOfflineMessageValidation(t *testing.T) {
	s := validService()
	s.OfflineMessage = strings.Repeat("ä", MaxOfflineMessage)
	if err := s.Validate(); err != nil {
		t.Errorf("message at the limit rejected: %v", err)
	}
	s.OfflineMessage += "x"
	if err := s.Validate(); err == nil {
		t.Error("message over the limit accepted")
	}
	s = validService()
	s.Protocol = ProtocolTCP
	s.Hostnames = nil
	s.OfflineMessage = "down"
	if err := s.Validate(); err == nil {
		t.Error("offline message accepted for a non-Java service")
	}
}

func TestServiceValidateAcceptsLiveConfig(t *testing.T) {
	s := validService()
	if err := s.Validate(); err != nil {
		t.Fatalf("valid service rejected: %v", err)
	}
}

func TestServiceValidateReportsAllProblems(t *testing.T) {
	// Validation must not stop at the first error: the web UI shows these all
	// at once and fixing them one per round-trip would be miserable.
	s := Service{
		Name:      "Invalid_Name",
		Protocol:  "nonsense",
		Listen:    nil,
		Endpoints: nil,
	}
	err := s.Validate()
	if err == nil {
		t.Fatal("expected errors, got nil")
	}
	msg := err.Error()
	for _, want := range []string{"name", "protocol", "listen", "endpoints"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error should mention %q, got:\n%s", want, msg)
		}
	}
}

func TestServiceRejectsBareWildcardHostname(t *testing.T) {
	// This is the origin-exposure hole from the pre-existing gate config.
	// It must be impossible to express in the model.
	s := validService()
	s.Hostnames = []string{"*"}

	err := s.Validate()
	if err == nil {
		t.Fatal(`bare "*" hostname was accepted; it must be rejected`)
	}
	if !strings.Contains(err.Error(), "rejected by design") {
		t.Errorf("error should explain the rejection, got: %v", err)
	}
}

func TestHostnameValidation(t *testing.T) {
	tests := []struct {
		host string
		ok   bool
	}{
		{"mc.example.com", true},
		{"*.play.example.com", true},
		{"a.b.c.d.example.com", true},
		{"xn--bcher-kva.example", true}, // punycode is just letters and hyphens

		{"", false},
		{"*", false},                              // catch-all, rejected by design
		{"*.", false},                             // wildcard without a domain
		{"a.*.example.com", false},                // wildcard not in leading position
		{"mc..example.com", false},                // empty label
		{"-mc.example.com", false},                // label starts with hyphen
		{"mc-.example.com", false},                // label ends with hyphen
		{"mc.example.com/path", false},            // not a hostname
		{"mc example.com", false},                 // space
		{strings.Repeat("a", 64) + ".net", false}, // label too long
	}

	for _, tc := range tests {
		err := validateHostname(tc.host)
		if tc.ok && err != nil {
			t.Errorf("validateHostname(%q) = %v, want accepted", tc.host, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("validateHostname(%q) accepted, want rejected", tc.host)
		}
	}
}

func TestHostnamesRejectedForNonHostRoutedProtocol(t *testing.T) {
	// Bedrock has no routable hostname in its handshake. Declaring hostnames
	// there would silently do nothing, so we refuse it.
	s := validService()
	s.Protocol = ProtocolMinecraftBedrock
	s.Hostnames = []string{"mc.example.com"}

	if err := s.Validate(); err == nil {
		t.Fatal("hostnames on a non-host-routed protocol were accepted")
	}
}

func TestEndpointTunnelMatchesTransport(t *testing.T) {
	tests := []struct {
		name      string
		transport Transport
		tunnel    string
		ok        bool
	}{
		{"wireguard with tunnel", TransportWireGuard, "wg0", true},
		{"wireguard without tunnel", TransportWireGuard, "", false},
		{"direct without tunnel", TransportDirect, "", true},
		{"direct with tunnel", TransportDirect, "wg0", false},
		{"unknown transport", Transport("carrier-pigeon"), "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := Endpoint{
				Name:      "backend",
				Host:      "10.200.0.2",
				Port:      25565,
				Transport: tc.transport,
				Tunnel:    tc.tunnel,
			}
			err := e.Validate()
			if tc.ok && err != nil {
				t.Errorf("rejected: %v", err)
			}
			if !tc.ok && err == nil {
				t.Error("accepted, want rejected")
			}
		})
	}
}

func TestEndpointAcceptsDirectTransport(t *testing.T) {
	// ADR 0003: reaching a backend without a tunnel must be a first-class
	// option, including with a DNS name rather than an IP.
	e := Endpoint{
		Name:      "origin-direct",
		Host:      "origin.example.net",
		Port:      25565,
		Transport: TransportDirect,
	}
	if err := e.Validate(); err != nil {
		t.Fatalf("direct endpoint rejected: %v", err)
	}
}

func TestEndpointRejectsDuplicateNames(t *testing.T) {
	s := validService()
	s.Endpoints = append(s.Endpoints, s.Endpoints[0])

	err := s.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate endpoint names should be rejected, got: %v", err)
	}
}

func TestHealthTimeoutMustBeShorterThanInterval(t *testing.T) {
	// Overlapping probes pile up against a slow backend and turn a backend
	// problem into an edge problem.
	e := Endpoint{
		Name:      "backend",
		Host:      "10.200.0.2",
		Port:      25565,
		Transport: TransportDirect,
		Health:    HealthCheck{Interval: 2 * time.Second, Timeout: 5 * time.Second},
	}
	if err := e.Validate(); err == nil {
		t.Fatal("timeout >= interval was accepted")
	}
}

func TestHealthCheckDefaults(t *testing.T) {
	h := HealthCheck{}.WithDefaults()
	if h.Interval != DefaultHealthInterval || h.Timeout != DefaultHealthTimeout {
		t.Errorf("unexpected timing defaults: %+v", h)
	}
	if h.Rise != DefaultHealthRise || h.Fall != DefaultHealthFall {
		t.Errorf("unexpected rise/fall defaults: %+v", h)
	}

	// Explicit values must survive.
	custom := HealthCheck{Interval: time.Minute, Rise: 5}.WithDefaults()
	if custom.Interval != time.Minute || custom.Rise != 5 {
		t.Errorf("defaults overwrote explicit values: %+v", custom)
	}
}

func TestProtocolNetwork(t *testing.T) {
	tests := map[Protocol]string{
		ProtocolMinecraftJava:    "tcp",
		ProtocolMinecraftBedrock: "udp",
		ProtocolHTTP:             "tcp",
		ProtocolTCP:              "tcp",
		ProtocolUDP:              "udp",
	}
	for p, want := range tests {
		if got := p.Network(); got != want {
			t.Errorf("%s.Network() = %q, want %q", p, got, want)
		}
	}
}

func TestListenAddrString(t *testing.T) {
	tests := []struct {
		addr ListenAddr
		want string
	}{
		{ListenAddr{Port: 25565}, ":25565"},
		{ListenAddr{Address: "192.0.2.10", Port: 25565}, "192.0.2.10:25565"},
		{ListenAddr{Address: "2001:db8:0:1::1", Port: 25565}, "[2001:db8:0:1::1]:25565"},
	}
	for _, tc := range tests {
		if got := tc.addr.String(); got != tc.want {
			t.Errorf("ListenAddr%+v.String() = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestHTTPServiceRules(t *testing.T) {
	base := func() Service {
		return Service{Name: "web", Enabled: true, Protocol: ProtocolHTTP,
			Listen: []ListenAddr{{Port: 443}}, Hostnames: []string{"app.example.net"},
			Endpoints: []Endpoint{{Name: "a", Host: "10.0.0.3", Port: 8080, Transport: TransportDirect}}}
	}
	if s := base(); s.Validate() != nil {
		t.Fatalf("valid HTTP service rejected: %v", s.Validate())
	}
	for name, mod := range map[string]func(*Service){
		"no hostname":    func(s *Service) { s.Hostnames = nil },
		"wildcard":       func(s *Service) { s.Hostnames = []string{"*.example.net"} },
		"bind address":   func(s *Service) { s.Listen[0].Address = "203.0.113.1" },
		"proxy protocol": func(s *Service) { s.Endpoints[0].ProxyProtocol = true },
		"ip hostname":    func(s *Service) { s.Hostnames = []string{"203.0.113.1"} },
	} {
		s := base()
		mod(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	draft := base()
	draft.Enabled, draft.Hostnames = false, nil
	if err := draft.Validate(); err != nil {
		t.Errorf("disabled draft rejected: %v", err)
	}
}
