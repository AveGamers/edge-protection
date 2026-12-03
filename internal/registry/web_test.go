package registry

import (
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/model"
)

func TestWebValidation(t *testing.T) {
	chain, key, _ := SelfSigned("*.shop.example.net")
	cert, err := ParseCertificate("shop", chain, key)
	if err != nil {
		t.Fatal(err)
	}
	site := func(host string, tls model.TLS) model.Service {
		return model.Service{Name: "site", Enabled: true, Protocol: model.ProtocolHTTP, Hostnames: []string{host}, TLS: tls,
			Listen:    []model.ListenAddr{{Port: 443}},
			Endpoints: []model.Endpoint{{Name: "app", Host: "10.200.0.5", Port: 80, Transport: model.TransportWireGuard, Tunnel: "wg0"}}}
	}
	cases := []struct {
		name string
		web  Web
		svc  *model.Service
		want string // "" = valid
	}{
		{"empty", Web{}, nil, ""},
		{"domain with dns", Web{Domain: "edge.example.net", TLS: model.TLS{Mode: model.TLSDNS, DNS: "cf"}, DNS: []DNSProvider{{Name: "cf", Provider: "cloudflare"}}}, nil, ""},
		{"unknown dns", Web{Domain: "edge.example.net", TLS: model.TLS{Mode: model.TLSDNS, DNS: "nope"}}, nil, "does not exist"},
		{"unknown provider", Web{DNS: []DNSProvider{{Name: "x", Provider: "bind9000"}}}, nil, "unknown DNS provider"},
		{"tls without domain", Web{TLS: model.TLS{Mode: model.TLSInternal}}, nil, "needs a domain"},
		{"ip domain", Web{Domain: "203.0.113.5"}, nil, "not a valid hostname"},
		{"custom ca http", Web{ACME: ACME{CA: "custom", Directory: "http://ca.example.net"}}, nil, "https directory"},
		{"unknown ca", Web{ACME: ACME{CA: "acme-corp"}}, nil, "unknown ACME CA"},
		{"injection", Web{ACME: ACME{Email: "a@b.c`\n}"}}, nil, "email"},
		{"wildcard auto", Web{}, ptr(site("*.app.example.net", model.TLS{})), "wildcard"},
		{"wildcard dns", Web{DNS: []DNSProvider{{Name: "cf", Provider: "cloudflare"}}}, ptr(site("*.app.example.net", model.TLS{Mode: model.TLSDNS, DNS: "cf"})), ""},
		{"cert covers wildcard", Web{Certificates: []Certificate{cert}}, ptr(site("a.shop.example.net", model.TLS{Mode: model.TLSCertificate, Certificate: "shop"})), ""},
		{"cert does not cover", Web{Certificates: []Certificate{cert}}, ptr(site("shop.example.net", model.TLS{Mode: model.TLSCertificate, Certificate: "shop"})), "does not cover"},
		{"dashboard host", Web{Domain: "Edge.example.net"}, ptr(site("edge.EXAMPLE.net", model.TLS{})), "dashboard"},
	}
	for _, c := range cases {
		n := exampleNode()
		n.Web = c.web
		if c.svc != nil {
			n.Services = append(n.Services, *c.svc)
		}
		err := n.Validate()
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestCaddyPreviewHidesSecrets(t *testing.T) {
	chain, key, _ := SelfSigned("shop.example.net")
	cert, _ := ParseCertificate("shop", chain, key)
	n := exampleNode()
	n.Services[0].Enabled = true
	n.Services = append(n.Services, model.Service{Name: "site", Enabled: true, Protocol: model.ProtocolHTTP, Hostnames: []string{"www.example.net"},
		Listen:    []model.ListenAddr{{Port: 443}},
		Endpoints: []model.Endpoint{{Name: "app", Host: "10.200.0.5", Port: 80, Transport: model.TransportWireGuard, Tunnel: "wg0"}}})
	n.Web = Web{Domain: "edge.example.net", TLS: model.TLS{Mode: model.TLSCertificate, Certificate: "shop"},
		ACME: ACME{EABKeyID: "kid"}, Certificates: []Certificate{{Name: "shop", Chain: cert.Chain, Names: []string{"edge.example.net"}}}}
	cc, err := n.Caddy(nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, b := range cc.Files {
		if strings.HasSuffix(path, ".key") && strings.Contains(string(b), "PRIVATE") {
			t.Fatal("preview carries the private key")
		}
	}
	if !strings.Contains(string(cc.File), "eab `kid` `<hidden>`") {
		t.Fatalf("EAB key not hidden:\n%s", cc.File)
	}
}
