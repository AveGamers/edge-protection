package registry

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AveGamers/edge-protection/internal/model"
)

// TestCaddyAdapts feeds every certificate variant through the shipped Caddy's
// parser, so a renamed module option fails here instead of on a node. Set
// EDGE_CADDY_BIN to the release's caddy binary to run it.
func TestCaddyAdapts(t *testing.T) {
	bin := os.Getenv("EDGE_CADDY_BIN")
	if bin == "" {
		t.Skip("set EDGE_CADDY_BIN to the release caddy to run")
	}
	chain, key, err := SelfSigned("*.shop.example.net", "shop.example.net")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificate("shop", chain, key)
	if err != nil {
		t.Fatal(err)
	}
	n := exampleNode()
	n.PublicAddrs = append(n.PublicAddrs, netip.MustParseAddr("2001:db8::10"))
	n.Web = Web{
		Domain:       "edge.example.net",
		TLS:          model.TLS{Mode: model.TLSDNS, DNS: "cloudflare"},
		ACME:         ACME{Email: "ops@example.net", CA: "custom", Directory: "https://ca.example.net/acme/directory", EABKeyID: "kid"},
		Certificates: []Certificate{cert},
	}
	sec := &WebSecrets{EABMACKey: "mac", Keys: map[string]string{"shop": key}, DNS: map[string]map[string]string{}}
	web := func(name string, tls model.TLS, hosts []string, listen []uint16, https bool) model.Service {
		s := model.Service{Name: name, Enabled: true, Protocol: model.ProtocolHTTP, Hostnames: hosts, TLS: tls,
			Endpoints: []model.Endpoint{{Name: "app", Host: "10.200.0.5", Port: 8443, Transport: model.TransportWireGuard, Tunnel: "wg0", HTTPS: https, Insecure: https}}}
		for _, p := range listen {
			s.Listen = append(s.Listen, model.ListenAddr{Port: p})
		}
		return s
	}
	for _, p := range DNSProviderNames() {
		n.Web.DNS = append(n.Web.DNS, DNSProvider{Name: p, Provider: p})
		vals := map[string]string{}
		for _, f := range DNSProviders[p] {
			vals[f.Key] = "value-" + f.Key
		}
		switch p {
		case "linode":
			vals["api_version"] = "v4"
		case "rfc2136":
			vals["key_alg"] = "hmac-sha256"
		}
		sec.DNS[p] = vals
		n.Services = append(n.Services, web("dns-"+p, model.TLS{Mode: model.TLSDNS, DNS: p}, []string{"*." + p + ".example.net"}, []uint16{443}, false))
	}
	n.Services = append(n.Services,
		web("auto", model.TLS{}, []string{"www.example.net"}, []uint16{80, 443, 8443}, true),
		web("own", model.TLS{Mode: model.TLSCertificate, Certificate: "shop"}, []string{"shop.example.net", "*.shop.example.net"}, []uint16{443}, false),
		web("internal", model.TLS{Mode: model.TLSInternal}, []string{"intern.example.net"}, []uint16{443}, false),
	)
	main, err := os.ReadFile("../../deploy/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	// The shipped file as is, before edged has rendered anything (fresh install).
	if out, err := exec.Command(bin, "adapt", "--adapter", "caddyfile", "--config", "../../deploy/caddy/Caddyfile").CombinedOutput(); err != nil {
		t.Fatalf("shipped Caddyfile does not load on its own: %v\n%s", err, out)
	}
	for _, acme := range []ACME{
		{Email: "ops@example.net"}, // Caddy's default issuers
		{Email: "ops@example.net", CA: "custom", Directory: "https://ca.example.net/acme/directory", EABKeyID: "kid"},
	} {
		n.Web.ACME = acme
		cc, err := n.Caddy(sec)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		rendered, combined := filepath.Join(dir, "rendered"), filepath.Join(dir, "Caddyfile")
		_ = os.WriteFile(rendered, cc.File, 0o600)
		_ = os.WriteFile(combined, []byte(strings.Replace(string(main), "import /etc/edge-protection/caddy/*.caddy", "import "+rendered, 1)), 0o600)
		out, err := exec.Command(bin, "adapt", "--adapter", "caddyfile", "--config", combined).CombinedOutput()
		if err != nil {
			t.Fatalf("caddy adapt: %v\n%s\n---\n%s", err, out, cc.File)
		}
		want := []string{`"provider":{"api_token":"value-api_token","name":"cloudflare","zone_token":"value-zone_token"}`, `"name":"hetzner"`, `"name":"vultr"`,
			`"insecure_skip_verify":true`, `"on_demand":true`, `"endpoint":"http://127.0.0.1:8080/api/caddy/ask"`, `"email":"ops@example.net"`}
		if acme.CA == "custom" {
			want = append(want, `"ca":"https://ca.example.net/acme/directory"`, `"key_id":"kid"`)
		} else if strings.Contains(string(out), "ca.example.net") || !strings.Contains(string(out), `"ca":"https://acme.zerossl.com/v2/DV90"`) {
			t.Error("default issuers (Let's Encrypt with ZeroSSL fallback) not kept")
		}
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: adapted config lacks %s", acme.CA, w)
			}
		}
	}
}
