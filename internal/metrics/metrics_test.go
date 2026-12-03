package metrics

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"

	"github.com/AveGamers/edge-protection/internal/proxy"
	"github.com/AveGamers/edge-protection/internal/wg"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// stubXDP feeds fixed values to the collector so the exposition can be checked
// without a kernel.
type stubXDP struct {
	stats     xdp.Stats
	cfg       xdp.Config
	blocklist []xdp.BlockEntry
	statsErr  error
}

func (s stubXDP) Stats() (xdp.Stats, error)            { return s.stats, s.statsErr }
func (s stubXDP) Config() (xdp.Config, error)          { return s.cfg, nil }
func (s stubXDP) Blocklist() ([]xdp.BlockEntry, error) { return s.blocklist, nil }

func TestXDPCollectorExposesCounters(t *testing.T) {
	src := stubXDP{
		stats: xdp.Stats{
			PktsPassed:      900,
			PktsDropped:     100,
			WouldDrop:       100,
			BlocklistHit:    40,
			SynRate:         35,
			RakNetInvalid:   25,
			IPv4:            600,
			IPv6:            300,
			NonIP:           100,
			RakNetValidated: 12,
		},
		cfg:       xdp.Config{Enforce: true},
		blocklist: make([]xdp.BlockEntry, 3),
	}
	c := NewXDPCollector(src)

	out := gather(t, c)

	// A handful of representative lines. The label form is what Grafana
	// queries against, so it is part of the contract.
	wants := []string{
		`edge_xdp_packets_total{outcome="passed"} 900`,
		`edge_xdp_packets_total{outcome="dropped"} 100`,
		`edge_xdp_drop_reason_total{reason="blocklist"} 40`,
		`edge_xdp_drop_reason_total{reason="syn_rate"} 35`,
		`edge_xdp_packets_by_family_total{family="ipv6"} 300`,
		`edge_xdp_raknet_validated_total 12`,
		`edge_xdp_blocklist_entries 3`,
		`edge_xdp_enforcing 1`,
		`edge_xdp_scrape_error 0`,
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing metric line: %q\n---\n%s", w, out)
		}
	}
}

func TestXDPScrapeErrorSetsGaugeNotBlank(t *testing.T) {
	// A failed map read must not blank the scrape — Prometheus would see a gap
	// and could not tell "filter gone" from "exporter hiccup". A dedicated
	// gauge going to 1 is the signal an alert catches.
	src := stubXDP{statsErr: errors.New("map read failed")}
	c := NewXDPCollector(src)

	out := gather(t, c)
	if !strings.Contains(out, "edge_xdp_scrape_error 1") {
		t.Errorf("scrape error gauge not set to 1:\n%s", out)
	}
	if strings.Contains(out, "edge_xdp_packets_total") {
		t.Error("packet counters were emitted despite a failed scrape")
	}
}

func TestSentryCollectorExposesVerdicts(t *testing.T) {
	m := &proxy.Metrics{}
	m.Accepted.Store(1000)
	m.Forwarded.Store(850)
	m.UnknownHost.Store(30)
	m.RateLimited.Store(20)
	m.StatusCached.Store(500)
	m.StatusFetch.Store(12)
	m.Blocked.Store(4)

	c := NewSentryCollector(m)
	out := gather(t, c)

	wants := []string{
		`edge_sentry_connections_total{verdict="accepted"} 1000`,
		`edge_sentry_connections_total{verdict="forwarded"} 850`,
		`edge_sentry_connections_total{verdict="unknown_host"} 30`,
		`edge_sentry_status_total{source="cached"} 500`,
		`edge_sentry_status_total{source="fetched"} 12`,
		`edge_sentry_blocked_total 4`,
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing metric line: %q\n---\n%s", w, out)
		}
	}
}

func TestCollectorsHaveNoDuplicateOrInvalidMetrics(t *testing.T) {
	// testutil.CollectAndLint catches duplicate metric names, bad label pairs
	// and the other exposition mistakes that a scraper would reject.
	src := stubXDP{cfg: xdp.Config{Enforce: false}}
	problems, err := testutil.CollectAndLint(NewXDPCollector(src))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Errorf("lint: %s: %s", p.Metric, p.Text)
	}
}

// gather renders a collector to the text exposition format.
func gather(t *testing.T, c prometheus.Collector) string {
	t.Helper()
	reg := prometheus.NewRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	enc := expfmt.NewEncoder(&sb, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			t.Fatal(err)
		}
	}
	return sb.String()
}

// stubWG feeds fixed device status to the WG collector.
type stubWG struct {
	devices []wg.Device
	err     error
}

func (s stubWG) Devices() ([]wg.Device, error) { return s.devices, s.err }

func TestWGCollectorExposesTunnelStatus(t *testing.T) {
	src := stubWG{devices: []wg.Device{{
		Name:      "wg0",
		PublicKey: "devpubkey",
		Peers: []wg.Peer{{
			PublicKey:     "peerpubkey",
			LastHandshake: time.Unix(1_754_400_000, 0),
			Healthy:       true,
			RxBytes:       14535217380,
			TxBytes:       3171816392,
		}},
	}}}
	c := NewWGCollector(src)
	out := gather(t, c)

	wants := []string{
		`edge_wg_device_up{device="wg0"} 1`,
		`edge_wg_device_peers{device="wg0"} 1`,
		`edge_wg_peer_last_handshake_seconds{device="wg0",peer="peerpubkey"} 1.7544e+09`,
		`edge_wg_peer_healthy{device="wg0",peer="peerpubkey"} 1`,
		`edge_wg_peer_rx_bytes_total{device="wg0",peer="peerpubkey"} 1.453521738e+10`,
		`edge_wg_scrape_error 0`,
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing metric line: %q\n---\n%s", w, out)
		}
	}
}

func TestWGCollectorNeverExposesPrivateKey(t *testing.T) {
	// Defence in depth: even if a private key somehow reached the collector
	// (it cannot — wg strips it), no metric should carry it. The label is the
	// PUBLIC key, and nothing else peer-identifying is emitted.
	src := stubWG{devices: []wg.Device{{
		Name: "wg0", PublicKey: "pub",
		Peers: []wg.Peer{{PublicKey: "peerpub", Healthy: true}},
	}}}
	out := gather(t, NewWGCollector(src))
	if strings.Contains(strings.ToLower(out), "private") {
		t.Errorf("collector output mentions a private key:\n%s", out)
	}
}

func TestWGScrapeErrorSetsGauge(t *testing.T) {
	src := stubWG{err: errors.New("no CAP_NET_ADMIN")}
	out := gather(t, NewWGCollector(src))
	if !strings.Contains(out, "edge_wg_scrape_error 1") {
		t.Errorf("scrape error not signalled:\n%s", out)
	}
}
