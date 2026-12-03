package metrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/AveGamers/edge-protection/internal/proxy"
)

// SentryCollector turns the admission proxy's counters into Prometheus metrics.
//
// It reads the running server's Metrics directly on each scrape, so there is no
// second copy to keep in sync — the number Grafana shows is the number the
// sentry incremented.
type SentryCollector struct {
	m *proxy.Metrics

	connections *prometheus.Desc
	status      *prometheus.Desc
	blocked     *prometheus.Desc
	legacyPing  *prometheus.Desc
}

// NewSentryCollector builds a collector over a running sentry's metrics.
func NewSentryCollector(m *proxy.Metrics) *SentryCollector {
	return &SentryCollector{
		m: m,
		connections: prometheus.NewDesc(
			"edge_sentry_connections_total",
			"Connections handled by the sentry, by verdict.",
			[]string{"verdict"}, nil),
		status: prometheus.NewDesc(
			"edge_sentry_status_total",
			"Status pings answered, by where the answer came from.",
			[]string{"source"}, nil),
		blocked: prometheus.NewDesc(
			"edge_sentry_blocked_total",
			"Sources pushed into the XDP blocklist by the sentry.",
			nil, nil),
		legacyPing: prometheus.NewDesc(
			"edge_sentry_legacy_ping_total",
			"Pre-1.7 legacy pings received (informational, not an attack).",
			nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (c *SentryCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.connections
	ch <- c.status
	ch <- c.blocked
	ch <- c.legacyPing
}

// Collect implements prometheus.Collector.
func (c *SentryCollector) Collect(ch chan<- prometheus.Metric) {
	conn := func(verdict string, v int64) {
		ch <- prometheus.MustNewConstMetric(c.connections, prometheus.CounterValue, float64(v), verdict)
	}
	conn("accepted", c.m.Accepted.Load())
	conn("forwarded", c.m.Forwarded.Load())
	conn("unknown_host", c.m.UnknownHost.Load())
	conn("malformed", c.m.Malformed.Load())
	conn("rate_limited", c.m.RateLimited.Load())
	conn("too_many_conns", c.m.TooManyConns.Load())
	conn("timeout", c.m.Timeouts.Load())
	conn("backend_fail", c.m.BackendFail.Load())

	ch <- prometheus.MustNewConstMetric(c.status, prometheus.CounterValue,
		float64(c.m.StatusCached.Load()), "cached")
	ch <- prometheus.MustNewConstMetric(c.status, prometheus.CounterValue,
		float64(c.m.StatusFetch.Load()), "fetched")

	ch <- prometheus.MustNewConstMetric(c.blocked, prometheus.CounterValue, float64(c.m.Blocked.Load()))
	ch <- prometheus.MustNewConstMetric(c.legacyPing, prometheus.CounterValue, float64(c.m.LegacyPing.Load()))
}
