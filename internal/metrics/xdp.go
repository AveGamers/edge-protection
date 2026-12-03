// Package metrics exposes the edge's counters in Prometheus format.
//
// The collectors here are pull-based: they read the live values — XDP map
// counters, sentry atomics — at scrape time rather than maintaining a parallel
// copy. That keeps a single source of truth and means a scrape always reflects
// the current kernel state, not a snapshot that could drift.
//
// The endpoint is meant to bind somewhere private (loopback or the tunnel),
// never the public internet: traffic counters and blocklist sizes are
// operational intelligence an attacker would happily read.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/AveGamers/edge-protection/internal/xdp"
)

// XDPSource is what the XDP collector reads on each scrape. The Loader
// satisfies it; a test can supply a stub.
type XDPSource interface {
	Stats() (xdp.Stats, error)
	Config() (xdp.Config, error)
	Blocklist() ([]xdp.BlockEntry, error)
}

// XDPCollector turns the kernel filter's counters into Prometheus metrics.
type XDPCollector struct {
	src XDPSource

	packets    *prometheus.Desc
	dropReason *prometheus.Desc
	byFamily   *prometheus.Desc
	raknet     *prometheus.Desc
	eventsLost *prometheus.Desc
	blocklist  *prometheus.Desc
	enforcing  *prometheus.Desc
	scrapeErr  *prometheus.Desc
}

// NewXDPCollector builds a collector over src.
func NewXDPCollector(src XDPSource) *XDPCollector {
	return &XDPCollector{
		src: src,
		packets: prometheus.NewDesc(
			"edge_xdp_packets_total",
			"Packets seen by the XDP filter, by outcome.",
			[]string{"outcome"}, nil),
		dropReason: prometheus.NewDesc(
			"edge_xdp_drop_reason_total",
			"Packets judged drop-worthy, by reason. In dry-run these are counted but not dropped.",
			[]string{"reason"}, nil),
		byFamily: prometheus.NewDesc(
			"edge_xdp_packets_by_family_total",
			"Packets seen by the XDP filter, by address family.",
			[]string{"family"}, nil),
		raknet: prometheus.NewDesc(
			"edge_xdp_raknet_validated_total",
			"UDP datagrams that passed RakNet framing validation.",
			nil, nil),
		eventsLost: prometheus.NewDesc(
			"edge_xdp_events_lost_total",
			"Flow samples dropped because the ring buffer was full.",
			nil, nil),
		blocklist: prometheus.NewDesc(
			"edge_xdp_blocklist_entries",
			"Number of prefixes currently in the blocklist.",
			nil, nil),
		enforcing: prometheus.NewDesc(
			"edge_xdp_enforcing",
			"1 if the filter is dropping, 0 if it is in dry-run.",
			nil, nil),
		scrapeErr: prometheus.NewDesc(
			"edge_xdp_scrape_error",
			"1 if the last scrape of XDP state failed.",
			nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (c *XDPCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.packets
	ch <- c.dropReason
	ch <- c.byFamily
	ch <- c.raknet
	ch <- c.eventsLost
	ch <- c.blocklist
	ch <- c.enforcing
	ch <- c.scrapeErr
}

// Collect implements prometheus.Collector.
//
// A failure to read the maps must not blank the whole scrape — Prometheus
// would then see a gap and could not distinguish "filter gone" from "exporter
// hiccup". Instead a dedicated error gauge goes to 1 and the rest is omitted,
// which an alert can catch explicitly.
func (c *XDPCollector) Collect(ch chan<- prometheus.Metric) {
	stats, err := c.src.Stats()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeErr, prometheus.GaugeValue, 1)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeErr, prometheus.GaugeValue, 0)

	counter := func(desc *prometheus.Desc, v uint64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(v), labels...)
	}

	counter(c.packets, stats.PktsPassed, "passed")
	counter(c.packets, stats.PktsDropped, "dropped")
	counter(c.packets, stats.WouldDrop, "would_drop")

	counter(c.dropReason, stats.BlocklistHit, "blocklist")
	counter(c.dropReason, stats.Malformed, "malformed")
	counter(c.dropReason, stats.PortClosed, "port_closed")
	counter(c.dropReason, stats.SynRate, "syn_rate")
	counter(c.dropReason, stats.UDPRate, "udp_rate")
	counter(c.dropReason, stats.RakNetInvalid, "raknet_invalid")

	counter(c.byFamily, stats.IPv4, "ipv4")
	counter(c.byFamily, stats.IPv6, "ipv6")
	counter(c.byFamily, stats.NonIP, "non_ip")

	counter(c.raknet, stats.RakNetValidated)
	counter(c.eventsLost, stats.EventsLost)

	if entries, err := c.src.Blocklist(); err == nil {
		ch <- prometheus.MustNewConstMetric(c.blocklist, prometheus.GaugeValue, float64(len(entries)))
	}
	if cfg, err := c.src.Config(); err == nil {
		enforcing := 0.0
		if cfg.Enforce {
			enforcing = 1
		}
		ch <- prometheus.MustNewConstMetric(c.enforcing, prometheus.GaugeValue, enforcing)
	}
}
