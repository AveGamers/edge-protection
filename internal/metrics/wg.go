package metrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/AveGamers/edge-protection/internal/wg"
)

// WGSource is what the WireGuard collector reads on each scrape. The
// wg.Manager satisfies it.
type WGSource interface {
	Devices() ([]wg.Device, error)
}

// WGCollector turns WireGuard tunnel status into Prometheus metrics.
//
// It runs in a process with CAP_NET_ADMIN, separate from the admission proxy:
// reading WireGuard needs a capability the proxy has no business holding, so
// the two are kept apart. No private-key material passes through here — the wg
// package strips it before this ever sees a device.
type WGCollector struct {
	src WGSource

	up            *prometheus.Desc
	peers         *prometheus.Desc
	lastHandshake *prometheus.Desc
	healthy       *prometheus.Desc
	rx            *prometheus.Desc
	tx            *prometheus.Desc
	scrapeErr     *prometheus.Desc
}

// NewWGCollector builds a collector over src.
func NewWGCollector(src WGSource) *WGCollector {
	dev := []string{"device"}
	peer := []string{"device", "peer"}
	return &WGCollector{
		src: src,
		up: prometheus.NewDesc(
			"edge_wg_device_up",
			"1 if every peer of the device has a recent handshake.",
			dev, nil),
		peers: prometheus.NewDesc(
			"edge_wg_device_peers",
			"Number of peers configured on the device.",
			dev, nil),
		lastHandshake: prometheus.NewDesc(
			"edge_wg_peer_last_handshake_seconds",
			"Unix time of the peer's last handshake; 0 if it has never handshaked. Subtract from time() for age.",
			peer, nil),
		healthy: prometheus.NewDesc(
			"edge_wg_peer_healthy",
			"1 if the peer's last handshake is recent enough to consider the link up.",
			peer, nil),
		rx: prometheus.NewDesc(
			"edge_wg_peer_rx_bytes_total",
			"Bytes received from the peer since the interface came up.",
			peer, nil),
		tx: prometheus.NewDesc(
			"edge_wg_peer_tx_bytes_total",
			"Bytes transmitted to the peer since the interface came up.",
			peer, nil),
		scrapeErr: prometheus.NewDesc(
			"edge_wg_scrape_error",
			"1 if the last scrape of WireGuard state failed.",
			nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (c *WGCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.up
	ch <- c.peers
	ch <- c.lastHandshake
	ch <- c.healthy
	ch <- c.rx
	ch <- c.tx
	ch <- c.scrapeErr
}

// Collect implements prometheus.Collector.
func (c *WGCollector) Collect(ch chan<- prometheus.Metric) {
	devices, err := c.src.Devices()
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.scrapeErr, prometheus.GaugeValue, 1)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.scrapeErr, prometheus.GaugeValue, 0)

	for _, d := range devices {
		up := 0.0
		if d.Healthy() {
			up = 1
		}
		ch <- prometheus.MustNewConstMetric(c.up, prometheus.GaugeValue, up, d.Name)
		ch <- prometheus.MustNewConstMetric(c.peers, prometheus.GaugeValue, float64(len(d.Peers)), d.Name)

		for _, p := range d.Peers {
			// The public key identifies the peer. It is public by definition —
			// safe as a label, unlike the private key the wg package never
			// surfaces.
			labels := []string{d.Name, p.PublicKey}

			var handshake float64
			if !p.LastHandshake.IsZero() {
				handshake = float64(p.LastHandshake.Unix())
			}
			ch <- prometheus.MustNewConstMetric(c.lastHandshake, prometheus.GaugeValue, handshake, labels...)

			h := 0.0
			if p.Healthy {
				h = 1
			}
			ch <- prometheus.MustNewConstMetric(c.healthy, prometheus.GaugeValue, h, labels...)
			ch <- prometheus.MustNewConstMetric(c.rx, prometheus.CounterValue, float64(p.RxBytes), labels...)
			ch <- prometheus.MustNewConstMetric(c.tx, prometheus.CounterValue, float64(p.TxBytes), labels...)
		}
	}
}
