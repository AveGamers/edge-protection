package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AveGamers/edge-protection/internal/firewall"
)

// PrometheusMetrics answers the dashboard's range queries by talking to a local
// Prometheus. The client never sends PromQL — it names a series from the
// allow-list below, and this maps it — so the endpoint cannot be turned into an
// arbitrary query runner against the metrics store.
type PrometheusMetrics struct {
	BaseURL string
	Client  *http.Client
	// Device returns the WAN interface the traffic graph reads; nil or an
	// invalid name falls back to eth0.
	Device func() string
}

// NewPrometheusMetrics builds a querier against baseURL (e.g. http://127.0.0.1:9090).
func NewPrometheusMetrics(baseURL string) *PrometheusMetrics {
	return &PrometheusMetrics{
		BaseURL: baseURL,
		Client:  &http.Client{Timeout: 8 * time.Second},
	}
}

// namedSeries maps the API's series names to PromQL. Rates use a 1-minute
// window; the graphs show trend, not instantaneous precision.
var namedSeries = map[string]string{
	// Bit/s in and out on the WAN interface — "traffic" on the dashboard.
	"traffic_rx": `rate(node_network_receive_bytes_total{device="{dev}"}[1m]) * 8`,
	"traffic_tx": `rate(node_network_transmit_bytes_total{device="{dev}"}[1m]) * 8`,
	// Packets the filter judged drop-worthy per second. would_drop is used
	// rather than dropped so the graph is meaningful in dry-run too, where the
	// filter counts without dropping.
	"blocked_pps": `sum(rate(edge_xdp_packets_total{outcome="would_drop"}[1m]))`,
	// Size of the blocklist over time.
	"blocked_ips": `edge_xdp_blocklist_entries`,
}

// Range implements MetricsQuerier.
func (p *PrometheusMetrics) Range(series string, window, step time.Duration) ([]Sample, error) {
	query, ok := namedSeries[series]
	if !ok {
		return nil, fmt.Errorf("unknown series %q", series)
	}
	dev := "eth0"
	if p.Device != nil {
		if d := p.Device(); firewall.ValidInterfaceName(d) {
			dev = d
		}
	}
	query = strings.ReplaceAll(query, "{dev}", dev)

	end := time.Now()
	start := end.Add(-window)
	q := url.Values{}
	q.Set("query", query)
	q.Set("start", strconv.FormatInt(start.Unix(), 10))
	q.Set("end", strconv.FormatInt(end.Unix(), 10))
	q.Set("step", strconv.Itoa(int(step.Seconds())))

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		p.BaseURL+"/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querying Prometheus: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Prometheus returned %d", resp.StatusCode)
	}

	var body struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Values [][2]json.RawMessage `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.Status != "success" || len(body.Data.Result) == 0 {
		return []Sample{}, nil
	}

	raw := body.Data.Result[0].Values
	out := make([]Sample, 0, len(raw))
	for _, pair := range raw {
		var t float64
		var vs string
		if err := json.Unmarshal(pair[0], &t); err != nil {
			continue
		}
		if err := json.Unmarshal(pair[1], &vs); err != nil {
			continue
		}
		v, err := strconv.ParseFloat(vs, 64)
		if err != nil {
			continue
		}
		out = append(out, Sample{T: t, V: v})
	}
	return out, nil
}
