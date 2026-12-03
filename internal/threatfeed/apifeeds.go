package threatfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
)

// abuseIPDB pulls the AbuseIPDB blacklist — addresses reported for abuse, scored
// by confidence. Free tier: a daily blacklist download at a confidence floor.
// Reputation category, so it enforces in XDP: a reported attacker has no
// legitimate reason to reach the backend.
type abuseIPDB struct {
	client *http.Client

	mu     sync.Mutex
	apiKey string
}

func newAbuseIPDB() *abuseIPDB { return &abuseIPDB{client: newClient()} }

func (a *abuseIPDB) ID() string         { return "abuseipdb" }
func (a *abuseIPDB) Name() string       { return "AbuseIPDB" }
func (a *abuseIPDB) Category() Category { return CategoryReputation }
func (a *abuseIPDB) NeedsKey() bool     { return true }

func (a *abuseIPDB) Configure(cfg Config) {
	a.mu.Lock()
	a.apiKey = cfg.Providers[a.ID()].APIKey
	a.mu.Unlock()
}

func (a *abuseIPDB) Fetch(ctx context.Context) ([]netip.Prefix, error) {
	a.mu.Lock()
	key := a.apiKey
	a.mu.Unlock()
	if key == "" {
		return nil, fmt.Errorf("abuseipdb: API-Key erforderlich")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("abuseipdb: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("abuseipdb: API-Key abgelehnt (HTTP 401)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("abuseipdb: HTTP %d", resp.StatusCode)
	}

	var body struct {
		Data []struct {
			IPAddress string `json:"ipAddress"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&body); err != nil {
		return nil, fmt.Errorf("abuseipdb: decoding response: %w", err)
	}
	out := make([]netip.Prefix, 0, len(body.Data))
	for _, d := range body.Data {
		if ip, err := netip.ParseAddr(d.IPAddress); err == nil {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out, nil
}

// crowdSec reads active decisions from a local CrowdSec LAPI, turning the
// community/behaviour engine running on the node into a feed. It talks to the
// bouncer API with a bouncer key; the default endpoint is the local LAPI.
// Engine category → XDP: CrowdSec has already decided these addresses are
// hostile.
type crowdSec struct {
	client *http.Client

	mu  sync.Mutex
	key string
	url string
}

func newCrowdSec() *crowdSec { return &crowdSec{client: newClient()} }

func (c *crowdSec) ID() string         { return "crowdsec" }
func (c *crowdSec) Name() string       { return "CrowdSec" }
func (c *crowdSec) Category() Category { return CategoryEngine }
func (c *crowdSec) NeedsKey() bool     { return true }

// DefaultCrowdSecURL is the local LAPI decisions endpoint. Port 8081, not the
// CrowdSec default 8080, because edged always binds 8080 — so on any
// edge-protection node the LAPI has to live elsewhere, and the install runbook
// standardises on 8081.
const DefaultCrowdSecURL = "http://127.0.0.1:8081/v1/decisions"

func (c *crowdSec) Configure(cfg Config) {
	pc := cfg.Providers[c.ID()]
	c.mu.Lock()
	c.key = pc.APIKey
	c.url = pc.URL
	if c.url == "" {
		c.url = DefaultCrowdSecURL
	}
	c.mu.Unlock()
}

func (c *crowdSec) Fetch(ctx context.Context) ([]netip.Prefix, error) {
	c.mu.Lock()
	key, url := c.key, c.url
	c.mu.Unlock()
	if url == "" {
		url = DefaultCrowdSecURL
	}
	if key == "" {
		return nil, fmt.Errorf("crowdsec: Bouncer-Key erforderlich (cscli bouncers add edge-protection)")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Api-Key", key)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crowdsec: %w (is the local LAPI running?)", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("crowdsec: Bouncer-Key abgelehnt (HTTP 403)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crowdsec: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("crowdsec: reading response: %w", err)
	}
	// A '<' as the first non-space byte means an HTML page, not the LAPI — the
	// classic symptom of the URL pointing at the dashboard (edged on :8080)
	// instead of the CrowdSec LAPI. Say so plainly instead of leaking a JSON
	// parser error.
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '<' {
		return nil, fmt.Errorf("crowdsec: got HTML instead of JSON — does the URL point at the LAPI (…:8081/v1/decisions) rather than the dashboard?")
	}
	// The decisions endpoint returns null when there are no active decisions.
	var decisions []struct {
		Value string `json:"value"`
		Type  string `json:"type"`
	}
	if err := json.Unmarshal(body, &decisions); err != nil {
		return nil, fmt.Errorf("crowdsec: decoding decisions: %w", err)
	}
	out := make([]netip.Prefix, 0, len(decisions))
	for _, d := range decisions {
		// Only IP-scoped bans map to the blocklist; range decisions parse as a
		// prefix, single IPs as a host route.
		if p, err := netip.ParsePrefix(d.Value); err == nil {
			out = append(out, p)
			continue
		}
		if ip, err := netip.ParseAddr(d.Value); err == nil {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out, nil
}
