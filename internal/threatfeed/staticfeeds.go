package threatfeed

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// listProvider fetches a plain-text list of prefixes or addresses from a URL.
// It tolerates the small format differences between the common free feeds:
// comments after # or ;, one entry per line, bare addresses or CIDRs. The first
// whitespace/comment-delimited token on each line is taken as the entry, which
// covers FireHOL (bare CIDR), Spamhaus DROP ("1.2.3.0/24 ; SBL123") and the Tor
// exit list (bare IPs) without per-feed parsers.
type listProvider struct {
	id       string
	name     string
	category Category
	url      string
	client   *http.Client
}

func (p *listProvider) ID() string         { return p.id }
func (p *listProvider) Name() string       { return p.name }
func (p *listProvider) Category() Category { return p.category }

func (p *listProvider) Fetch(ctx context.Context) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "edge-protection-threatfeed/1")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", p.id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", p.id, resp.StatusCode)
	}
	return parsePrefixList(io.LimitReader(resp.Body, 32<<20))
}

// parsePrefixList reads one entry per line, ignoring comments and blanks. An
// unparseable line is skipped rather than failing the whole feed — these lists
// occasionally carry a stray header or footer.
func parsePrefixList(r io.Reader) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Take the first token, before any whitespace or trailing comment.
		tok := line
		if i := strings.IndexAny(tok, " \t;#"); i >= 0 {
			tok = tok[:i]
		}
		if tok == "" {
			continue
		}
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			a, aerr := netip.ParseAddr(tok)
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// newClient is the shared HTTP client for feeds.
func newClient() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// Built-in free feeds. IDs are stable config keys.
func fireholLevel1() Provider {
	return &listProvider{
		id: "firehol-level1", name: "FireHOL Level 1", category: CategoryBlocklist,
		url:    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
		client: newClient(),
	}
}

func spamhausDROP() Provider {
	return &listProvider{
		id: "spamhaus-drop", name: "Spamhaus DROP", category: CategoryBlocklist,
		url:    "https://www.spamhaus.org/drop/drop.txt",
		client: newClient(),
	}
}

func torExit() Provider {
	return &listProvider{
		id: "tor-exit", name: "Tor Exit Nodes", category: CategoryVPN,
		url:    "https://check.torproject.org/torbulkexitlist",
		client: newClient(),
	}
}

// x4bnetVPN is a free, community-maintained list of VPN and datacenter ranges.
func x4bnetVPN() Provider {
	return &listProvider{
		id: "x4bnet-vpn", name: "X4BNet VPN/Datacenter", category: CategoryVPN,
		url:    "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
		client: newClient(),
	}
}

// x4bnetDatacenter widens the VPN net to hosting/datacenter ranges — where
// legitimate players rarely connect from, but scanners and proxies do.
func x4bnetDatacenter() Provider {
	return &listProvider{
		id: "x4bnet-datacenter", name: "X4BNet Datacenter", category: CategoryVPN,
		url:    "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
		client: newClient(),
	}
}

// fireholLevel2 adds recently-active attackers on top of Level 1's core.
func fireholLevel2() Provider {
	return &listProvider{
		id: "firehol-level2", name: "FireHOL Level 2", category: CategoryBlocklist,
		url:    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
		client: newClient(),
	}
}

// BuiltinProviders returns every provider, in display order. The key-based ones
// (AbuseIPDB, CrowdSec) appear too — disabled and inert until a key is set.
func BuiltinProviders() []Provider {
	return []Provider{
		fireholLevel1(),
		fireholLevel2(),
		spamhausDROP(),
		torExit(),
		x4bnetVPN(),
		x4bnetDatacenter(),
		newAbuseIPDB(),
		newCrowdSec(),
		newGeoIP(),
	}
}
