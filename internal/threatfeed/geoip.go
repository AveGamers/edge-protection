package threatfeed

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// geoIP blocks whole countries. It uses the DB-IP Lite Country database, which
// is free and needs no key (CC-BY-4.0 — attribution is in docs/third-party.md).
// The database maps IP ranges to ISO country codes; the provider keeps only the
// ranges whose country the operator chose to block and converts them to
// prefixes.
//
// GeoIP is a soft category: a country block is a blunt instrument that will
// catch legitimate travellers and mobile networks, so it is enforced in
// edge-sentry where a whitelisted username can override it — never dropped
// outright in the kernel.
type geoIP struct {
	client *http.Client

	mu        sync.Mutex
	countries map[string]bool
}

func newGeoIP() *geoIP { return &geoIP{client: &http.Client{Timeout: 2 * time.Minute}} }

func (g *geoIP) ID() string         { return "geoip" }
func (g *geoIP) Name() string       { return "GeoIP country block (DB-IP Lite)" }
func (g *geoIP) Category() Category { return CategoryGeo }

func (g *geoIP) Configure(cfg Config) {
	set := make(map[string]bool, len(cfg.GeoCountries))
	for _, c := range cfg.GeoCountries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			set[c] = true
		}
	}
	g.mu.Lock()
	g.countries = set
	g.mu.Unlock()
}

func (g *geoIP) Fetch(ctx context.Context) ([]netip.Prefix, error) {
	g.mu.Lock()
	countries := g.countries
	g.mu.Unlock()
	if len(countries) == 0 {
		return nil, nil // nothing selected: an empty result, not a failure
	}

	body, err := g.download(ctx)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	gz, err := gzip.NewReader(body)
	if err != nil {
		return nil, fmt.Errorf("geoip: gunzip: %w", err)
	}
	defer gz.Close()

	return parseGeoCSV(gz, countries)
}

// download fetches the current month's DB-IP Lite country database, falling back
// to the previous month — the file for a new month is not published on the 1st.
func (g *geoIP) download(ctx context.Context) (io.ReadCloser, error) {
	now := time.Now().UTC()
	for _, when := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%04d-%02d.csv.gz",
			when.Year(), int(when.Month()))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "edge-protection-threatfeed/1")
		resp, err := g.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("geoip: %w", err)
		}
		if resp.StatusCode == http.StatusOK {
			return resp.Body, nil
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			return nil, fmt.Errorf("geoip: HTTP %d fetching %s", resp.StatusCode, url)
		}
	}
	return nil, fmt.Errorf("geoip: no current DB-IP database found")
}

// parseGeoCSV reads DB-IP's "start,end,country" rows, keeping the ranges in the
// selected countries and splitting each into CIDR prefixes.
func parseGeoCSV(r io.Reader, countries map[string]bool) ([]netip.Prefix, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 3
	cr.ReuseRecord = true
	var out []netip.Prefix
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A malformed row must not abort the whole database, but a broken
			// stream (truncated download) repeats its error forever.
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				continue
			}
			return nil, err
		}
		if !countries[strings.ToUpper(rec[2])] {
			continue
		}
		start, err1 := netip.ParseAddr(rec[0])
		end, err2 := netip.ParseAddr(rec[1])
		if err1 != nil || err2 != nil || start.Is4() != end.Is4() || start.Compare(end) > 0 {
			continue
		}
		out = append(out, rangeToPrefixes(start, end)...)
	}
	return out, nil
}

// rangeToPrefixes splits an inclusive address range [start, end] into the
// minimal set of CIDR prefixes covering exactly it. The classic algorithm: at
// each step take the largest block that both aligns with the current start and
// fits inside the remaining range.
func rangeToPrefixes(start, end netip.Addr) []netip.Prefix {
	bits := start.BitLen()
	nbytes := bits / 8
	lo := new(big.Int).SetBytes(start.AsSlice())
	hi := new(big.Int).SetBytes(end.AsSlice())
	one := big.NewInt(1)

	var out []netip.Prefix
	for lo.Cmp(hi) <= 0 {
		// Largest block by start alignment: trailing-zero bits of lo.
		maxByAlign := trailingZeros(lo, bits)
		// Largest block by remaining span: floor(log2(hi-lo+1)).
		span := new(big.Int).Sub(hi, lo)
		span.Add(span, one)
		maxBySpan := span.BitLen() - 1

		n := maxByAlign
		if maxBySpan < n {
			n = maxBySpan
		}
		out = append(out, netip.PrefixFrom(bigToAddr(lo, nbytes), bits-n))
		lo.Add(lo, new(big.Int).Lsh(one, uint(n)))
	}
	return out
}

func trailingZeros(x *big.Int, cap int) int {
	if x.Sign() == 0 {
		return cap
	}
	tz := 0
	for x.Bit(tz) == 0 {
		tz++
	}
	if tz > cap {
		tz = cap
	}
	return tz
}

func bigToAddr(x *big.Int, nbytes int) netip.Addr {
	b := x.Bytes()
	if len(b) < nbytes {
		pad := make([]byte, nbytes)
		copy(pad[nbytes-len(b):], b)
		b = pad
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
