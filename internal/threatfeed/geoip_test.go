package threatfeed

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRangeToPrefixesExact(t *testing.T) {
	cases := []struct {
		start, end string
		want       []string
	}{
		// A clean /24.
		{"1.2.3.0", "1.2.3.255", []string{"1.2.3.0/24"}},
		// A single address.
		{"9.9.9.9", "9.9.9.9", []string{"9.9.9.9/32"}},
		// An unaligned range splits into several blocks.
		{"1.0.0.0", "1.0.0.3", []string{"1.0.0.0/30"}},
		{"1.0.0.1", "1.0.0.2", []string{"1.0.0.1/32", "1.0.0.2/32"}},
		// v6.
		{"2001:db8::", "2001:db8::ff", []string{"2001:db8::/120"}},
	}
	for _, c := range cases {
		got := rangeToPrefixes(netip.MustParseAddr(c.start), netip.MustParseAddr(c.end))
		if len(got) != len(c.want) {
			t.Errorf("%s-%s: got %v, want %v", c.start, c.end, got, c.want)
			continue
		}
		for i, w := range c.want {
			if got[i].String() != w {
				t.Errorf("%s-%s: prefix %d = %s, want %s", c.start, c.end, i, got[i], w)
			}
		}
	}
}

// TestRangeToPrefixesCoversExactly checks the split covers every address in the
// range and no address outside it, on a deliberately awkward range.
func TestRangeToPrefixesCoversExactly(t *testing.T) {
	start := netip.MustParseAddr("10.0.0.5")
	end := netip.MustParseAddr("10.0.1.10")
	prefixes := rangeToPrefixes(start, end)

	inRange := func(a netip.Addr) bool { return a.Compare(start) >= 0 && a.Compare(end) <= 0 }
	covered := func(a netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	// Sweep a window around the range.
	for a := netip.MustParseAddr("10.0.0.0"); a.Compare(netip.MustParseAddr("10.0.1.20")) <= 0; a = a.Next() {
		if inRange(a) != covered(a) {
			t.Fatalf("%s: inRange=%v covered=%v", a, inRange(a), covered(a))
		}
	}
}

func TestParseGeoCSVFiltersCountries(t *testing.T) {
	csv := "1.0.0.0,1.0.0.255,AU\n" +
		"2.0.0.0,2.0.0.255,DE\n" +
		"3.0.0.0,3.0.0.255,RU\n" +
		"bad,row\n"
	got, err := parseGeoCSV(strings.NewReader(csv), map[string]bool{"RU": true, "AU": true})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"1.0.0.0/24": true, "3.0.0.0/24": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, p := range got {
		if !want[p.String()] {
			t.Errorf("unexpected prefix %s (DE should be excluded)", p)
		}
	}
}

type brokenReader struct{ n int }

func (b *brokenReader) Read(p []byte) (int, error) {
	if b.n == 0 {
		b.n++
		return copy(p, "1.0.0.0,1.0.0.255,AU\n"), nil
	}
	return 0, errors.New("unexpected EOF")
}

func TestParseGeoCSVReturnsStreamErrors(t *testing.T) {
	done := make(chan error, 1)
	go func() {
		_, err := parseGeoCSV(&brokenReader{}, map[string]bool{"AU": true})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a broken stream must be reported")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a broken stream must not loop forever")
	}
}
