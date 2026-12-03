package xdp

import "testing"

func TestOutlasts(t *testing.T) {
	const now = 1000
	cases := []struct {
		name           string
		existing, next uint64
		want           bool
	}{
		{"permanent beats ttl", 0, 2000, true},
		{"permanent beats permanent", 0, 0, true},
		{"ttl never beats permanent", 5000, 0, false},
		{"longer ttl wins", 5000, 2000, true},
		{"equal ttl keeps existing", 2000, 2000, true},
		{"shorter ttl is replaced", 1500, 2000, false},
		{"expired is replaced", 900, 2000, false},
		{"expired at now is replaced", 1000, 0, false},
	}
	for _, c := range cases {
		if got := outlasts(c.existing, c.next, now); got != c.want {
			t.Errorf("%s: outlasts(%d, %d) = %v, want %v", c.name, c.existing, c.next, got, c.want)
		}
	}
}
