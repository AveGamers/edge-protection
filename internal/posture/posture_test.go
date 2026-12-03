package posture

import (
	"path/filepath"
	"testing"
)

func TestTuningRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "posture.json")

	if _, ok, err := ReadTuning(path); err != nil || ok {
		t.Fatalf("missing file should be (notfound, no error), got ok=%v err=%v", ok, err)
	}

	want := Tuning{Level: Enforced, StatusRate: 10, StatusBurst: 20, LoginRate: 3, LoginBurst: 6}
	if err := WriteTuning(path, want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, ok, err := ReadTuning(path)
	if err != nil || !ok {
		t.Fatalf("read back: ok=%v err=%v", ok, err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, want)
	}
}

func TestLevelValidAndRank(t *testing.T) {
	if Level("bogus").Valid() {
		t.Error("bogus level must be invalid")
	}
	if Level("bogus").Rank() != -1 {
		t.Error("unknown level rank must be -1")
	}
	// Rank must be strictly increasing along Ordered — the softer→harder contract.
	for i := 1; i < len(Ordered); i++ {
		if Ordered[i].Rank() <= Ordered[i-1].Rank() {
			t.Errorf("rank not increasing at %s", Ordered[i])
		}
	}
}

func TestCatalogCoversEveryLevel(t *testing.T) {
	if len(Catalog) != len(Ordered) {
		t.Fatalf("catalog has %d entries, ordered has %d", len(Catalog), len(Ordered))
	}
	for i, info := range Catalog {
		if info.Level != Ordered[i] {
			t.Errorf("catalog[%d] = %s, want %s", i, info.Level, Ordered[i])
		}
		if info.Label == "" || info.Description == "" {
			t.Errorf("catalog entry %s missing label/description", info.Level)
		}
	}
}
