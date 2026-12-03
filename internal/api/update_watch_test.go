package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/AveGamers/edge-protection/internal/system"
)

type fakeSystem struct{ latest string }

func (f *fakeSystem) Statuses() ([]system.Status, error) { return nil, nil }
func (f *fakeSystem) Logs(string, int) (string, error)   { return "", nil }
func (f *fakeSystem) Restart(string) error               { return nil }
func (f *fakeSystem) UpdateRunning() bool                { return false }
func (f *fakeSystem) StartUpdate(string) error           { return nil }
func (f *fakeSystem) CheckUpdate() (system.UpdateInfo, error) {
	return system.UpdateInfo{Current: "v0.2.0-rc2", Latest: f.latest, Newer: true}, nil
}

func TestUpdateWatcherFeedsCachedState(t *testing.T) {
	s, _ := testServer(t)
	s.system = &fakeSystem{latest: "v0.2.0-rc10"}
	s.version = "v0.2.0-rc9"

	c := newClient(t, s)
	c.login("admin", "password-1234")
	var before system.UpdateInfo
	_ = json.Unmarshal(c.do("GET", "/api/system/update", nil).Body.Bytes(), &before)
	if before.Latest != "" || before.Current != "v0.2.0-rc9" {
		t.Fatalf("before any check: %+v", before)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // one check, then stop
	s.WatchUpdates(ctx, time.Hour)

	rec := c.do("GET", "/api/system/update", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	var after system.UpdateInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &after)
	// The running build is the truth for "current", and rc9 < rc10.
	if after.Latest != "v0.2.0-rc10" || after.Current != "v0.2.0-rc9" || !after.Newer {
		t.Fatalf("cached state wrong: %+v", after)
	}
}
