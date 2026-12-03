package auth

import (
	"path/filepath"
	"testing"
)

func TestAuditLogKeepsRecentAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := OpenAuditLog(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"a", "b", "c"} {
		l.Record(Event{User: "u", Action: a, Outcome: "ok"})
	}
	l2, err := OpenAuditLog(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	got := l2.Recent(10)
	if len(got) != 2 {
		t.Fatalf("recent after reopen: %+v", got)
	}
}
