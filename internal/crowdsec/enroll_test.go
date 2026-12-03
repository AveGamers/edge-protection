package crowdsec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner records calls and returns scripted results.
type fakeRunner struct {
	calls        [][]string
	outputs      map[string][]byte
	errs         map[string]error
	failFirstAdd bool // fail the first `bouncers add`, succeed after (existing bouncer)
	addSeen      bool
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.failFirstAdd && len(args) >= 2 && args[0] == "bouncers" && args[1] == "add" {
		if !f.addSeen {
			f.addSeen = true
			return []byte("unable to create bouncer: bouncer edge-protection already exists"), errors.New("exit status 1")
		}
	}
	key := name
	if len(args) > 0 {
		key = name + " " + args[0]
	}
	return f.outputs[key], f.errs[key]
}

func TestEnrollSuccess(t *testing.T) {
	fr := &fakeRunner{
		outputs: map[string][]byte{
			"/usr/bin/cscli console": []byte("Enrolled successfully, validate in the console"),
			"systemctl reload":       []byte(""),
		},
	}
	a := &Admin{cscli: "/usr/bin/cscli", name: "test-node", run: fr}

	msg, err := a.Enroll("ABCD-1234-EFGH-5678")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if !strings.Contains(msg, "Enrolled successfully") {
		t.Errorf("message = %q", msg)
	}
	// It must call enroll with -- before the key, and then reload.
	if len(fr.calls) != 2 {
		t.Fatalf("expected 2 calls, got %d: %v", len(fr.calls), fr.calls)
	}
	enroll := fr.calls[0]
	if enroll[len(enroll)-2] != "--" || enroll[len(enroll)-1] != "ABCD-1234-EFGH-5678" {
		t.Errorf("enroll args do not end with -- <key>: %v", enroll)
	}
	if got := fr.calls[1]; got[0] != "systemctl" || got[1] != "reload" {
		t.Errorf("second call is not a reload: %v", got)
	}
}

func TestEnrollRejectsBadKey(t *testing.T) {
	a := &Admin{cscli: "/usr/bin/cscli", name: "n", run: &fakeRunner{}}
	for _, k := range []string{"", "short", "has space in it", strings.Repeat("x", 300)} {
		if _, err := a.Enroll(k); err == nil {
			t.Errorf("expected rejection for %q", k)
		}
	}
}

func TestEnrollSurfacesCscliError(t *testing.T) {
	fr := &fakeRunner{
		outputs: map[string][]byte{"/usr/bin/cscli console": []byte("FATA[0000] the enroll key is invalid")},
		errs:    map[string]error{"/usr/bin/cscli console": errors.New("exit status 1")},
	}
	a := &Admin{cscli: "/usr/bin/cscli", name: "n", run: fr}
	_, err := a.Enroll("VALID-LOOKING-KEY-123")
	if err == nil || !strings.Contains(err.Error(), "enroll key is invalid") {
		t.Fatalf("expected surfaced cscli error, got %v", err)
	}
	// Must not have attempted a reload after a failed enroll.
	if len(fr.calls) != 1 {
		t.Errorf("reload should not run after failed enroll: %v", fr.calls)
	}
}

func TestEnsureBouncerFreshAndReplace(t *testing.T) {
	// Fresh: add succeeds on the first try, no delete.
	fresh := &fakeRunner{}
	a := &Admin{cscli: "/usr/bin/cscli", run: fresh}
	k1, err := a.EnsureBouncer()
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if len(k1) < 20 {
		t.Errorf("generated key too short: %q", k1)
	}
	if len(fresh.calls) != 1 || fresh.calls[0][1] != "bouncers" || fresh.calls[0][2] != "add" {
		t.Fatalf("expected a single add, got %v", fresh.calls)
	}
	if last := fresh.calls[0][len(fresh.calls[0])-1]; last != "--key="+k1 {
		t.Errorf("key must be passed as --key=<key>, got %q", last)
	}

	// Existing: first add fails → delete → add.
	replace := &fakeRunner{failFirstAdd: true}
	a2 := &Admin{cscli: "/usr/bin/cscli", run: replace}
	if _, err := a2.EnsureBouncer(); err != nil {
		t.Fatalf("ensure (replace): %v", err)
	}
	var verbs []string
	for _, c := range replace.calls {
		verbs = append(verbs, c[2])
	}
	if strings.Join(verbs, ",") != "add,delete,add" {
		t.Errorf("expected add,delete,add, got %v", verbs)
	}
}

func TestStatusFromCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "online_api_credentials.yaml")
	a := &Admin{credPath: path, name: "n", run: &fakeRunner{}}

	// No file → not enrolled.
	if a.Status().Enrolled {
		t.Error("missing credentials file should read as not enrolled")
	}
	// Empty password → not enrolled.
	os.WriteFile(path, []byte("url: https://api.crowdsec.net/\nlogin: abc\npassword: \n"), 0o600)
	if a.Status().Enrolled {
		t.Error("empty password should read as not enrolled")
	}
	// Real password → enrolled.
	os.WriteFile(path, []byte("url: https://api.crowdsec.net/\nlogin: abc\npassword: s3cr3t\n"), 0o600)
	if !a.Status().Enrolled {
		t.Error("password present should read as enrolled")
	}
}
