// Package crowdsec drives the local cscli for console enrollment.
//
// Enrolling connects this CrowdSec instance to the CrowdSec Console
// (app.crowdsec.net): a separate concern from the threatfeed provider, which
// reads local decisions over the LAPI. Enrolling is what makes the instance
// appear in the web console to be adopted, and it shares alert metadata with an
// external service — so it happens only on an explicit, audited operator action.
//
// It shells out to cscli exactly like the firewall/apply pipeline shells out to
// nft and systemctl, inheriting edged's root privileges and a timeout-bounded
// runner.
package crowdsec

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
)

// BouncerName is the stable name of the bouncer edge-protection registers with
// the LAPI to read decisions.
const BouncerName = "edge-protection"

// Runner runs an external command and returns its combined output. *apply.OSRunner
// satisfies it; a fake satisfies it in tests.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
}

// Admin performs console enrollment via cscli.
type Admin struct {
	cscli    string // path to the cscli binary
	credPath string // online API credentials file, written on enroll
	name     string // instance name shown in the console
	run      Runner
}

// NewAdmin builds an Admin with the standard paths and the node's hostname as
// the console instance name.
func NewAdmin(run Runner) *Admin {
	host, _ := os.Hostname()
	if host == "" {
		host = "edge-protection"
	}
	return &Admin{
		cscli:    "/usr/bin/cscli",
		credPath: "/etc/crowdsec/online_api_credentials.yaml",
		name:     host,
		run:      run,
	}
}

// Status reports whether the instance is enrolled, derived from the online API
// credentials cscli writes on a successful enroll.
type Status struct {
	Enrolled bool   `json:"enrolled"`
	Name     string `json:"name,omitempty"`
}

// Status reads the credentials file. Enrolled once it carries a password;
// a missing or empty file means not enrolled. It never returns an error — a
// status check must not fail the page.
func (a *Admin) Status() Status {
	st := Status{Name: a.name}
	blob, err := os.ReadFile(a.credPath)
	if err != nil {
		return st
	}
	for _, line := range strings.Split(string(blob), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "password:"); ok {
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if v != "" && v != "null" {
				st.Enrolled = true
			}
		}
	}
	return st
}

// Enroll runs `cscli console enroll` with the key and reloads CrowdSec so the
// new console credentials take effect. It returns cscli's own message (which
// tells the operator to validate the enrollment in the webapp). The key is
// never logged or echoed back.
func (a *Admin) Enroll(key string) (string, error) {
	key = strings.TrimSpace(key)
	if err := validEnrollKey(key); err != nil {
		return "", err
	}

	// `--` stops flag parsing so a key that happens to start with '-' cannot be
	// read as an option. cscli takes the key as a positional argument, and since
	// this is exec without a shell, the key needs no quoting or escaping.
	out, err := a.run.Run(a.cscli, "console", "enroll", "--name", a.name, "--", key)
	if err != nil {
		return "", fmt.Errorf("enroll failed: %s", lastMeaningfulLine(out))
	}

	// Enrollment writes new online credentials; CrowdSec picks them up on reload.
	if rout, rerr := a.run.Run("systemctl", "reload", "crowdsec"); rerr != nil {
		return strings.TrimSpace(string(out)),
			fmt.Errorf("Enroll ok, but CrowdSec reload failed: %s", lastMeaningfulLine(rout))
	}
	return strings.TrimSpace(string(out)), nil
}

// EnsureBouncer registers a bouncer with a freshly generated key and returns
// that key, so the caller can wire it into the feed provider. The operator never
// sees or handles a bouncer key — it is a local secret between edged and the
// LAPI. Idempotent: if the bouncer already exists it is replaced, so the result
// is always a bouncer whose key we know.
func (a *Admin) EnsureBouncer() (string, error) {
	key, err := randomKey()
	if err != nil {
		return "", err
	}
	// `--key=` (joined form) so a key that begins with '-' is never read as a
	// flag. Add first; on "already exists" replace it, so the no-bouncer window
	// is as short as possible.
	if _, err := a.run.Run(a.cscli, "bouncers", "add", BouncerName, "--key="+key); err == nil {
		return key, nil
	}
	_, _ = a.run.Run(a.cscli, "bouncers", "delete", BouncerName)
	if out, err := a.run.Run(a.cscli, "bouncers", "add", BouncerName, "--key="+key); err != nil {
		return "", fmt.Errorf("create bouncer failed: %s", lastMeaningfulLine(out))
	}
	return key, nil
}

// randomKey returns a URL-safe 32-byte token — enough entropy for a bouncer key,
// and free of characters that could trip up a shell or a URL later.
func randomKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// validEnrollKey rejects obviously wrong input before it reaches cscli. The key
// is passed as argv (no shell), so this guards against paste mistakes, not
// injection: it must be a single non-empty token of a plausible length.
func validEnrollKey(k string) error {
	if k == "" {
		return fmt.Errorf("no enroll key given")
	}
	if len(k) < 8 || len(k) > 256 {
		return fmt.Errorf("enroll key has an implausible length")
	}
	for _, r := range k {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("enroll key contains whitespace or control characters")
		}
	}
	return nil
}

// lastMeaningfulLine returns the last non-empty line of command output, which is
// where cscli puts its error or success summary.
func lastMeaningfulLine(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return s
		}
	}
	return "no output"
}
