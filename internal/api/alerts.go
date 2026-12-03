package api

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// EnvAlerts stores the Discord webhook in the monitoring env file and reloads
// the alert manager so the change takes effect without a restart.
//
// The webhook lives in an env file (mode 0600), not in the repo and not in the
// API's memory as anything the browser can read back. The URL is set through
// the UI, and the alert manager re-reads its rendered config on reload.
type EnvAlerts struct {
	// EnvPath is the file holding DISCORD_WEBHOOK_URL=...
	EnvPath string
	// RenderedConfig is the alertmanager.yml the URL is substituted into.
	RenderedConfig string
	// Template is the alertmanager.yml with the ${DISCORD_WEBHOOK_URL}
	// placeholder.
	Template string
	// ReloadURL is the alert manager's reload endpoint.
	ReloadURL string

	Client *http.Client

	mu sync.Mutex // one webhook update at a time, so files and reloads stay in order
}

const webhookKey = "DISCORD_WEBHOOK_URL"

// WebhookConfigured reports whether a non-empty webhook is stored.
func (a *EnvAlerts) WebhookConfigured() (bool, error) {
	url, err := a.readWebhook()
	if err != nil {
		return false, err
	}
	return url != "" && !strings.Contains(url, "discord.invalid"), nil
}

// SetWebhook stores the URL, re-renders the alert manager config and reloads
// it. An empty URL clears the webhook.
func (a *EnvAlerts) SetWebhook(webhookURL string) error {
	webhookURL = strings.TrimSpace(webhookURL)
	if err := validWebhook(webhookURL); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// The stored value is only committed once the alert manager runs with it.
	// Any failure restores the previous rendered config and destination, so
	// the env file, the file on disk and the running config never disagree.
	previous, err := a.renderedContent()
	if err != nil {
		return fmt.Errorf("reading current alert config: %w", err)
	}
	restore := func(cause error) error {
		var rerr error
		if previous != nil {
			rerr = a.writeRendered(previous)
		} else if a.RenderedConfig != "" {
			rerr = os.Remove(a.RenderedConfig)
		}
		if rerr == nil {
			rerr = a.reload()
		}
		if rerr != nil {
			return fmt.Errorf("%w; restoring the previous alert config also failed: %w", cause, rerr)
		}
		return cause
	}
	if err := a.renderConfig(webhookURL); err != nil {
		return err
	}
	if err := a.reload(); err != nil {
		return restore(err)
	}
	if err := a.writeEnv(webhookURL); err != nil {
		return restore(err)
	}
	return nil
}

// validWebhook accepts an empty value (clear) or a plain https URL. The value
// lands in an env file and a YAML template, so control characters, quotes and
// whitespace are refused rather than escaped.
func validWebhook(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, " \t\r\n\"'`\\$") {
		return fmt.Errorf("webhook URL contains characters that are not allowed")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("webhook must be an https URL")
	}
	return nil
}

func (a *EnvAlerts) readWebhook() (string, error) {
	f, err := os.Open(a.EnvPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, webhookKey+"="); ok {
			return strings.Trim(v, `"'`), nil
		}
	}
	return "", sc.Err()
}

func (a *EnvAlerts) writeEnv(webhook string) error {
	if err := os.MkdirAll(filepath.Dir(a.EnvPath), 0o700); err != nil {
		return err
	}
	// Keep every other key; only the webhook line is replaced.
	var content strings.Builder
	if old, err := os.ReadFile(a.EnvPath); err == nil {
		for _, line := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
			if line != "" && !strings.HasPrefix(strings.TrimSpace(line), webhookKey+"=") {
				content.WriteString(line + "\n")
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Single-quoted: validWebhook rejects quotes, so the value stays literal
	// for anything that parses the file shell-style.
	fmt.Fprintf(&content, "%s='%s'\n", webhookKey, webhook)
	tmp := a.EnvPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.EnvPath)
}

// renderConfig substitutes the webhook into the alert manager config. If no
// template is configured this is a no-op — some deployments manage the config
// wholly through the env file and an alertmanager that reads it directly.
func (a *EnvAlerts) renderConfig(webhook string) error {
	if a.Template == "" || a.RenderedConfig == "" {
		return nil
	}
	tmpl, err := os.ReadFile(a.Template)
	if err != nil {
		return err
	}
	if webhook == "" {
		webhook = "https://discord.invalid/placeholder"
	}
	return a.writeRendered(bytes.ReplaceAll(tmpl, []byte("${"+webhookKey+"}"), []byte(webhook)))
}

// renderedContent returns the current rendered config, or nil if there is
// none (or no rendering is configured).
func (a *EnvAlerts) renderedContent() ([]byte, error) {
	if a.RenderedConfig == "" {
		return nil, nil
	}
	b, err := os.ReadFile(a.RenderedConfig)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

func (a *EnvAlerts) writeRendered(rendered []byte) error {
	if a.RenderedConfig == "" {
		return nil
	}
	tmp := a.RenderedConfig + ".tmp"
	if err := os.WriteFile(tmp, rendered, 0o640); err != nil {
		return err
	}
	// Keep the existing owner and group (root:prometheus), or the alert
	// manager can no longer read its own config after the rename.
	uid, gid := -1, -1
	if fi, err := os.Stat(a.RenderedConfig); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	} else if g, err := user.LookupGroup("prometheus"); err == nil {
		// First creation: the alert manager runs as group prometheus.
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	if uid != -1 || gid != -1 {
		if err := os.Chown(tmp, uid, gid); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, a.RenderedConfig)
}

func (a *EnvAlerts) reload() error {
	if a.ReloadURL == "" {
		return nil
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.ReloadURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("reloading alert manager: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert manager reload returned %d", resp.StatusCode)
	}
	return nil
}
