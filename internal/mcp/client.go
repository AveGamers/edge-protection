// Package mcp exposes edge-protection to AI agents as an MCP server — a thin
// adapter over the REST API, never a second way into the system. It logs in like
// any other client, carries the same session and CSRF token, and is bound by the
// same roles and audit log. An agent given a viewer account can read the traffic
// picture and the proposals; only an editor account can approve or reject one.
//
// The design goal is that the REST API stays the single source of truth: every
// tool here is a call to an endpoint that already exists and is already guarded.
// Nothing in this package can do anything a browser session could not.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"time"
)

// Client is an authenticated HTTP client against edged's REST API. It keeps the
// session cookie in a jar and echoes the CSRF token on mutating calls, exactly
// as the web SPA does.
type Client struct {
	base string
	http *http.Client
	csrf string
}

// NewClient builds a client against base (e.g. http://127.0.0.1:8080).
func NewClient(base string) (*Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Client{
		base: base,
		http: &http.Client{Jar: jar, Timeout: 15 * time.Second},
	}, nil
}

// Login authenticates and stores the session and CSRF token. TOTP may be empty
// for an account without a second factor — the recommended shape for a machine
// service account.
func (c *Client) Login(user, pass, totp string) error {
	body := map[string]string{"username": user, "password": pass}
	if totp != "" {
		body["totp"] = totp
	}
	var resp struct {
		CSRFToken string `json:"csrfToken"`
		NeedTOTP  bool   `json:"needTOTP"`
	}
	if err := c.do(http.MethodPost, "/api/login", body, &resp); err != nil {
		return err
	}
	if resp.NeedTOTP {
		return errors.New("account requires TOTP; set EDGE_API_TOTP")
	}
	if resp.CSRFToken == "" {
		return errors.New("login did not establish a session")
	}
	c.csrf = resp.CSRFToken
	return nil
}

// Get fetches a path and returns the raw JSON body, to hand straight to an agent.
func (c *Client) Get(path string) (json.RawMessage, error) {
	return c.raw(http.MethodGet, path, nil)
}

// Post sends body (may be nil) to a path and returns the raw JSON response.
func (c *Client) Post(path string, body any) (json.RawMessage, error) {
	return c.raw(http.MethodPost, path, body)
}

// raw performs a request and returns the response body verbatim, turning a
// non-2xx status into an error carrying the server's message.
func (c *Client) raw(method, path string, body any) (json.RawMessage, error) {
	var buf io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		buf = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, buf)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error != "" {
			return nil, fmt.Errorf("%s %s: %s", method, path, e.Error)
		}
		return nil, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return json.RawMessage(data), nil
}

// do is raw plus JSON-decoding into out, used where the client needs the parsed
// response (login).
func (c *Client) do(method, path string, body, out any) error {
	data, err := c.raw(method, path, body)
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
