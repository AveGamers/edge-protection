package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"time"

	"github.com/AveGamers/edge-protection/internal/netutil"
	"github.com/AveGamers/edge-protection/internal/xdp"
)

// unavailable reports whether a subsystem is wired in. Endpoints for a missing
// subsystem return 503, so the control plane still serves logins and the rest
// when, say, the XDP filter is not loaded.
func (s *Server) xdpUnavailable(w http.ResponseWriter) bool {
	if s.xdp == nil {
		writeError(w, http.StatusServiceUnavailable, "XDP filter is not loaded")
		return true
	}
	return false
}

type xdpStatusResponse struct {
	Config    xdp.Config `json:"config"`
	Stats     xdp.Stats  `json:"stats"`
	DropRate  float64    `json:"dropRate"`
	Blocklist int        `json:"blocklistEntries"`
}

func (s *Server) handleXDPStatus(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	cfg, err := s.xdp.Config()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read filter config")
		return
	}
	stats, err := s.xdp.Stats()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read filter stats")
		return
	}
	bl, _ := s.xdp.Blocklist()
	writeJSON(w, http.StatusOK, xdpStatusResponse{
		Config:    cfg,
		Stats:     stats,
		DropRate:  stats.DropRate(),
		Blocklist: len(bl),
	})
}

// handleXDPConfig updates the filter configuration.
//
// Flipping to enforce is the highest-consequence change here — it starts
// dropping real traffic — so it is audited with the old and new mode spelled
// out, and it needs editor and a CSRF token like every mutation.
func (s *Server) handleXDPConfig(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)

	// Only the fields present in the request change, so a client holding a
	// stale read cannot undo a posture change it did not touch. The sampler
	// owns the sampling fields; they are never set here.
	var raw json.RawMessage
	if err := decodeJSON(r, &raw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid config")
		return
	}
	var probe xdp.Config
	if err := strictUnmarshal(raw, &probe); err != nil {
		writeError(w, http.StatusBadRequest, "invalid config")
		return
	}
	var old, cfg xdp.Config
	err := s.xdp.UpdateConfig(func(c *xdp.Config) {
		old = *c
		next := *c
		_ = json.Unmarshal(raw, &next)
		next.SamplePasses, next.SampleEvery = c.SamplePasses, c.SampleEvery
		*c = next
		cfg = next
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not apply config")
		return
	}
	detail := modeString(old.Enforce) + " -> " + modeString(cfg.Enforce)
	s.recordAudit(r, sess.Username, "xdp-config", "ok", detail)
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleBlocklistList(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	entries, err := s.xdp.Blocklist()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read blocklist")
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

type blockRequest struct {
	Prefix string `json:"prefix"`
	TTL    string `json:"ttl,omitempty"` // Go duration, empty = permanent
}

func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)

	var req blockRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	prefix, err := parsePrefix(req.Prefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		if ttl, err = time.ParseDuration(req.TTL); err != nil {
			writeError(w, http.StatusBadRequest, "invalid ttl: "+err.Error())
			return
		}
		if ttl <= 0 {
			writeError(w, http.StatusBadRequest, "ttl must be positive; omit it for a permanent block")
			return
		}
	}
	if msg := s.blockRefusal(prefix, clientIP(r)); msg != "" {
		s.recordAuditTarget(r, sess.Username, "block", "denied", msg, prefix.String())
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	if err := s.xdp.Block(prefix, ttl, xdp.ReasonBlocklist); err != nil {
		writeError(w, http.StatusBadGateway, "could not add to blocklist")
		return
	}
	s.recordAuditTarget(r, sess.Username, "block", "ok", req.TTL, prefix.String())
	writeJSON(w, http.StatusCreated, map[string]string{"blocked": prefix.String()})
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	sess, _, _ := sessionFrom(r)

	// The prefix path segment is URL-escaped (a "/" becomes "%2F"); Go's
	// PathValue returns it already decoded.
	prefix, err := parsePrefix(r.PathValue("prefix"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.xdp.Unblock(prefix); err != nil {
		writeError(w, http.StatusBadGateway, "could not remove from blocklist")
		return
	}
	s.recordAuditTarget(r, sess.Username, "unblock", "ok", "", prefix.String())
	writeJSON(w, http.StatusOK, map[string]string{"unblocked": prefix.String()})
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	if s.xdpUnavailable(w) {
		return
	}
	ports, err := s.xdp.Ports()
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read port policy")
		return
	}
	writeJSON(w, http.StatusOK, ports)
}

// Shortest prefixes a manual block may cover. Anything wider is almost
// certainly a typo and would cut off a large part of the internet.
const (
	minBlockBitsV4 = 8
	minBlockBitsV6 = 16
)

// blockRefusal returns why prefix must not be blocked, or "" if it may be.
func (s *Server) blockRefusal(prefix netip.Prefix, client string) string {
	if prefix.Addr().Is4() && prefix.Bits() < minBlockBitsV4 || prefix.Addr().Is6() && prefix.Bits() < minBlockBitsV6 {
		return "prefix is too wide to block"
	}
	if s.neverBlock != nil {
		for _, raw := range s.neverBlock() {
			n, err := netutil.NormalizePrefix(raw)
			if err == nil && n.Overlaps(prefix) {
				return "prefix overlaps the never-block list (" + n.String() + ")"
			}
		}
	}
	if a, err := netip.ParseAddr(client); err == nil && prefix.Contains(a.Unmap()) {
		return "prefix contains your own address"
	}
	return ""
}

// parsePrefix accepts a prefix or a bare address (treated as a host route), so
// a client can block "1.2.3.4" without appending "/32". IPv4-mapped IPv6 input
// is normalised to IPv4, which is how the filter sees that traffic.
func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		addr, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, errBadPrefix
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	p, err = netutil.NormalizePrefix(p)
	if err != nil {
		return netip.Prefix{}, errBadPrefix
	}
	return p, nil
}

func modeString(enforce bool) string {
	if enforce {
		return "enforce"
	}
	return "dry-run"
}
