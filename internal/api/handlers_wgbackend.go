package api

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"

	"github.com/AveGamers/edge-protection/internal/wg"
)

// wgBackendRequest asks for a tunnel to one backend: the edge's tunnel address
// with its network (the backend gets the next address), the listen port and
// the host the backend dials.
type wgBackendRequest struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	// Address6 optionally adds an IPv6 tunnel network (e.g. fd66::1/64), so
	// forwarded services can have IPv6 backends.
	Address6 string `json:"address6,omitempty"`
	Port     uint16 `json:"port"`
	Endpoint string `json:"endpoint"`
	// UDPPorts are ports of backend servers that listen on 0.0.0.0 (e.g. the
	// Bedrock Dedicated Server): their replies are routed through the tunnel too.
	UDPPorts []uint16 `json:"udpPorts,omitempty"`
}

type wgBackendResponse struct {
	PublicKey       string `json:"publicKey"`
	BackendAddress  string `json:"backendAddress"`
	BackendAddress6 string `json:"backendAddress6,omitempty"`
	BackendConfig   string `json:"backendConfig"`
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// backendTunnel renders both ends of an edge-to-backend tunnel. The backend
// routes only traffic from its tunnel address (the replies to clients DNAT
// sent it) back through the edge, so clients keep their real address and the
// backend's own traffic keeps its normal route. The backend's private key is
// not stored on the edge.
//
// shortcut: a fixed routing table on the backend, so one backend reaches one
// edge; widen when a backend needs several edges.
func backendTunnel(req wgBackendRequest) (edge string, resp wgBackendResponse, err error) {
	p, err := netip.ParsePrefix(req.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
		return "", resp, fmt.Errorf("tunnel address must be an IPv4 address with its network, e.g. 10.66.0.1/24")
	}
	self := p.Addr()
	peer := self.Next()
	if self == p.Masked().Addr() || !p.Contains(peer) || !p.Contains(peer.Next()) {
		return "", resp, fmt.Errorf("%s leaves no room for the backend's address in its network", req.Address)
	}
	var p6 netip.Prefix
	var peer6 netip.Addr
	if req.Address6 != "" {
		p6, err = netip.ParsePrefix(req.Address6)
		if err != nil || !p6.Addr().Is6() || p6.Addr().Is4In6() || p6.Addr().Zone() != "" || p6.Bits() < 64 || p6.Bits() > 126 {
			return "", resp, fmt.Errorf("IPv6 tunnel address must be an IPv6 address with its network, e.g. fd66::1/64")
		}
		peer6 = p6.Addr().Next()
		if p6.Addr() == p6.Masked().Addr() || !p6.Contains(peer6) {
			return "", resp, fmt.Errorf("%s leaves no room for the backend's address in its network", req.Address6)
		}
	}
	if a, err := netip.ParseAddr(req.Endpoint); (err != nil || a.Zone() != "") && !hostnameRE.MatchString(req.Endpoint) {
		return "", resp, fmt.Errorf("endpoint must be this server's public address or hostname")
	}
	port := req.Port
	if port == 0 {
		port = 51820
	}
	if len(req.UDPPorts) > 16 {
		return "", resp, fmt.Errorf("at most 16 UDP ports")
	}
	var udpRules string
	seen := map[uint16]bool{}
	for _, u := range req.UDPPorts {
		if u == 0 {
			return "", resp, fmt.Errorf("UDP port 0 is not valid")
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		udpRules += fmt.Sprintf("PostUp = ip rule add ipproto 17 sport %[1]d table 51820\nPreDown = ip rule del ipproto 17 sport %[1]d table 51820\n", u)
		if p6.IsValid() {
			udpRules += fmt.Sprintf("PostUp = ip -6 rule add ipproto 17 sport %[1]d table 51820\nPreDown = ip -6 rule del ipproto 17 sport %[1]d table 51820\n", u)
		}
	}
	if udpRules != "" {
		udpRules = "# UDP servers on 0.0.0.0 answer from these ports through the edge too\n" +
			"# (ipproto 17 is UDP; a number works without /etc/protocols).\n" +
			"# Players can then no longer reach these ports directly on this server.\n" + udpRules
	}
	edgeKey, err := wg.GenerateKeyPair()
	if err != nil {
		return "", resp, err
	}
	backendKey, err := wg.GenerateKeyPair()
	if err != nil {
		return "", resp, err
	}
	psk, err := wg.GeneratePresharedKey()
	if err != nil {
		return "", resp, err
	}

	edgeAddr, peerAllowed := p.String(), peer.String()+"/32"
	backendAddr, backendRules, backendAllowed := fmt.Sprintf("%s/%d", peer, p.Bits()), "", "0.0.0.0/0"
	if p6.IsValid() {
		edgeAddr += ", " + p6.String()
		peerAllowed += ", " + peer6.String() + "/128"
		backendAddr += fmt.Sprintf(", %s/%d", peer6, p6.Bits())
		backendRules = fmt.Sprintf("PostUp = ip -6 rule add from %[1]s table 51820\nPreDown = ip -6 rule del from %[1]s table 51820\n", peer6)
		backendAllowed += ", ::/0"
	}

	edge = fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
ListenPort = %d

# backend %s
[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = %s
`, edgeKey.Private, edgeAddr, port, peer, backendKey.Public, psk, peerAllowed)

	backend := fmt.Sprintf(`# WireGuard tunnel to the edge. Save as /etc/wireguard/edge.conf, then run:
#   systemctl enable --now wg-quick@edge
[Interface]
PrivateKey = %[1]s
Address = %[3]s
# Only replies from the tunnel address go back through the edge, so players
# keep their real address and this server's own traffic its normal route.
Table = 51820
PostUp = ip rule add from %[2]s table 51820
PreDown = ip rule del from %[2]s table 51820
%[8]s%[7]s
[Peer]
PublicKey = %[4]s
PresharedKey = %[5]s
Endpoint = %[6]s
AllowedIPs = %[9]s
PersistentKeepalive = 25
`, backendKey.Private, peer, backendAddr, edgeKey.Public, psk, net.JoinHostPort(req.Endpoint, strconv.Itoa(int(port))), udpRules, backendRules, backendAllowed)

	resp = wgBackendResponse{PublicKey: edgeKey.Public, BackendAddress: peer.String(), BackendConfig: backend}
	if p6.IsValid() {
		resp.BackendAddress6 = peer6.String()
	}
	return edge, resp, nil
}

// handleWGBackendNew creates a tunnel interface for one backend and returns
// the config to paste on the backend, once.
func (s *Server) handleWGBackendNew(w http.ResponseWriter, r *http.Request) {
	if s.wgUnavailable(w) {
		return
	}
	var req wgBackendRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	edge, resp, err := backendTunnel(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	free := func() error {
		if err := s.tunnelNetworkFree(netip.MustParsePrefix(req.Address).Masked()); err != nil {
			return err
		}
		if req.Address6 != "" {
			return s.tunnelNetworkFree(netip.MustParsePrefix(req.Address6).Masked())
		}
		return nil
	}
	if _, ok := s.createTunnel(w, r, req.Name, edge, free); ok {
		writeJSON(w, http.StatusOK, resp)
	}
}

// tunnelNetworkFree rejects a tunnel network that overlaps an address on this
// server or another tunnel's: the kernel would route the backend elsewhere.
func (s *Server) tunnelNetworkFree(p netip.Prefix) error {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ones, _ := n.Mask.Size()
				if q := netip.PrefixFrom(ip.Unmap(), ones); q.Overlaps(p) {
					return fmt.Errorf("%s overlaps %s, already used on this server", p, q)
				}
			}
		}
	}
	names, _ := s.wg.ListConfigs()
	for _, name := range names {
		text, err := s.wg.ReadConfig(name)
		if err != nil {
			continue
		}
		for _, q := range wg.Addresses(text) {
			if q.Overlaps(p) {
				return fmt.Errorf("%s overlaps tunnel %s (%s)", p, name, q)
			}
		}
	}
	return nil
}
