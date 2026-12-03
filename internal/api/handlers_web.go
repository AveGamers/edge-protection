package api

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sort"

	"github.com/AveGamers/edge-protection/internal/apply"
	"github.com/AveGamers/edge-protection/internal/registry"
)

// WebService applies the dashboard domain and certificate settings to Caddy.
type WebService interface {
	ApplyWeb(node registry.Node) (apply.Result, error)
}

// webView is the web settings as the UI sees them: secrets only as "set".
type webView struct {
	registry.Web
	EABMACKeySet bool                           `json:"eabMacKeySet"`
	DNSValues    map[string]map[string]string   `json:"dnsValues"`
	DNSSecretSet map[string]map[string]bool     `json:"dnsSecretSet"`
	Providers    map[string][]registry.DNSField `json:"providers"`
	CAs          []string                       `json:"cas"`
}

func (s *Server) webView(w registry.Web, sec registry.WebSecrets) webView {
	v := webView{Web: w, EABMACKeySet: sec.EABMACKey != "", DNSValues: map[string]map[string]string{},
		DNSSecretSet: map[string]map[string]bool{}, Providers: registry.DNSProviders}
	for _, d := range w.DNS {
		v.DNSValues[d.Name], v.DNSSecretSet[d.Name] = map[string]string{}, map[string]bool{}
		for _, f := range registry.DNSProviders[d.Provider] {
			val := sec.DNS[d.Name][f.Key]
			if f.Secret {
				v.DNSSecretSet[d.Name][f.Key] = val != ""
			} else {
				v.DNSValues[d.Name][f.Key] = val
			}
		}
	}
	for k := range registry.ACMECAs {
		v.CAs = append(v.CAs, k)
	}
	sort.Strings(v.CAs)
	return v
}

func (s *Server) handleWebGet(w http.ResponseWriter, _ *http.Request) {
	if s.registry == nil {
		writeError(w, http.StatusServiceUnavailable, "registry is not available")
		return
	}
	sec, err := registry.LoadWebSecrets(s.webSecrets)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reading web secrets failed")
		return
	}
	writeJSON(w, http.StatusOK, s.webView(s.registry.Node().Web, sec))
}

// webUpdate is a PUT /api/web body. A nil secret keeps the stored value, an
// empty one clears it. Certificates are managed through their own endpoints.
type webUpdate struct {
	// Settings carries domain, TLS, ACME and the DNS provider list.
	Settings  registry.Web                  `json:"settings"`
	EABMACKey *string                       `json:"eabMacKey"`
	DNS       map[string]map[string]*string `json:"dnsValues"`
}

func (s *Server) handleWebUpdate(w http.ResponseWriter, r *http.Request) {
	var req webUpdate
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid web settings")
		return
	}
	s.commitWeb(w, r, "web-update", func(web *registry.Web, sec *registry.WebSecrets) error {
		certs := web.Certificates
		*web = req.Settings
		web.Certificates = certs
		if req.EABMACKey != nil {
			sec.EABMACKey = *req.EABMACKey
		}
		next := map[string]map[string]string{}
		for _, d := range web.DNS {
			vals := map[string]string{}
			for k, v := range sec.DNS[d.Name] {
				vals[k] = v
			}
			for k, v := range req.DNS[d.Name] {
				if v != nil {
					vals[k] = *v
				}
			}
			next[d.Name] = vals
		}
		sec.DNS = next // drops the values of removed providers
		return nil
	})
}

type certUpload struct {
	Name  string `json:"name"`
	Chain string `json:"chain"`
	Key   string `json:"key"`
}

func (s *Server) handleWebCertUpload(w http.ResponseWriter, r *http.Request) {
	var req certUpload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid certificate upload")
		return
	}
	c, err := registry.ParseCertificate(req.Name, req.Chain, req.Key)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.commitWeb(w, r, "web-certificate", func(web *registry.Web, sec *registry.WebSecrets) error {
		replaced := false
		for i := range web.Certificates {
			if web.Certificates[i].Name == c.Name {
				web.Certificates[i], replaced = c, true
			}
		}
		if !replaced {
			web.Certificates = append(web.Certificates, c)
		}
		if sec.Keys == nil {
			sec.Keys = map[string]string{}
		}
		sec.Keys[c.Name] = req.Key
		return nil
	})
}

func (s *Server) handleWebCertDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.commitWeb(w, r, "web-certificate-delete", func(web *registry.Web, sec *registry.WebSecrets) error {
		kept := web.Certificates[:0:0]
		for _, c := range web.Certificates {
			if c.Name != name {
				kept = append(kept, c)
			}
		}
		if len(kept) == len(web.Certificates) {
			return errors.New("no such certificate")
		}
		web.Certificates = kept
		delete(sec.Keys, name)
		return nil
	})
}

// commitWeb changes the web settings and secrets, applies them to Caddy and
// puts both back when Caddy refuses, so a bad setting never sticks.
func (s *Server) commitWeb(w http.ResponseWriter, r *http.Request, action string, change func(*registry.Web, *registry.WebSecrets) error) {
	if s.registry == nil || s.web == nil {
		writeError(w, http.StatusServiceUnavailable, "web settings are not available")
		return
	}
	s.webMu.Lock()
	defer s.webMu.Unlock()
	sess, _, _ := sessionFrom(r)

	oldSec, err := registry.LoadWebSecrets(s.webSecrets)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reading web secrets failed")
		return
	}
	sec, _ := registry.LoadWebSecrets(s.webSecrets) // a separate copy to change
	var oldWeb registry.Web
	saved, err := s.registry.UpdateIf(func(cur registry.Node) (registry.Node, error) {
		if err := s.adminCheck(r)(); err != nil {
			return cur, err
		}
		oldWeb = cur.Web
		web := cur.Web
		// Fresh slices: change must not write through to the current node.
		web.DNS, web.Certificates = slices.Clone(web.DNS), slices.Clone(web.Certificates)
		if err := change(&web, &sec); err != nil {
			return cur, err
		}
		cur.Web = web
		return cur, nil
	})
	if s.writeUpdateError(w, err) {
		return
	}
	restore := func() {
		_ = oldSec.Save(s.webSecrets)
		_, _ = s.registry.UpdateIf(func(cur registry.Node) (registry.Node, error) {
			cur.Web = oldWeb
			return cur, nil
		})
	}
	if err := sec.Save(s.webSecrets); err != nil {
		restore()
		writeError(w, http.StatusInternalServerError, "saving web secrets failed")
		return
	}
	if _, err := s.web.ApplyWeb(saved); err != nil {
		restore()
		s.recordAudit(r, sess.Username, action, "failed", err.Error())
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, sess.Username, action, "ok", saved.Web.Domain)
	writeJSON(w, http.StatusOK, s.webView(saved.Web, sec))
}

// handleCaddyAsk permits on-demand internal certificates for IP addresses only,
// so the catch-all dashboard site cannot be made to mint one per hostname.
func handleCaddyAsk(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.URL.Query().Get("domain"))
	if err != nil || a.Zone() != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusOK)
}
