package registry

import (
	"time"

	"gopkg.in/yaml.v3"
)

// GateFile is gate's configuration document, shaped to match what gate's Lite
// mode expects. It is rendered from the node and written to /etc/gate/config.yml.
//
// The structure mirrors gate's own config keys exactly; the field tags are the
// contract with an external program, so they must not be "tidied".
type GateFile struct {
	Config GateConfigDoc `yaml:"config"`
}

// GateConfigDoc is the "config" block of gate's document.
type GateConfigDoc struct {
	Bind string   `yaml:"bind"`
	Lite GateLite `yaml:"lite"`

	ConnectionTimeout string `yaml:"connectionTimeout"`
	ReadTimeout       string `yaml:"readTimeout"`

	// ProxyProtocol here is gate's INBOUND setting: whether gate expects a
	// PROXY header on connections it receives. True because the sentry always
	// sends one.
	ProxyProtocol bool `yaml:"proxyProtocol"`
}

// GateLite is gate's lite-mode block.
type GateLite struct {
	Enabled bool        `yaml:"enabled"`
	Routes  []GateRoute `yaml:"routes"`
}

// GateRoute is one host-to-backend route in gate.
type GateRoute struct {
	Host          []string `yaml:"host"`
	Backend       []string `yaml:"backend"`
	ProxyProtocol bool     `yaml:"proxyProtocol"`
	CachePingTTL  string   `yaml:"cachePingTTL,omitempty"`
}

// Marshal renders the gate configuration as YAML.
func (g GateFile) Marshal() ([]byte, error) {
	return yaml.Marshal(g)
}

// Rendering defaults, matching the live edge so a generated config reproduces
// the known-good behaviour before any customisation.
const (
	defaultHandshake   = 5 * time.Second
	defaultBackend     = 5 * time.Second
	defaultSession     = 12 * time.Hour
	defaultStatusTTL   = 10 * time.Second
	defaultStatusStale = 2 * time.Minute
	defaultBlockFor    = time.Hour
)
