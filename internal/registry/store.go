package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"
)

// NodeStore persists the node configuration to a JSON file and is the
// RegistryService the API talks to. A file, not a database: the config is small,
// benefits from being diffable, and this keeps the control plane free of a
// database dependency for something operators will also want to read and back
// up as a plain file.
type NodeStore struct {
	path    string
	histLen int
	mu      sync.RWMutex
	node    Node
	history []Snapshot
}

// Snapshot is a past configuration kept for rollback.
type Snapshot struct {
	// ID identifies the snapshot stably across concurrent edits, so a rollback
	// targets the version the operator saw, not whatever index it now holds.
	ID       string    `json:"id"`
	At       time.Time `json:"at"`
	Services int       `json:"services"`
	Node     Node      `json:"node"`
}

// maxHistory is how many past versions are kept.
const maxHistory = 10

// LoadNodeStore opens the store at path. If the file is absent, def seeds it —
// so a fresh install starts from a sane node rather than an empty one. The
// version history lives next to it in node-history.json.
func LoadNodeStore(path string, def Node) (*NodeStore, error) {
	s := &NodeStore{path: path, histLen: maxHistory}
	s.loadHistory()

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.node = def
		if err := s.save(def); err != nil {
			return nil, err
		}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("registry: reading node config: %w", err)
	}
	var n Node
	if err := json.Unmarshal(data, &n); err != nil {
		return nil, fmt.Errorf("registry: parsing node config: %w", err)
	}
	s.node = n
	return s, nil
}

func (s *NodeStore) historyPath() string {
	return filepath.Join(filepath.Dir(s.path), "node-history.json")
}

func (s *NodeStore) loadHistory() {
	data, err := os.ReadFile(s.historyPath())
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &s.history)
}

func (s *NodeStore) saveHistory() {
	data, err := json.MarshalIndent(s.history, "", "  ")
	if err != nil {
		return
	}
	tmp := s.historyPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, s.historyPath())
	}
}

// pushHistoryLocked records the current node as a snapshot before it is
// replaced, newest first, capped at histLen. Caller holds the write lock.
func (s *NodeStore) pushHistoryLocked() {
	snap := Snapshot{
		ID:       time.Now().UTC().Format("20060102T150405.000000000"),
		At:       time.Now().UTC(),
		Services: len(s.node.Services),
		Node:     s.node,
	}
	s.history = append([]Snapshot{snap}, s.history...)
	if len(s.history) > s.histLen {
		s.history = s.history[:s.histLen]
	}
	s.saveHistory()
}

// History returns the saved past versions, newest first, without the full node
// bodies — enough for a list. Use Rollback to restore one.
func (s *NodeStore) History() []Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Snapshot, len(s.history))
	for i, h := range s.history {
		out[i] = Snapshot{ID: h.ID, At: h.At, Services: h.Services} // omit Node
	}
	return out
}

// Rollback restores the snapshot with the given ID as the current config. The
// pre-rollback state is itself pushed to history first, so a rollback can be
// undone.
func (s *NodeStore) Rollback(id string) error { return s.RollbackIf(id, nil) }

// RollbackIf is Rollback with an authorisation check comparing the current
// node with the snapshot, evaluated under the store lock.
func (s *NodeStore) RollbackIf(id string, allow func(cur, target Node) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.history {
		if h.ID == id {
			target := h.Node
			target.Tunnels = s.node.Tunnels // tunnels follow the WireGuard configs, not the snapshot
			target.Web = s.node.Web         // web settings follow their secrets, not the snapshot
			if err := target.Validate(); err != nil {
				return err
			}
			if allow != nil {
				if err := allow(s.node, target); err != nil {
					return err
				}
			}
			s.pushHistoryLocked()
			if err := s.save(target); err != nil {
				return err
			}
			s.node = target
			return nil
		}
	}
	return fmt.Errorf("registry: no such version %q", id)
}

// Revisions returns the current node followed by every saved past version.
// Protective lists (never-block) use it so a range stays protected while a
// change away from it is not yet applied and confirmed.
func (s *NodeStore) Revisions() []Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Node, 0, len(s.history)+1)
	out = append(out, s.node)
	for _, h := range s.history {
		out = append(out, h.Node)
	}
	return out
}

// Node returns the current configuration.
func (s *NodeStore) Node() Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.node
}

// SetNode validates and persists a new configuration. Validation happens here
// too, not only in the API, so any writer — a future migration, a CLI — cannot
// store an invalid node.
func (s *NodeStore) SetNode(n Node) error { return s.SetNodeIf(n, nil) }

// SetNodeIf is SetNode with an authorisation check against the current node,
// evaluated under the store lock so a concurrent writer cannot slip between
// check and write.
//
// The tunnel list is kept from the current node: it mirrors the WireGuard
// configs, so a full-node write cannot undo a tunnel change.
func (s *NodeStore) SetNodeIf(n Node, allow func(cur Node) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n.Tunnels = s.node.Tunnels
	n.Web = s.node.Web
	if err := n.Validate(); err != nil {
		return err
	}
	if allow != nil {
		if err := allow(s.node); err != nil {
			return err
		}
	}
	// Record the version being replaced, so it can be rolled back to.
	s.pushHistoryLocked()
	if err := s.save(n); err != nil {
		return err
	}
	s.node = n
	return nil
}

// UpdateIf derives the next node from the current one under the store lock,
// so each caller changes only the fields it owns and concurrent edits to other
// fields are neither lost nor undone. An error from change aborts the update.
func (s *NodeStore) UpdateIf(change func(cur Node) (Node, error)) (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := change(s.node)
	if err != nil {
		return Node{}, err
	}
	if err := n.Validate(); err != nil {
		return Node{}, err
	}
	// A no-op would push a duplicate snapshot and evict real history.
	if reflect.DeepEqual(n, s.node) {
		return n, nil
	}
	s.pushHistoryLocked()
	if err := s.save(n); err != nil {
		return Node{}, err
	}
	s.node = n
	return n, nil
}

// save writes the config atomically: temp file then rename, so a crash
// mid-write cannot leave a truncated config that would fail to parse on the
// next start.
func (s *NodeStore) save(n Node) error {
	data, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
