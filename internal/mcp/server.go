package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"strings"
)

// protocolVersion is the MCP revision this server speaks. Kept modest and
// explicit rather than tracking the latest, since the surface used here —
// initialize, tools/list, tools/call — is stable across revisions.
const protocolVersion = "2024-11-05"

// Server is a minimal MCP server over a stdio transport: newline-delimited
// JSON-RPC 2.0 in and out. It deliberately avoids an external MCP dependency —
// the protocol surface an agent needs from us is small, and the tools are just
// REST calls.
type Server struct {
	client  *Client
	name    string
	version string
	tools   []tool
}

// NewServer builds the MCP server over an authenticated client.
func NewServer(client *Client, version string) *Server {
	s := &Server{client: client, name: "edge-protection", version: version}
	s.tools = s.buildTools()
	return s
}

// Serve runs the stdio loop until in reaches EOF. Each line is one JSON-RPC
// message; responses go to out, and all diagnostics to logw so they never
// corrupt the protocol stream.
func (s *Server) Serve(in io.Reader, out io.Writer, logw io.Writer) error {
	logger := log.New(logw, "edge-mcp ", log.LstdFlags)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	enc := json.NewEncoder(out)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			logger.Printf("bad message: %v", err)
			continue
		}
		resp, isNotification := s.handle(&req, logger)
		if isNotification {
			continue // notifications get no reply
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(req *rpcRequest, logger *log.Logger) (*rpcResponse, bool) {
	// A request without an id is a notification: act on it, answer nothing.
	isNotification := len(req.ID) == 0

	switch req.Method {
	case "initialize":
		return s.reply(req, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.name, "version": s.version},
		}), isNotification
	case "notifications/initialized":
		return nil, true
	case "ping":
		return s.reply(req, map[string]any{}), isNotification
	case "tools/list":
		return s.reply(req, map[string]any{"tools": s.toolSpecs()}), isNotification
	case "tools/call":
		return s.callTool(req, logger), isNotification
	default:
		if isNotification {
			return nil, true
		}
		return s.fail(req, -32601, "method not found: "+req.Method), false
	}
}

// callTool dispatches tools/call to the named tool and wraps the result in the
// MCP content shape. A tool error is reported as an error result (isError:true)
// rather than a protocol error, so the agent sees the message and can react.
func (s *Server) callTool(req *rpcRequest, logger *log.Logger) *rpcResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return s.fail(req, -32602, "invalid params: "+err.Error())
	}
	for _, t := range s.tools {
		if t.name == params.Name {
			raw, err := t.run(params.Arguments)
			if err != nil {
				logger.Printf("tool %s: %v", params.Name, err)
				return s.reply(req, toolError(err.Error()))
			}
			return s.reply(req, toolText(raw))
		}
	}
	return s.reply(req, toolError("unknown tool: "+params.Name))
}

func (s *Server) reply(req *rpcRequest, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func (s *Server) fail(req *rpcRequest, code int, msg string) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: code, Message: msg}}
}

// --- tools -----------------------------------------------------------------

type tool struct {
	name        string
	description string
	schema      map[string]any
	run         func(args json.RawMessage) (json.RawMessage, error)
}

func (s *Server) toolSpecs() []map[string]any {
	out := make([]map[string]any, 0, len(s.tools))
	for _, t := range s.tools {
		out = append(out, map[string]any{
			"name":        t.name,
			"description": t.description,
			"inputSchema": t.schema,
		})
	}
	return out
}

var noArgs = map[string]any{"type": "object", "properties": map[string]any{}}

func idArg(required ...string) map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":   map[string]any{"type": "string", "description": "proposal ID"},
			"note": map[string]any{"type": "string", "description": "optional reason, recorded in the audit log"},
		},
		"required": required,
	}
}

func (s *Server) buildTools() []tool {
	return []tool{
		{
			name:        "get_traffic_analysis",
			description: "Current traffic picture: packet rates, baseline, top-talkers and the analyzer's findings (suspected floods, high-drop sources) for the most recent window.",
			schema:      noArgs,
			run: func(json.RawMessage) (json.RawMessage, error) {
				return s.client.Get("/api/analysis")
			},
		},
		{
			name:        "list_proposals",
			description: "List all rule proposals with their state (pending, applied, rejected, rolled_back, expired), the target prefix, the evidence that argued for it, and who decided.",
			schema:      noArgs,
			run: func(json.RawMessage) (json.RawMessage, error) {
				return s.client.Get("/api/proposals")
			},
		},
		{
			name:        "get_blocklist",
			description: "The prefixes currently blocked in the kernel filter, with their expiry and reason.",
			schema:      noArgs,
			run: func(json.RawMessage) (json.RawMessage, error) {
				return s.client.Get("/api/xdp/blocklist")
			},
		},
		{
			name:        "get_filter_status",
			description: "Status of the XDP filter: attach mode, mode (dry-run or enforce), and per-verdict counters.",
			schema:      noArgs,
			run: func(json.RawMessage) (json.RawMessage, error) {
				return s.client.Get("/api/xdp/status")
			},
		},
		{
			name:        "approve_proposal",
			description: "Approve a pending proposal, applying its block to the kernel filter. Requires an editor account. Irreversible except via rollback_proposal.",
			schema:      idArg("id"),
			run: func(args json.RawMessage) (json.RawMessage, error) {
				id, _, err := parseIDNote(args)
				if err != nil {
					return nil, err
				}
				return s.client.Post("/api/proposals/"+url.PathEscape(id)+"/approve", nil)
			},
		},
		{
			name:        "reject_proposal",
			description: "Reject a pending proposal so it will not act. An optional note is recorded. Requires an editor account.",
			schema:      idArg("id"),
			run: func(args json.RawMessage) (json.RawMessage, error) {
				id, note, err := parseIDNote(args)
				if err != nil {
					return nil, err
				}
				var body any
				if note != "" {
					body = map[string]string{"note": note}
				}
				return s.client.Post("/api/proposals/"+url.PathEscape(id)+"/reject", body)
			},
		},
		{
			name:        "rollback_proposal",
			description: "Reverse an applied proposal, removing its block from the filter. Requires an editor account.",
			schema:      idArg("id"),
			run: func(args json.RawMessage) (json.RawMessage, error) {
				id, _, err := parseIDNote(args)
				if err != nil {
					return nil, err
				}
				return s.client.Post("/api/proposals/"+url.PathEscape(id)+"/rollback", nil)
			},
		},
	}
}

func parseIDNote(args json.RawMessage) (id, note string, err error) {
	var a struct {
		ID   string `json:"id"`
		Note string `json:"note"`
	}
	if len(args) > 0 {
		if err = json.Unmarshal(args, &a); err != nil {
			return "", "", fmt.Errorf("invalid arguments: %w", err)
		}
	}
	if a.ID == "" {
		return "", "", fmt.Errorf("id is required")
	}
	return a.ID, a.Note, nil
}

// --- JSON-RPC wire types ---------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// toolText wraps raw JSON as an MCP text content result.
func toolText(raw json.RawMessage) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(raw)}},
	}
}

func toolError(msg string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": msg}},
		"isError": true,
	}
}
