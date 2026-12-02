package exec

import (
	"bufio"
	"encoding/json"
	"io"
)

// ElevateFunc forwards an elevation request (normally RequestElevation).
type ElevateFunc func(ElevationRequest) (ElevationResponse, error)

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

const mcpProtocolVersion = "2025-06-18"

var requestElevationTool = map[string]any{
	"name": "request_elevation",
	"description": "Ask the human operator to approve temporarily elevated cloud credentials " +
		"(full AWS role permissions and/or an elevated Kubernetes service account) for this keyhole session. " +
		"Blocks until the user answers a [y/N] prompt in their terminal. Credential files are swapped in place; " +
		"re-run your command after approval. Explain precisely why read-only access is insufficient.",
	"inputSchema": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"reason":   map[string]any{"type": "string", "description": "Why elevated access is needed (shown to the user)."},
			"duration": map[string]any{"type": "string", "description": "Go duration such as 10m (default 10m, max 1h)."},
		},
		"required": []string{"reason"},
	},
}

// ServeMCP runs a minimal stdio MCP server (newline-delimited JSON-RPC 2.0)
// exposing the request_elevation tool.
func ServeMCP(r io.Reader, w io.Writer, version string, elevate ElevateFunc) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg rpcMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(msg.ID) == 0 || string(msg.ID) == "null" {
			continue // notification (e.g. notifications/initialized)
		}
		resp := rpcResponse{JSONRPC: "2.0", ID: msg.ID}
		switch msg.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			pv := p.ProtocolVersion
			if pv == "" {
				pv = mcpProtocolVersion
			}
			resp.Result = map[string]any{
				"protocolVersion": pv,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "keyhole", "version": version},
			}
		case "ping":
			resp.Result = map[string]any{}
		case "tools/list":
			resp.Result = map[string]any{"tools": []any{requestElevationTool}}
		case "tools/call":
			var p struct {
				Name      string           `json:"name"`
				Arguments ElevationRequest `json:"arguments"`
			}
			if err := json.Unmarshal(msg.Params, &p); err != nil || p.Name != "request_elevation" {
				resp.Error = &rpcError{-32602, "unknown tool or invalid arguments"}
				break
			}
			p.Arguments.Approve = "" // approvals come from the human, never the agent's tool
			text, isErr := "", false
			if out, err := elevate(p.Arguments); err != nil {
				text, isErr = err.Error(), true
			} else {
				text, isErr = out.Message, !out.OK
			}
			resp.Result = map[string]any{
				"content": []any{map[string]any{"type": "text", "text": text}},
				"isError": isErr,
			}
		default:
			resp.Error = &rpcError{-32601, "method not found: " + msg.Method}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}
