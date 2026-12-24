// Package mcpserver serves the six fleet reads over newline-delimited JSON-RPC.
package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/strictjson"
)

const maxLine = 1 << 20

// Serve writes only protocol responses to out. The caller reports transport
// errors on stderr. One input line is one request or notification.
func Serve(ctx context.Context, client *apiclient.Client, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(nil, maxLine+2) // Allow CRLF after a full-size message.
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false) // Keep the frame visible. Its JSON payload escapes its own tags.
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(scanner.Bytes()) > maxLine {
			return errors.New("MCP input line exceeds 1 MiB")
		}
		if response := handle(ctx, client, scanner.Bytes()); response != nil {
			if err := enc.Encode(response); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

type request struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcError(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

func handle(ctx context.Context, c *apiclient.Client, line []byte) map[string]any {
	if !strictjson.Valid(line) {
		if !json.Valid(line) {
			return rpcError(nil, -32700, "Parse error")
		}
		return rpcError(nil, -32600, "Invalid Request")
	}
	var r request
	if json.Unmarshal(line, &r) != nil || r.Version != "2.0" || r.Method == "" {
		return rpcError(nil, -32600, "Invalid Request")
	}
	// Includes notifications/initialized. Never run tools for notifications.
	if r.ID == nil {
		return nil
	}
	if !validID(r.ID) {
		return rpcError(nil, -32600, "Invalid Request")
	}
	var result any
	switch r.Method {
	case "initialize":
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(r.Params) > 0 && json.Unmarshal(r.Params, &init) != nil {
			return rpcError(r.ID, -32602, "Invalid params")
		}
		switch init.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
		default:
			init.ProtocolVersion = "2025-11-25"
		}
		result = map[string]any{
			"protocolVersion": init.ProtocolVersion,
			"serverInfo":      map[string]string{"name": "lattice", "version": "1.0"},
			"capabilities":    map[string]any{"tools": struct{}{}},
		}
	case "ping":
		result = struct{}{}
	case "tools/list":
		result = map[string]any{"tools": tools()}
	case "tools/call":
		result = call(ctx, c, r.Params)
	default:
		return rpcError(r.ID, -32601, "Method not found")
	}
	return map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": result}
}

func validID(raw json.RawMessage) bool {
	var id any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&id) != nil {
		return false
	}
	switch v := id.(type) {
	case string:
		return apiclient.SanitizeText(v) == v
	case json.Number, nil:
		return true
	}
	return false
}
