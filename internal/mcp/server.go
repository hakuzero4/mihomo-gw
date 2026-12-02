package mcp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"mihomo-gw/internal/config"
	"mihomo-gw/internal/core"
	"mihomo-gw/internal/tproxy"
	"mihomo-gw/internal/updater"
)

const (
	protocolLatest = "2025-03-26"
	protocolCompat = "2024-11-05"
)

type PortsInfo struct {
	PanelPort     int `json:"panelPort"`
	ZashboardPort int `json:"zashboardPort"`
	MixedPort     int `json:"mixedPort"`
	DNSPort       int `json:"dnsPort"`
}

type Handler struct {
	store      *config.Store
	coreMgr    *core.Manager
	tproxyMgr  *tproxy.Manager
	updaterMgr *updater.Manager
	ports      PortsInfo
	token      string

	writeMu sync.Mutex
}

func New(store *config.Store, coreMgr *core.Manager, tproxyMgr *tproxy.Manager, updaterMgr *updater.Manager, ports PortsInfo, token string) *Handler {
	return &Handler{
		store:      store,
		coreMgr:    coreMgr,
		tproxyMgr:  tproxyMgr,
		updaterMgr: updaterMgr,
		ports:      ports,
		token:      strings.TrimSpace(token),
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "mgw-" + hex.EncodeToString(b)
}

func writeRPC(w http.ResponseWriter, status int, id json.RawMessage, result any, rpcErr *rpcError) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
		Error:   rpcErr,
	})
}

func (h *Handler) authorized(r *http.Request) bool {
	if h.token == "" {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(auth[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(h.token)) == 1
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if !h.authorized(r) {
		writeRPC(w, http.StatusUnauthorized, json.RawMessage("null"), nil, &rpcError{
			Code:    -32001,
			Message: "unauthorized: invalid or missing Bearer token",
		})
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Pure Streamable HTTP without standalone GET SSE stream
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		http.Error(w, "Method Not Allowed: use POST /mcp for JSON-RPC over Streamable HTTP", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		h.handlePost(w, r)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
}

func (h *Handler) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		writeRPC(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{Code: -32700, Message: "read body failed"})
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{Code: -32700, Message: "parse error: " + err.Error()})
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeRPC(w, http.StatusBadRequest, req.ID, nil, &rpcError{Code: -32600, Message: "invalid jsonrpc version"})
		return
	}

	// JSON-RPC notifications have no id or start with "notifications/"
	isNotification := len(req.ID) == 0 || string(req.ID) == "null" || strings.HasPrefix(req.Method, "notifications/")
	if isNotification && req.Method != "initialize" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		ver := protocolLatest
		if params.ProtocolVersion == protocolCompat {
			ver = protocolCompat
		}
		sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if sid == "" {
			sid = newSessionID()
		}
		w.Header().Set("Mcp-Session-Id", sid)
		w.Header().Set("MCP-Protocol-Version", ver)
		writeRPC(w, http.StatusOK, req.ID, map[string]any{
			"protocolVersion": ver,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "mihomo-gw",
				"version": "1.0.0",
			},
			"instructions": fmt.Sprintf(
				"mihomo-gw 旁路由运维与排障 MCP 服务（订阅链接严格脱敏）。已启用 redir-host + sniffer 零 Fake-IP 架构，写配置操作会自动校验 mihomo -t 并生成回滚快照。面板端口=%d，代理端口=%d，DNS端口=%d。",
				h.ports.PanelPort, h.ports.MixedPort, h.ports.DNSPort,
			),
		}, nil)

	case "ping":
		writeRPC(w, http.StatusOK, req.ID, map[string]any{}, nil)

	case "tools/list":
		writeRPC(w, http.StatusOK, req.ID, map[string]any{
			"tools": toolDefinitions(),
		}, nil)

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
			return
		}
		res, callErr := h.callTool(params.Name, params.Arguments)
		if callErr != nil {
			writeRPC(w, http.StatusOK, req.ID, toolErrorResult(callErr.Error()), nil)
			return
		}
		writeRPC(w, http.StatusOK, req.ID, toolJSONResult(res), nil)

	case "resources/list":
		writeRPC(w, http.StatusOK, req.ID, map[string]any{
			"resources": resourceDefinitions(),
		}, nil)

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: -32602, Message: "uri is required"})
			return
		}
		contents, readErr := h.readResource(params.URI)
		if readErr != nil {
			writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{Code: -32002, Message: readErr.Error()})
			return
		}
		writeRPC(w, http.StatusOK, req.ID, map[string]any{"contents": contents}, nil)

	default:
		writeRPC(w, http.StatusOK, req.ID, nil, &rpcError{
			Code:    -32601,
			Message: fmt.Sprintf("method not found: %s", req.Method),
		})
	}
}

func toolJSONResult(v any) map[string]any {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		b = []byte(fmt.Sprintf("%v", v))
	}
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": string(b)},
		},
		"isError": false,
	}
}

func toolErrorResult(msg string) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": msg},
		},
		"isError": true,
	}
}
