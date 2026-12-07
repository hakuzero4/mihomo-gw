package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mihomo-gw/internal/config"
	"mihomo-gw/internal/core"
	"mihomo-gw/internal/tproxy"
	"mihomo-gw/internal/updater"
)

func newTestHandler(t *testing.T, token string) (*Handler, *config.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := config.NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	st := store.GetState()
	st.Subscriptions = []config.Subscription{
		{
			ID:          "sub-1",
			Name:        "TestSub",
			URL:         "https://example-sub.invalid/subscribe?token=super_secret_token",
			Enabled:     true,
			Interval:    86400,
			HealthCheck: true,
		},
	}
	st.AdvancedParams.MixedAuthUser = "proxyuser"
	st.AdvancedParams.MixedAuthPass = "proxypass_secret"
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	compiled := config.CompileYAML(&st)
	if !compiled.Ok {
		t.Fatalf("CompileYAML failed: %s", compiled.Error)
	}
	if err := store.WriteConfigYAML(compiled.YAML); err != nil {
		t.Fatalf("WriteConfigYAML failed: %v", err)
	}

	coreMgr, err := core.NewManager(dir, "/nonexistent-mihomo")
	if err != nil {
		t.Fatalf("core.NewManager failed: %v", err)
	}
	tpMgr := tproxy.NewManager(false, 7896)
	updMgr := updater.NewManager(dir, 7890, coreMgr)

	h := New(store, coreMgr, tpMgr, updMgr, PortsInfo{
		PanelPort:     17777,
		ZashboardPort: 19090,
		MixedPort:     17890,
		DNSPort:       15353,
	}, token)
	return h, store
}

func doRPC(t *testing.T, h http.Handler, payload any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestMCPLifecycleAndAuth(t *testing.T) {
	h, _ := newTestHandler(t, "secret-123")

	// Unauthorized without token
	rrUnauth := doRPC(t, h, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}, nil)
	if rrUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrUnauth.Code)
	}

	authHdr := map[string]string{"Authorization": "Bearer secret-123"}

	// GET /mcp returns 405
	reqGet := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqGet.Header.Set("Authorization", "Bearer secret-123")
	rrGet := httptest.NewRecorder()
	h.ServeHTTP(rrGet, reqGet)
	if rrGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /mcp, got %d", rrGet.Code)
	}

	// initialize
	rrInit := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	}, authHdr)
	if rrInit.Code != http.StatusOK {
		t.Fatalf("expected 200 on initialize, got %d", rrInit.Code)
	}
	if rrInit.Header().Get("Mcp-Session-Id") == "" {
		t.Fatal("expected non-empty Mcp-Session-Id header")
	}

	// notification
	rrNotif := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}, authHdr)
	if rrNotif.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on notification, got %d", rrNotif.Code)
	}

	// tools/list returns 12 tools
	rrTools := doRPC(t, h, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, authHdr)
	var toolsResp struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rrTools.Body.Bytes(), &toolsResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(toolsResp.Result.Tools) != 12 {
		t.Fatalf("expected 12 tools, got %d", len(toolsResp.Result.Tools))
	}
}

func TestMCPRedactionAndTools(t *testing.T) {
	h, _ := newTestHandler(t, "")

	// gw_status redacts subscription URL
	rrStatus := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "gw_status",
			"arguments": map[string]any{},
		},
	}, nil)
	if strings.Contains(rrStatus.Body.String(), "super_secret_token") {
		t.Fatal("subscription URL leaked in gw_status!")
	}
	if !strings.Contains(rrStatus.Body.String(), "TestSub") {
		t.Fatal("expected subscription name TestSub in gw_status")
	}

	// resources/read mihomo-gw://config/redacted masks proxy-providers URL
	rrRes := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "resources/read",
		"params":  map[string]any{"uri": "mihomo-gw://config/redacted"},
	}, nil)
	bodyStr := rrRes.Body.String()
	if strings.Contains(bodyStr, "super_secret_token") || strings.Contains(bodyStr, "example-sub.invalid") {
		t.Fatalf("subscription URL leaked in redacted config resource: %s", bodyStr)
	}
	if strings.Contains(bodyStr, "proxypass_secret") {
		t.Fatalf("proxy auth credential leaked in redacted config resource: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "REDACTED_SUBSCRIPTION_URL") || !strings.Contains(bodyStr, "REDACTED_PROXY_AUTH") {
		t.Fatal("expected REDACTED_SUBSCRIPTION_URL and REDACTED_PROXY_AUTH placeholders in config resource")
	}

	// gw_hosts_manage upsert (apply=false)
	rrHost := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "gw_hosts_manage",
			"arguments": map[string]any{
				"action": "upsert",
				"domain": "mcp-test.lan",
				"ip":     "10.1.1.88",
				"note":   "unit test",
				"apply":  false,
			},
		},
	}, nil)
	if !strings.Contains(rrHost.Body.String(), "mcp-test.lan") {
		t.Fatalf("expected mcp-test.lan in hosts result: %s", rrHost.Body.String())
	}

	// gw_script_manage dryrun
	rrScript := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      13,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "gw_script_manage",
			"arguments": map[string]any{"action": "dryrun"},
		},
	}, nil)
	if !strings.Contains(rrScript.Body.String(), `"isError":false`) {
		t.Fatalf("expected script dryrun ok, got: %s", rrScript.Body.String())
	}
}

func TestMCPCustomNodeRedaction(t *testing.T) {
	h, store := newTestHandler(t, "")
	st := store.GetState()
	st.CustomNodes = []config.CustomNode{
		{
			ID:      "cn-1",
			Name:    "GCP-US-Hy2",
			Type:    "hysteria2",
			Server:  "hy2.example.invalid",
			Port:    443,
			YAML:    "name: GCP-US-Hy2\ntype: hysteria2\nserver: hy2.example.invalid\nport: 443\npassword: my_super_hy2_password\nobfs: salamander\nobfs-password: my_obfs_secret",
			Enabled: true,
		},
	}
	if err := store.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	compiled := config.CompileYAML(&st)
	if !compiled.Ok {
		t.Fatalf("CompileYAML failed: %s", compiled.Error)
	}
	if err := store.WriteConfigYAML(compiled.YAML); err != nil {
		t.Fatalf("WriteConfigYAML failed: %v", err)
	}

	rrStatus := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      20,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "gw_status",
			"arguments": map[string]any{},
		},
	}, nil)
	if !strings.Contains(rrStatus.Body.String(), `\"customNodesCount\": 1`) {
		t.Fatalf("expected customNodesCount: 1 in gw_status, got: %s", rrStatus.Body.String())
	}

	rrRes := doRPC(t, h, map[string]any{
		"jsonrpc": "2.0",
		"id":      21,
		"method":  "resources/read",
		"params":  map[string]any{"uri": "mihomo-gw://config/redacted"},
	}, nil)
	bodyStr := rrRes.Body.String()
	if strings.Contains(bodyStr, "my_super_hy2_password") || strings.Contains(bodyStr, "my_obfs_secret") {
		t.Fatalf("custom node secrets leaked in redacted config resource: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "REDACTED_PROXY_SECRET") {
		t.Fatalf("expected REDACTED_PROXY_SECRET placeholder in redacted config resource: %s", bodyStr)
	}
}
