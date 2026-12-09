package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"mihomo-gw/internal/config"
)

func TestMaskKeyAndSecretFreeContext(t *testing.T) {
	if MaskKey("") != "" {
		t.Fatalf("expected empty mask")
	}
	if MaskKey("abcd1234") != "****" {
		t.Fatalf("expected short key masked as ****, got %q", MaskKey("abcd1234"))
	}
	if got := MaskKey("sk-1234567890wxyz"); got != "sk-1****wxyz" {
		t.Fatalf("unexpected mask: %q", got)
	}

	st := config.DefaultState()
	st.Subscriptions = []config.Subscription{
		{Name: "MainSub", URL: "https://secret.example.com/sub?token=SUPER_SECRET_TOKEN", Enabled: true},
	}
	st.CustomNodes = []config.CustomNode{
		{Name: "MyVPS", YAML: "name: MyVPS\npassword: SUPER_SECRET_PASSWORD\n", Enabled: true},
	}
	summary := BuildContextSummary(st)
	if strings.Contains(summary, "SUPER_SECRET_TOKEN") || strings.Contains(summary, "SUPER_SECRET_PASSWORD") {
		t.Fatalf("context summary leaked secrets:\n%s", summary)
	}
	if !strings.Contains(summary, "MainSub") || !strings.Contains(summary, "MyVPS") {
		t.Fatalf("expected subscription and node names in context summary:\n%s", summary)
	}
}

func TestExtractScriptOutputFormats(t *testing.T) {
	code, sum := ExtractScriptOutput(`{"summary":"添加直连规则","code":"function main(config) {\n  return config;\n}"}`)
	if sum != "添加直连规则" || !strings.Contains(code, "function main") {
		t.Fatalf("failed JSON extraction: code=%q sum=%q", code, sum)
	}

	fenced := "已新增域名直连。\n```javascript\nfunction main(config) {\n  config.rules = config.rules || [];\n  return config;\n}\n```"
	code2, sum2 := ExtractScriptOutput(fenced)
	if !strings.Contains(code2, "function main") || !strings.Contains(sum2, "新增域名直连") {
		t.Fatalf("failed fenced JS extraction: code=%q sum=%q", code2, sum2)
	}
}

func TestGenerateScriptOpenAIAndAutoRepair(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-key-1234" {
			t.Fatalf("missing bearer auth header: %q", r.Header.Get("Authorization"))
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Return invalid JS to trigger automatic goja repair pass.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]any{
						"content": `{"summary":"第一版","code":"function main(config) { return undefined_var; }"}`,
					}},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{
					"content": `{"summary":"已置顶 openai.com 走 AI 组","code":"function main(config) {\n  config.rules = config.rules || [];\n  config.rules.unshift(\"DOMAIN-SUFFIX,openai.com,AI\");\n  return config;\n}"}`,
				}},
			},
		})
	}))
	defer srv.Close()

	rc := ResolvedConfig{
		Provider: "openai",
		BaseURL:  srv.URL + "/v1",
		APIKey:   "test-key-1234",
		Model:    "gpt-test",
		UseProxy: false,
	}
	res, err := GenerateScript(context.Background(), rc, 0, ScriptEditRequest{
		Prompt: "把 openai.com 置顶走 AI",
		State:  config.DefaultState(),
	})
	if err != nil {
		t.Fatalf("GenerateScript failed: %v", err)
	}
	if !res.Ok || !res.Repaired {
		t.Fatalf("expected repaired ok=true result, got %+v", res)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 LLM calls (initial + repair), got %d", calls.Load())
	}
	if !strings.Contains(res.Code, "DOMAIN-SUFFIX,openai.com,AI") {
		t.Fatalf("unexpected generated code:\n%s", res.Code)
	}
}

func TestTestConnectionAnthropicFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("unexpected anthropic path: %s", r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "ant-key-9999" || r.Header.Get("anthropic-version") == "" {
			t.Fatalf("missing anthropic headers: %+v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": "OK"},
			},
		})
	}))
	defer srv.Close()

	rc := ResolvedConfig{
		Provider: "anthropic",
		BaseURL:  srv.URL,
		APIKey:   "ant-key-9999",
		Model:    "claude-sonnet-4-5",
		UseProxy: false,
	}
	ms, reply, err := TestConnection(context.Background(), rc, 0)
	if err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	if reply != "OK" || ms < 1 {
		t.Fatalf("unexpected test result: ms=%d reply=%q", ms, reply)
	}
}
