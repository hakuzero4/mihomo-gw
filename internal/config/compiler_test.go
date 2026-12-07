package config

import (
	"strings"
	"testing"
)

func TestCompileDefaultState(t *testing.T) {
	st := DefaultState()
	res := CompileYAML(st)
	if !res.Ok {
		t.Fatalf("expected compile ok, got error: %s", res.Error)
	}
	for _, want := range []string{
		"enhanced-mode: redir-host",
		"store-fake-ip: false",
		"https://223.5.5.5/dns-query",
		"https://8.8.8.8/dns-query#Proxies",
		"panel.lan: 10.1.1.80",
		"DOMAIN-SUFFIX,ghproxy.net,Direct",
		"MATCH,Proxies",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("compiled YAML missing %q\nYAML:\n%s", want, res.YAML)
		}
	}
	if len(res.RunResult.Logs) == 0 {
		t.Fatalf("expected console logs from default override script")
	}
}

func TestOverrideScriptValidation(t *testing.T) {
	st := DefaultState()
	st.ScriptCode = `function main(config) { return "invalid"; }`
	res := CompileYAML(st)
	if res.Ok {
		t.Fatalf("expected error when main returns string")
	}
	if !strings.Contains(res.Error, "config 对象") {
		t.Fatalf("unexpected error: %s", res.Error)
	}

	st.ScriptCode = `const x = 1;`
	res = CompileYAML(st)
	if res.Ok || !strings.Contains(res.Error, "main") {
		t.Fatalf("expected missing main error, got ok=%v err=%s", res.Ok, res.Error)
	}
}

func TestMixedProxyCompileOptions(t *testing.T) {
	st := DefaultState()
	st.AdvancedParams.MixedEnabled = false
	st.AdvancedParams.AllowLan = false
	st.AdvancedParams.MixedAuthUser = "alice"
	st.AdvancedParams.MixedAuthPass = "s3cret"
	res := CompileYAML(st)
	if !res.Ok {
		t.Fatalf("compile failed: %s", res.Error)
	}
	for _, want := range []string{
		"mixed-port: 0",
		"allow-lan: false",
		"bind-address: 127.0.0.1",
		"alice:s3cret",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("expected %q in compiled YAML:\n%s", want, res.YAML)
		}
	}
}

func TestRoutingMarkCompileOption(t *testing.T) {
	defer SetDefaultRoutingMark(0)
	SetDefaultRoutingMark(0)
	st := DefaultState()
	res0 := CompileYAML(st)
	if !res0.Ok {
		t.Fatalf("compile failed: %s", res0.Error)
	}
	if strings.Contains(res0.YAML, "routing-mark:") {
		t.Fatalf("did not expect routing-mark when default is 0:\n%s", res0.YAML)
	}

	SetDefaultRoutingMark(255)
	res255 := CompileYAML(st)
	if !res255.Ok {
		t.Fatalf("compile failed: %s", res255.Error)
	}
	if !strings.Contains(res255.YAML, "routing-mark: 255") {
		t.Fatalf("expected routing-mark: 255 in compiled YAML:\n%s", res255.YAML)
	}
}

func TestCompileWithCustomNodesAndSubscriptions(t *testing.T) {
	st := DefaultState()
	st.Subscriptions = []Subscription{
		{
			ID:       "sub-1",
			Name:     "Sub-Main",
			URL:      "https://sub.example.com/test",
			Interval: 86400,
			Enabled:  true,
		},
	}
	parsed, err := ParseProxyURI("hysteria2://vyY6virxv7VEmm97Bt57qdl4@hy2happy.003005.xyz:443/?mport=20000-50000&sni=hy2happy.003005.xyz#GCP-US-Hy2")
	if err != nil {
		t.Fatalf("ParseProxyURI failed: %v", err)
	}
	st.CustomNodes = []CustomNode{
		{
			ID:      "cn-1",
			Name:    parsed.Name,
			Type:    parsed.Type,
			Server:  parsed.Server,
			Port:    parsed.Port,
			YAML:    parsed.YAML,
			Enabled: true,
		},
	}
	for i := range st.RuleModules {
		if st.RuleModules[i].ID == "ai" {
			st.RuleModules[i].Target = "自建节点"
			break
		}
	}

	res := CompileYAML(st)
	if !res.Ok {
		t.Fatalf("CompileYAML failed: %s", res.Error)
	}
	for _, want := range []string{
		"proxy-providers:",
		"Sub-Main:",
		"proxies:",
		"name: GCP-US-Hy2",
		"type: hysteria2",
		"ports: 20000-50000",
		"name: 自建节点",
		"use:\n      - Sub-Main",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("expected %q in compiled YAML:\n%s", want, res.YAML)
		}
	}
	if res.RunResult.AfterStats.Proxies != 1 {
		t.Fatalf("expected AfterStats.Proxies == 1, got %d", res.RunResult.AfterStats.Proxies)
	}
}

func TestCompileCustomNodeGroupStrategies(t *testing.T) {
	st := DefaultState()
	st.CustomNodeGroup = CustomNodeGroup{
		Name:      "我的自建",
		Type:      "url-test",
		URL:       "https://www.gstatic.com/generate_204",
		Interval:  180,
		Tolerance: 30,
	}
	st.CustomNodes = []CustomNode{
		{
			ID:      "cn-1",
			Name:    "NodeA",
			YAML:    "name: NodeA\ntype: socks5\nserver: 1.1.1.1\nport: 1080",
			Enabled: true,
		},
	}
	res := CompileYAML(st)
	if !res.Ok {
		t.Fatalf("CompileYAML failed: %s", res.Error)
	}
	for _, want := range []string{
		"name: 我的自建",
		"type: url-test",
		"interval: 180",
		"tolerance: 30",
		"- NodeA",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Fatalf("expected %q in compiled YAML:\n%s", want, res.YAML)
		}
	}
}

func TestCompileCustomNodeValidationErrors(t *testing.T) {
	// Duplicate names
	st := DefaultState()
	st.CustomNodes = []CustomNode{
		{ID: "1", Name: "Dup", YAML: "name: Dup\ntype: socks5\nserver: 1.1.1.1\nport: 1080", Enabled: true},
		{ID: "2", Name: "Dup", YAML: "name: Dup\ntype: socks5\nserver: 2.2.2.2\nport: 1080", Enabled: true},
	}
	if res := CompileYAML(st); res.Ok || !strings.Contains(res.Error, "重名") {
		t.Fatalf("expected duplicate name error, got ok=%v err=%s", res.Ok, res.Error)
	}

	// Colliding with reserved group Proxies
	st2 := DefaultState()
	st2.CustomNodes = []CustomNode{
		{ID: "1", Name: "Proxies", YAML: "name: Proxies\ntype: socks5\nserver: 1.1.1.1\nport: 1080", Enabled: true},
	}
	if res := CompileYAML(st2); res.Ok || !strings.Contains(res.Error, "冲突") {
		t.Fatalf("expected collision error, got ok=%v err=%s", res.Ok, res.Error)
	}

	// Invalid YAML
	st3 := DefaultState()
	st3.CustomNodes = []CustomNode{
		{ID: "1", Name: "Bad", YAML: "name: Bad\ntype: hysteria2", Enabled: true},
	}
	if res := CompileYAML(st3); res.Ok || !strings.Contains(res.Error, "配置无效") {
		t.Fatalf("expected invalid YAML error, got ok=%v err=%s", res.Ok, res.Error)
	}
}

func TestCompileDisabledCustomNodesReferencedByRule(t *testing.T) {
	st := DefaultState()
	st.CustomNodes = []CustomNode{
		{ID: "1", Name: "DisabledHy2", YAML: "name: DisabledHy2\ntype: socks5\nserver: 1.1.1.1\nport: 1080", Enabled: false},
	}
	st.FinalPolicy = "自建节点"
	res := CompileYAML(st)
	if !res.Ok {
		t.Fatalf("expected compile ok when custom group referenced with disabled nodes, got: %s", res.Error)
	}
	if strings.Contains(res.YAML, "DisabledHy2") {
		t.Fatalf("disabled node should not appear in compiled YAML:\n%s", res.YAML)
	}
	if !strings.Contains(res.YAML, "name: 自建节点") || !strings.Contains(res.YAML, "proxies:\n      - DIRECT") {
		t.Fatalf("expected custom node group to fall back to DIRECT:\n%s", res.YAML)
	}
}
