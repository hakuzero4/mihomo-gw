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
