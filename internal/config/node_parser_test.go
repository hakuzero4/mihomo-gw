package config

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseProxyURI_Hysteria2(t *testing.T) {
	uri := "hysteria2://vyY6virxv7VEmm97Bt57qdl4@hy2happy.003005.xyz:443/?mport=20000-50000&sni=hy2happy.003005.xyz#GCP-US-Hy2"
	n, err := ParseProxyURI(uri)
	if err != nil {
		t.Fatalf("ParseProxyURI failed: %v", err)
	}
	if n.Name != "GCP-US-Hy2" || n.Type != "hysteria2" || n.Server != "hy2happy.003005.xyz" || n.Port != 443 {
		t.Fatalf("unexpected metadata: %+v", n)
	}
	if n.Raw["password"] != "vyY6virxv7VEmm97Bt57qdl4" {
		t.Fatalf("unexpected password: %v", n.Raw["password"])
	}
	if n.Raw["ports"] != "20000-50000" {
		t.Fatalf("expected ports=20000-50000, got %v", n.Raw["ports"])
	}
	if n.Raw["sni"] != "hy2happy.003005.xyz" {
		t.Fatalf("expected sni=hy2happy.003005.xyz, got %v", n.Raw["sni"])
	}
	for _, want := range []string{"name: GCP-US-Hy2", "type: hysteria2", "ports: 20000-50000"} {
		if !strings.Contains(n.YAML, want) {
			t.Fatalf("YAML missing %q:\n%s", want, n.YAML)
		}
	}

	hy2 := "hy2://user:pass@1.2.3.4:8443/?obfs=salamander&obfs-password=obfssec&insecure=1&mport=20000:50000#MyHy2"
	n2, err := ParseProxyURI(hy2)
	if err != nil {
		t.Fatalf("hy2:// parse failed: %v", err)
	}
	if n2.Raw["password"] != "user:pass" || n2.Raw["ports"] != "20000-50000" || n2.Raw["obfs"] != "salamander" || n2.Raw["obfs-password"] != "obfssec" || n2.Raw["skip-cert-verify"] != true {
		t.Fatalf("unexpected hy2 parsed fields: %+v", n2.Raw)
	}
}

func TestParseProxyURI_AllSchemes(t *testing.T) {
	// VLESS Reality
	vlessReality := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=PubKey123&sid=abcd&type=tcp#VLESS-Reality"
	n1, err := ParseProxyURI(vlessReality)
	if err != nil {
		t.Fatalf("vless reality failed: %v", err)
	}
	if n1.Type != "vless" || n1.Raw["flow"] != "xtls-rprx-vision" || n1.Raw["servername"] != "www.cloudflare.com" || n1.Raw["client-fingerprint"] != "chrome" {
		t.Fatalf("unexpected vless reality raw: %+v", n1.Raw)
	}
	ro, _ := n1.Raw["reality-opts"].(map[string]any)
	if ro["public-key"] != "PubKey123" || ro["short-id"] != "abcd" {
		t.Fatalf("unexpected reality-opts: %+v", ro)
	}

	// VLESS WS
	vlessWS := "vless://11111111-2222-3333-4444-555555555555@ws.example.com:443?security=tls&type=ws&path=/ws&host=cdn.example.com&sni=cdn.example.com#VLESS-WS"
	n1b, err := ParseProxyURI(vlessWS)
	if err != nil {
		t.Fatalf("vless ws failed: %v", err)
	}
	if n1b.Raw["network"] != "ws" || n1b.Raw["tls"] != true {
		t.Fatalf("unexpected vless ws raw: %+v", n1b.Raw)
	}

	// Trojan
	trojan := "trojan://secretpass@trojan.example.com:443?sni=trojan.example.com&allowInsecure=1&type=grpc&serviceName=mygrpc#MyTrojan"
	n2, err := ParseProxyURI(trojan)
	if err != nil {
		t.Fatalf("trojan failed: %v", err)
	}
	if n2.Type != "trojan" || n2.Raw["password"] != "secretpass" || n2.Raw["skip-cert-verify"] != true || n2.Raw["network"] != "grpc" {
		t.Fatalf("unexpected trojan raw: %+v", n2.Raw)
	}

	// SS SIP002
	cred := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:sspass"))
	ssSip := "ss://" + cred + "@ss.example.com:8388#SS-SIP002"
	n3, err := ParseProxyURI(ssSip)
	if err != nil {
		t.Fatalf("ss sip002 failed: %v", err)
	}
	if n3.Type != "ss" || n3.Raw["cipher"] != "aes-256-gcm" || n3.Raw["password"] != "sspass" || n3.Port != 8388 {
		t.Fatalf("unexpected ss sip002 raw: %+v", n3.Raw)
	}

	// SS Legacy
	legacyPayload := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:legacypass@legacy.example.com:9000"))
	n3b, err := ParseProxyURI("ss://" + legacyPayload + "#SS-Legacy")
	if err != nil {
		t.Fatalf("ss legacy failed: %v", err)
	}
	if n3b.Server != "legacy.example.com" || n3b.Port != 9000 || n3b.Raw["cipher"] != "chacha20-ietf-poly1305" {
		t.Fatalf("unexpected ss legacy raw: %+v", n3b.Raw)
	}

	// VMess
	vmObj, _ := json.Marshal(map[string]any{
		"v": "2", "ps": "MyVMess", "add": "vm.example.com", "port": "443",
		"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "aid": "0", "scy": "auto",
		"net": "ws", "host": "vm.example.com", "path": "/ray", "tls": "tls", "sni": "vm.example.com",
	})
	vmURI := "vmess://" + base64.StdEncoding.EncodeToString(vmObj)
	n4, err := ParseProxyURI(vmURI)
	if err != nil {
		t.Fatalf("vmess failed: %v", err)
	}
	if n4.Name != "MyVMess" || n4.Type != "vmess" || n4.Port != 443 || n4.Raw["tls"] != true || n4.Raw["network"] != "ws" {
		t.Fatalf("unexpected vmess raw: %+v", n4.Raw)
	}

	// TUIC
	tuicURI := "tuic://uuid-123:tuicpass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#MyTUIC"
	n5, err := ParseProxyURI(tuicURI)
	if err != nil {
		t.Fatalf("tuic failed: %v", err)
	}
	if n5.Type != "tuic" || n5.Raw["congestion-controller"] != "bbr" || n5.Raw["udp-relay-mode"] != "native" {
		t.Fatalf("unexpected tuic raw: %+v", n5.Raw)
	}

	// SOCKS5
	n6, err := ParseProxyURI("socks5://u1:p1@127.0.0.1:1080#LocalSocks")
	if err != nil {
		t.Fatalf("socks5 failed: %v", err)
	}
	if n6.Type != "socks5" || n6.Raw["username"] != "u1" || n6.Raw["password"] != "p1" || n6.Port != 1080 {
		t.Fatalf("unexpected socks5 raw: %+v", n6.Raw)
	}
}

func TestParseProxyInput_BatchAndYAML(t *testing.T) {
	batch := `
# comment line
hysteria2://pass1@a.example.com:443/?sni=a.example.com#SameName
hysteria2://pass2@b.example.com:443/?sni=b.example.com#SameName
`
	nodes, err := ParseProxyInput(batch)
	if err != nil {
		t.Fatalf("batch URI parse failed: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "SameName" || nodes[1].Name != "SameName-2" {
		t.Fatalf("expected deduplicated names, got: %+v", nodes)
	}

	singleYAML := `
name: Custom-WG
type: hysteria2
server: 1.2.3.4
port: 443
password: abc
`
	nSingle, err := ParseProxyInput(singleYAML)
	if err != nil || len(nSingle) != 1 || nSingle[0].Name != "Custom-WG" {
		t.Fatalf("single YAML parse failed: %v, %+v", err, nSingle)
	}

	listYAML := `
- name: N1
  type: socks5
  server: 10.0.0.1
  port: 1080
- name: N2
  type: http
  server: 10.0.0.2
  port: 8080
`
	nList, err := ParseProxyInput(listYAML)
	if err != nil || len(nList) != 2 {
		t.Fatalf("list YAML parse failed: %v", err)
	}

	proxiesDoc := `
proxies:
  - name: DocNode
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: xyz
`
	nDoc, err := ParseProxyInput(proxiesDoc)
	if err != nil || len(nDoc) != 1 || nDoc[0].Name != "DocNode" {
		t.Fatalf("proxies doc parse failed: %v", err)
	}
}

func TestParseCustomNodeYAML_Errors(t *testing.T) {
	cases := []string{
		"",
		"type: hysteria2\nserver: 1.2.3.4\nport: 443", // missing name
		"name: A\nserver: 1.2.3.4\nport: 443",          // missing type
		"name: A\ntype: ss\nport: 443",                 // missing server
		"name: A\ntype: ss\nserver: 1.2.3.4\nport: 0",  // invalid port
		"name: A\ntype: [\ninvalid",                    // syntax error
	}
	for _, tc := range cases {
		if _, err := ParseCustomNodeYAML(tc); err == nil {
			t.Fatalf("expected error for invalid YAML: %q", tc)
		}
	}
}
