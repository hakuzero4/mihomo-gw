package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type ParsedNode struct {
	Name   string         `json:"name"`
	Type   string         `json:"type"`
	Server string         `json:"server"`
	Port   int            `json:"port"`
	YAML   string         `json:"yaml"`
	Raw    map[string]any `json:"-"`
}

var proxyYAMLKeyOrder = []string{
	"name",
	"type",
	"server",
	"port",
	"ports",
	"password",
	"uuid",
	"alterId",
	"cipher",
	"username",
	"sni",
	"servername",
	"udp",
	"tls",
	"network",
	"flow",
	"client-fingerprint",
	"skip-cert-verify",
	"alpn",
	"obfs",
	"obfs-password",
	"fingerprint",
	"up",
	"down",
	"congestion-controller",
	"udp-relay-mode",
	"disable-sni",
	"reality-opts",
	"ws-opts",
	"grpc-opts",
}

var supportedURISchemes = []string{
	"hysteria2://",
	"hy2://",
	"vless://",
	"trojan://",
	"ss://",
	"vmess://",
	"tuic://",
	"socks5://",
	"socks://",
	"http://",
	"https://",
}

func isSupportedURILine(line string) bool {
	low := strings.ToLower(strings.TrimSpace(line))
	for _, prefix := range supportedURISchemes {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func normalizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

func marshalOrderedProxyYAML(m map[string]any) (string, error) {
	mapping := &yaml.Node{Kind: yaml.MappingNode}
	used := make(map[string]bool, len(m))

	appendKV := func(k string, v any) error {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Value: k}
		valNode := &yaml.Node{}
		if err := valNode.Encode(v); err != nil {
			return err
		}
		mapping.Content = append(mapping.Content, keyNode, valNode)
		return nil
	}

	for _, k := range proxyYAMLKeyOrder {
		if v, ok := m[k]; ok {
			used[k] = true
			if err := appendKV(k, v); err != nil {
				return "", err
			}
		}
	}

	var rest []string
	for k := range m {
		if !used[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		if err := appendKV(k, m[k]); err != nil {
			return "", err
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(mapping); err != nil {
		return "", err
	}
	_ = enc.Close()
	return strings.TrimSpace(buf.String()), nil
}

func extractInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(n))
		return p, err == nil
	default:
		return 0, false
	}
}

func buildParsedNodeFromMap(raw map[string]any) (ParsedNode, error) {
	m, ok := normalizeYAMLValue(raw).(map[string]any)
	if !ok {
		return ParsedNode{}, fmt.Errorf("节点配置必须是 YAML 对象")
	}

	name, _ := m["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return ParsedNode{}, fmt.Errorf("节点缺少必填字段 name")
	}
	m["name"] = name

	ptype, _ := m["type"].(string)
	ptype = strings.TrimSpace(ptype)
	if ptype == "" {
		return ParsedNode{}, fmt.Errorf("节点 %q 缺少必填字段 type", name)
	}
	m["type"] = ptype

	server, _ := m["server"].(string)
	server = strings.TrimSpace(server)
	if server == "" {
		return ParsedNode{}, fmt.Errorf("节点 %q 缺少必填字段 server", name)
	}
	m["server"] = server

	port, hasPort := extractInt(m["port"])
	if strings.EqualFold(ptype, "wireguard") {
		if _, hasPeers := m["peers"]; hasPeers && !hasPort {
			port = 0
		} else if !hasPort || port < 1 || port > 65535 {
			return ParsedNode{}, fmt.Errorf("节点 %q 端口 port 无效", name)
		} else {
			m["port"] = port
		}
	} else {
		if !hasPort || port < 1 || port > 65535 {
			return ParsedNode{}, fmt.Errorf("节点 %q 端口 port 必须在 1-65535 之间", name)
		}
		m["port"] = port
	}

	cleanYAML, err := marshalOrderedProxyYAML(m)
	if err != nil {
		return ParsedNode{}, fmt.Errorf("序列化节点 %q YAML 失败: %w", name, err)
	}

	return ParsedNode{
		Name:   name,
		Type:   ptype,
		Server: server,
		Port:   port,
		YAML:   cleanYAML,
		Raw:    m,
	}, nil
}

// ParseCustomNodeYAML validates a single Mihomo proxy YAML snippet (either mapping or 1-item list) and returns normalized ParsedNode.
func ParseCustomNodeYAML(yamlText string) (ParsedNode, error) {
	trimmed := strings.TrimSpace(yamlText)
	if trimmed == "" {
		return ParsedNode{}, fmt.Errorf("节点 YAML 不能为空")
	}

	var decoded any
	if err := yaml.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return ParsedNode{}, fmt.Errorf("YAML 语法解析失败: %w", err)
	}

	decoded = normalizeYAMLValue(decoded)
	switch v := decoded.(type) {
	case map[string]any:
		return buildParsedNodeFromMap(v)
	case []any:
		if len(v) != 1 {
			return ParsedNode{}, fmt.Errorf("单节点编辑器仅支持 1 个节点，当前包含 %d 项", len(v))
		}
		itemMap, ok := v[0].(map[string]any)
		if !ok {
			return ParsedNode{}, fmt.Errorf("YAML 列表项必须是节点对象")
		}
		return buildParsedNodeFromMap(itemMap)
	default:
		return ParsedNode{}, fmt.Errorf("节点 YAML 必须是对象或单元素列表")
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 payload")
}

func parsePortOrDefault(portStr string, def int) (int, error) {
	portStr = strings.TrimSpace(portStr)
	if portStr == "" {
		return def, nil
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("端口 %q 无效", portStr)
	}
	return p, nil
}

func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func splitCommaNonEmpty(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func extractUserPassword(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	user := u.User.Username()
	if pass, ok := u.User.Password(); ok {
		return user + ":" + pass
	}
	return user
}

func applyTransportOpts(m map[string]any, q url.Values, netType string) {
	netType = strings.ToLower(strings.TrimSpace(netType))
	if netType == "" || netType == "tcp" {
		return
	}
	m["network"] = netType
	switch netType {
	case "ws", "httpupgrade":
		wsOpts := map[string]any{}
		if path := q.Get("path"); path != "" {
			wsOpts["path"] = path
		}
		if host := q.Get("host"); host != "" {
			wsOpts["headers"] = map[string]any{"Host": host}
		}
		if len(wsOpts) > 0 {
			m["ws-opts"] = wsOpts
		}
	case "grpc":
		if svc := q.Get("serviceName"); svc != "" {
			m["grpc-opts"] = map[string]any{"grpc-service-name": svc}
		}
	}
}

// ParseProxyURI converts a proxy share URI (hysteria2/hy2/vless/trojan/ss/vmess/tuic/socks5/http) into a Mihomo ParsedNode.
func ParseProxyURI(rawURI string) (ParsedNode, error) {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return ParsedNode{}, fmt.Errorf("节点链接不能为空")
	}

	low := strings.ToLower(rawURI)
	switch {
	case strings.HasPrefix(low, "vmess://"):
		return parseVMessURI(rawURI)
	case strings.HasPrefix(low, "ss://"):
		return parseSSURI(rawURI)
	}

	u, err := url.Parse(rawURI)
	if err != nil {
		return ParsedNode{}, fmt.Errorf("链接解析失败: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	name := strings.TrimSpace(u.Fragment)
	q := u.Query()

	switch scheme {
	case "hysteria2", "hy2":
		server := strings.TrimSpace(u.Hostname())
		if server == "" {
			return ParsedNode{}, fmt.Errorf("Hysteria2 链接缺少服务器地址")
		}
		port, err := parsePortOrDefault(u.Port(), 443)
		if err != nil {
			return ParsedNode{}, err
		}
		password := extractUserPassword(u)
		if password == "" {
			return ParsedNode{}, fmt.Errorf("Hysteria2 链接缺少认证密码")
		}
		if name == "" {
			name = "hy2-" + server
		}
		m := map[string]any{
			"name":     name,
			"type":     "hysteria2",
			"server":   server,
			"port":     port,
			"password": password,
		}
		if mport := strings.TrimSpace(q.Get("mport")); mport != "" {
			m["ports"] = strings.ReplaceAll(mport, ":", "-")
		}
		if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
			m["sni"] = sni
		}
		if isTruthyParam(q.Get("insecure")) || isTruthyParam(q.Get("allowInsecure")) {
			m["skip-cert-verify"] = true
		}
		if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" && !strings.EqualFold(obfs, "none") {
			m["obfs"] = obfs
			if obfsPass := q.Get("obfs-password"); obfsPass != "" {
				m["obfs-password"] = obfsPass
			}
		}
		if fp := strings.TrimSpace(q.Get("pinSHA256")); fp != "" {
			m["fingerprint"] = fp
		}
		if alpn := splitCommaNonEmpty(q.Get("alpn")); len(alpn) > 0 {
			m["alpn"] = alpn
		}
		if up := strings.TrimSpace(q.Get("up")); up != "" {
			m["up"] = up
		} else if up := strings.TrimSpace(q.Get("upmbps")); up != "" {
			m["up"] = up
		}
		if down := strings.TrimSpace(q.Get("down")); down != "" {
			m["down"] = down
		} else if down := strings.TrimSpace(q.Get("downmbps")); down != "" {
			m["down"] = down
		}
		return buildParsedNodeFromMap(m)

	case "vless":
		server := strings.TrimSpace(u.Hostname())
		if server == "" {
			return ParsedNode{}, fmt.Errorf("VLESS 链接缺少服务器地址")
		}
		port, err := parsePortOrDefault(u.Port(), 443)
		if err != nil {
			return ParsedNode{}, err
		}
		uuid := ""
		if u.User != nil {
			uuid = strings.TrimSpace(u.User.Username())
		}
		if uuid == "" {
			return ParsedNode{}, fmt.Errorf("VLESS 链接缺少 UUID")
		}
		if name == "" {
			name = "vless-" + server
		}
		m := map[string]any{
			"name":   name,
			"type":   "vless",
			"server": server,
			"port":   port,
			"uuid":   uuid,
			"udp":    true,
		}
		if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
			m["flow"] = flow
		}
		sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
		if sec == "tls" || sec == "reality" {
			m["tls"] = true
		}
		if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
			m["servername"] = sni
		}
		if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
			m["client-fingerprint"] = fp
		}
		if isTruthyParam(q.Get("allowInsecure")) || isTruthyParam(q.Get("insecure")) {
			m["skip-cert-verify"] = true
		}
		if alpn := splitCommaNonEmpty(q.Get("alpn")); len(alpn) > 0 {
			m["alpn"] = alpn
		}
		if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" || sec == "reality" {
			ro := map[string]any{}
			if pbk != "" {
				ro["public-key"] = pbk
			}
			if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
				ro["short-id"] = sid
			}
			if len(ro) > 0 {
				m["reality-opts"] = ro
			}
		}
		applyTransportOpts(m, q, q.Get("type"))
		return buildParsedNodeFromMap(m)

	case "trojan":
		server := strings.TrimSpace(u.Hostname())
		if server == "" {
			return ParsedNode{}, fmt.Errorf("Trojan 链接缺少服务器地址")
		}
		port, err := parsePortOrDefault(u.Port(), 443)
		if err != nil {
			return ParsedNode{}, err
		}
		password := extractUserPassword(u)
		if password == "" {
			return ParsedNode{}, fmt.Errorf("Trojan 链接缺少密码")
		}
		if name == "" {
			name = "trojan-" + server
		}
		m := map[string]any{
			"name":     name,
			"type":     "trojan",
			"server":   server,
			"port":     port,
			"password": password,
			"udp":      true,
		}
		if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
			m["sni"] = sni
		} else if peer := strings.TrimSpace(q.Get("peer")); peer != "" {
			m["sni"] = peer
		}
		if isTruthyParam(q.Get("allowInsecure")) || isTruthyParam(q.Get("insecure")) {
			m["skip-cert-verify"] = true
		}
		if fp := strings.TrimSpace(q.Get("fp")); fp != "" {
			m["client-fingerprint"] = fp
		}
		if alpn := splitCommaNonEmpty(q.Get("alpn")); len(alpn) > 0 {
			m["alpn"] = alpn
		}
		applyTransportOpts(m, q, q.Get("type"))
		return buildParsedNodeFromMap(m)

	case "tuic":
		server := strings.TrimSpace(u.Hostname())
		if server == "" {
			return ParsedNode{}, fmt.Errorf("TUIC 链接缺少服务器地址")
		}
		port, err := parsePortOrDefault(u.Port(), 443)
		if err != nil {
			return ParsedNode{}, err
		}
		if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
			return ParsedNode{}, fmt.Errorf("TUIC 链接缺少 UUID")
		}
		uuid := strings.TrimSpace(u.User.Username())
		pass, _ := u.User.Password()
		if name == "" {
			name = "tuic-" + server
		}
		m := map[string]any{
			"name":     name,
			"type":     "tuic",
			"server":   server,
			"port":     port,
			"uuid":     uuid,
			"password": pass,
		}
		if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
			m["sni"] = sni
		}
		if cc := strings.TrimSpace(q.Get("congestion_control")); cc != "" {
			m["congestion-controller"] = cc
		}
		if urm := strings.TrimSpace(q.Get("udp_relay_mode")); urm != "" {
			m["udp-relay-mode"] = urm
		}
		if alpn := splitCommaNonEmpty(q.Get("alpn")); len(alpn) > 0 {
			m["alpn"] = alpn
		}
		if isTruthyParam(q.Get("disable_sni")) {
			m["disable-sni"] = true
		}
		if isTruthyParam(q.Get("allow_insecure")) || isTruthyParam(q.Get("insecure")) {
			m["skip-cert-verify"] = true
		}
		return buildParsedNodeFromMap(m)

	case "socks5", "socks", "http", "https":
		server := strings.TrimSpace(u.Hostname())
		if server == "" {
			return ParsedNode{}, fmt.Errorf("%s 链接缺少服务器地址", strings.ToUpper(scheme))
		}
		defPort := 1080
		ptype := "socks5"
		if scheme == "http" {
			defPort = 80
			ptype = "http"
		} else if scheme == "https" {
			defPort = 443
			ptype = "http"
		}
		port, err := parsePortOrDefault(u.Port(), defPort)
		if err != nil {
			return ParsedNode{}, err
		}
		if name == "" {
			name = ptype + "-" + server
		}
		m := map[string]any{
			"name":   name,
			"type":   ptype,
			"server": server,
			"port":   port,
		}
		if ptype == "socks5" {
			m["udp"] = true
		}
		if scheme == "https" {
			m["tls"] = true
		}
		if u.User != nil {
			if user := u.User.Username(); user != "" {
				m["username"] = user
			}
			if pass, ok := u.User.Password(); ok && pass != "" {
				m["password"] = pass
			}
		}
		if isTruthyParam(q.Get("insecure")) || isTruthyParam(q.Get("allowInsecure")) {
			m["skip-cert-verify"] = true
		}
		return buildParsedNodeFromMap(m)

	default:
		return ParsedNode{}, fmt.Errorf("暂不支持的节点协议链接: %s", scheme)
	}
}

func parseSSURI(rawURI string) (ParsedNode, error) {
	rest := rawURI[len("ss://"):]
	name := ""
	if hashIdx := strings.Index(rest, "#"); hashIdx >= 0 {
		frag := rest[hashIdx+1:]
		if decoded, err := url.QueryUnescape(frag); err == nil {
			name = strings.TrimSpace(decoded)
		} else {
			name = strings.TrimSpace(frag)
		}
		rest = rest[:hashIdx]
	}
	if qIdx := strings.Index(rest, "?"); qIdx >= 0 {
		rest = rest[:qIdx]
	}
	rest = strings.TrimSuffix(strings.TrimSpace(rest), "/")

	var methodPass, hostPort string
	if atIdx := strings.LastIndex(rest, "@"); atIdx >= 0 {
		userInfo := rest[:atIdx]
		hostPort = rest[atIdx+1:]
		if !strings.Contains(userInfo, ":") {
			b, err := decodeBase64Flexible(userInfo)
			if err != nil {
				return ParsedNode{}, fmt.Errorf("Shadowsocks 用户信息解码失败")
			}
			methodPass = string(b)
		} else {
			if unesc, err := url.PathUnescape(userInfo); err == nil {
				methodPass = unesc
			} else {
				methodPass = userInfo
			}
		}
	} else {
		b, err := decodeBase64Flexible(rest)
		if err != nil {
			return ParsedNode{}, fmt.Errorf("Shadowsocks 链接解码失败")
		}
		decoded := string(b)
		atIdx := strings.LastIndex(decoded, "@")
		if atIdx < 0 {
			return ParsedNode{}, fmt.Errorf("Shadowsocks 链接格式无效")
		}
		methodPass = decoded[:atIdx]
		hostPort = decoded[atIdx+1:]
	}

	colonIdx := strings.Index(methodPass, ":")
	if colonIdx <= 0 {
		return ParsedNode{}, fmt.Errorf("Shadowsocks 缺少加密方式或密码")
	}
	cipher := strings.TrimSpace(methodPass[:colonIdx])
	password := methodPass[colonIdx+1:]

	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return ParsedNode{}, fmt.Errorf("Shadowsocks 地址端口无效: %w", err)
	}
	port, err := parsePortOrDefault(portStr, 0)
	if err != nil {
		return ParsedNode{}, err
	}
	if name == "" {
		name = "ss-" + host
	}
	m := map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   cipher,
		"password": password,
		"udp":      true,
	}
	return buildParsedNodeFromMap(m)
}

func parseVMessURI(rawURI string) (ParsedNode, error) {
	payload := strings.TrimSpace(rawURI[len("vmess://"):])
	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return ParsedNode{}, fmt.Errorf("VMess Base64 解码失败")
	}
	var obj map[string]any
	if err := json.Unmarshal(decoded, &obj); err != nil {
		return ParsedNode{}, fmt.Errorf("VMess JSON 解析失败: %w", err)
	}

	strField := func(k string) string {
		if v, ok := obj[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprintf("%v", v))
		}
		return ""
	}

	server := strField("add")
	if server == "" {
		return ParsedNode{}, fmt.Errorf("VMess 缺少服务器地址 (add)")
	}
	port, hasPort := extractInt(obj["port"])
	if !hasPort || port < 1 || port > 65535 {
		return ParsedNode{}, fmt.Errorf("VMess 端口无效")
	}
	uuid := strField("id")
	if uuid == "" {
		return ParsedNode{}, fmt.Errorf("VMess 缺少 UUID (id)")
	}
	alterId, _ := extractInt(obj["aid"])
	cipher := strField("scy")
	if cipher == "" {
		cipher = strField("cipher")
	}
	if cipher == "" {
		cipher = "auto"
	}
	name := strField("ps")
	if name == "" {
		name = "vmess-" + server
	}

	m := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": alterId,
		"cipher":  cipher,
		"udp":     true,
	}
	if strings.EqualFold(strField("tls"), "tls") {
		m["tls"] = true
	}
	if sni := strField("sni"); sni != "" {
		m["servername"] = sni
	}
	if fp := strField("fp"); fp != "" {
		m["client-fingerprint"] = fp
	}
	if alpn := splitCommaNonEmpty(strField("alpn")); len(alpn) > 0 {
		m["alpn"] = alpn
	}

	netType := strings.ToLower(strField("net"))
	if netType != "" && netType != "tcp" {
		m["network"] = netType
		switch netType {
		case "ws", "httpupgrade":
			wsOpts := map[string]any{}
			if path := strField("path"); path != "" {
				wsOpts["path"] = path
			}
			if host := strField("host"); host != "" {
				wsOpts["headers"] = map[string]any{"Host": host}
			}
			if len(wsOpts) > 0 {
				m["ws-opts"] = wsOpts
			}
		case "grpc":
			if path := strField("path"); path != "" {
				m["grpc-opts"] = map[string]any{"grpc-service-name": path}
			}
		}
	}
	return buildParsedNodeFromMap(m)
}

func deduplicateParsedNodes(nodes []ParsedNode) ([]ParsedNode, error) {
	seen := make(map[string]int, len(nodes))
	out := make([]ParsedNode, 0, len(nodes))
	for _, n := range nodes {
		baseName := n.Name
		cnt := seen[baseName]
		if cnt > 0 {
			newName := fmt.Sprintf("%s-%d", baseName, cnt+1)
			for seen[newName] > 0 {
				cnt++
				newName = fmt.Sprintf("%s-%d", baseName, cnt+1)
			}
			seen[baseName] = cnt + 1
			seen[newName] = 1
			n.Raw["name"] = newName
			updated, err := buildParsedNodeFromMap(n.Raw)
			if err != nil {
				return nil, err
			}
			n = updated
		} else {
			seen[baseName] = 1
		}
		out = append(out, n)
	}
	return out, nil
}

// ParseProxyInput accepts one or more share URIs, a Base64 subscription blob of URIs, or Clash/Mihomo YAML (single node, list, or proxies: document).
func ParseProxyInput(input string) ([]ParsedNode, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, fmt.Errorf("输入内容不能为空")
	}

	rawLines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	var candidateLines []string
	allURIs := true
	for _, line := range rawLines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if !isSupportedURILine(t) {
			allURIs = false
		}
		candidateLines = append(candidateLines, t)
	}

	if allURIs && len(candidateLines) > 0 {
		var nodes []ParsedNode
		for _, line := range candidateLines {
			n, err := ParseProxyURI(line)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, n)
		}
		return deduplicateParsedNodes(nodes)
	}

	// Check Base64 subscription body (single token without whitespace or colon)
	if !strings.ContainsAny(trimmed, " \t\r\n:") {
		if b, err := decodeBase64Flexible(trimmed); err == nil {
			decLines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
			var uriLines []string
			for _, l := range decLines {
				t := strings.TrimSpace(l)
				if t != "" && !strings.HasPrefix(t, "#") {
					uriLines = append(uriLines, t)
				}
			}
			if len(uriLines) > 0 && isSupportedURILine(uriLines[0]) {
				var nodes []ParsedNode
				for _, l := range uriLines {
					n, err := ParseProxyURI(l)
					if err != nil {
						return nil, err
					}
					nodes = append(nodes, n)
				}
				return deduplicateParsedNodes(nodes)
			}
		}
	}

	var decoded any
	if err := yaml.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return nil, fmt.Errorf("无法识别为节点链接或合法 YAML: %w", err)
	}
	decoded = normalizeYAMLValue(decoded)

	switch v := decoded.(type) {
	case map[string]any:
		if rawProxies, hasProxies := v["proxies"]; hasProxies {
			list, ok := rawProxies.([]any)
			if !ok || len(list) == 0 {
				return nil, fmt.Errorf("YAML 中的 proxies 列表为空或格式有误")
			}
			var nodes []ParsedNode
			for idx, item := range list {
				itemMap, ok := item.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("proxies[%d] 不是合法节点对象", idx)
				}
				n, err := buildParsedNodeFromMap(itemMap)
				if err != nil {
					return nil, err
				}
				nodes = append(nodes, n)
			}
			return deduplicateParsedNodes(nodes)
		}
		n, err := buildParsedNodeFromMap(v)
		if err != nil {
			return nil, err
		}
		return []ParsedNode{n}, nil

	case []any:
		if len(v) == 0 {
			return nil, fmt.Errorf("YAML 节点列表不能为空")
		}
		var nodes []ParsedNode
		for idx, item := range v {
			itemMap, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("节点列表第 %d 项不是合法节点对象", idx+1)
			}
			n, err := buildParsedNodeFromMap(itemMap)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, n)
		}
		return deduplicateParsedNodes(nodes)

	default:
		return nil, fmt.Errorf("输入既不是支持的节点链接，也不是合法的 Mihomo 节点 YAML")
	}
}
