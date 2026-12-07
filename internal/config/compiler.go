package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dop251/goja"
	"gopkg.in/yaml.v3"
)

var defaultRoutingMark atomic.Int64

// SetDefaultRoutingMark configures the mihomo routing-mark injected during YAML compilation
// (used when ENABLE_TPROXY=true so host output TProxy bypasses mihomo's own outbound traffic).
func SetDefaultRoutingMark(mark int) {
	defaultRoutingMark.Store(int64(mark))
}

func DefaultRoutingMark() int {
	return int(defaultRoutingMark.Load())
}

type ScriptLog struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

type ScriptStats struct {
	Subs    int `json:"subs"`
	Proxies int `json:"proxies"`
	Groups  int `json:"groups"`
	Rules   int `json:"rules"`
	Hosts   int `json:"hosts"`
}

type ScriptRunResult struct {
	Ok          bool           `json:"ok"`
	Config      map[string]any `json:"-"`
	Logs        []ScriptLog    `json:"logs"`
	Error       string         `json:"error,omitempty"`
	DurationMs  float64        `json:"durationMs"`
	BeforeStats ScriptStats    `json:"beforeStats"`
	AfterStats  ScriptStats    `json:"afterStats"`
}

type CompileResult struct {
	Ok        bool            `json:"ok"`
	YAML      string          `json:"yaml"`
	Error     string          `json:"error,omitempty"`
	RunResult ScriptRunResult `json:"runResult"`
}

func splitComma(s string, fallback []string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func BuildConfigMap(st *PanelState) map[string]any {
	cfg, err := BuildConfigMapWithErr(st)
	if err != nil {
		// Fallback without custom nodes if legacy caller ignores errors
		cp := *st
		cp.CustomNodes = nil
		cfgFallback, _ := BuildConfigMapWithErr(&cp)
		return cfgFallback
	}
	return cfg
}

func BuildConfigMapWithErr(st *PanelState) (map[string]any, error) {
	p := st.AdvancedParams
	if p.MixedPort == 0 {
		p.MixedPort = 7890
	}
	if p.TproxyPort == 0 {
		p.TproxyPort = 7896
	}
	if p.DNSPort == 0 {
		p.DNSPort = 53
	}
	if p.ExternalController == "" {
		p.ExternalController = "0.0.0.0:9090"
	}
	if p.LogLevel == "" {
		p.LogLevel = "info"
	}

	var enabledSubs []Subscription
	var subNames []string
	for _, sub := range st.Subscriptions {
		if sub.Enabled && strings.TrimSpace(sub.URL) != "" {
			enabledSubs = append(enabledSubs, sub)
			subNames = append(subNames, sub.Name)
		}
	}

	var activeRegions []RegionGroup
	var regionNames []string
	for _, r := range st.RegionGroups {
		if r.Enabled {
			activeRegions = append(activeRegions, r)
			regionNames = append(regionNames, r.ID)
		}
	}

	var enabledModules []RuleModule
	for _, m := range st.RuleModules {
		if m.Enabled {
			enabledModules = append(enabledModules, m)
		}
	}

	customGroupName := strings.TrimSpace(st.CustomNodeGroup.Name)
	if customGroupName == "" {
		customGroupName = "自建节点"
	}

	reservedGroupNames := map[string]bool{
		"Proxies": true,
		"Direct":  true,
		"DIRECT":  true,
		"REJECT":  true,
	}
	for _, rn := range regionNames {
		reservedGroupNames[rn] = true
	}
	for _, m := range enabledModules {
		if m.GroupName != "Direct" && m.GroupName != "REJECT" && strings.TrimSpace(m.GroupName) != "" {
			reservedGroupNames[m.GroupName] = true
		}
	}

	var customProxies []map[string]any
	var customProxyNames []string
	seenCustomNodeNames := map[string]bool{}
	for _, n := range st.CustomNodes {
		if !n.Enabled {
			continue
		}
		parsed, err := ParseCustomNodeYAML(n.YAML)
		if err != nil {
			label := strings.TrimSpace(n.Name)
			if label == "" {
				label = n.ID
			}
			return nil, fmt.Errorf("自定义节点 %q 配置无效: %w", label, err)
		}
		nodeName := parsed.Name
		if trimmedName := strings.TrimSpace(n.Name); trimmedName != "" {
			nodeName = trimmedName
			parsed.Raw["name"] = nodeName
		}
		if seenCustomNodeNames[nodeName] {
			return nil, fmt.Errorf("存在重名自定义节点 %q", nodeName)
		}
		if reservedGroupNames[nodeName] || nodeName == customGroupName {
			return nil, fmt.Errorf("自定义节点名称 %q 与内置或策略组名称冲突", nodeName)
		}
		seenCustomNodeNames[nodeName] = true
		customProxies = append(customProxies, parsed.Raw)
		customProxyNames = append(customProxyNames, nodeName)
	}

	customGroupReferenced := strings.TrimSpace(st.FinalPolicy) == customGroupName
	if !customGroupReferenced {
		for _, m := range enabledModules {
			if strings.TrimSpace(m.Target) == customGroupName {
				customGroupReferenced = true
				break
			}
		}
	}
	if !customGroupReferenced {
		for _, c := range st.CustomRules {
			if c.Enabled && strings.TrimSpace(c.Pattern) != "" && strings.TrimSpace(c.Target) == customGroupName {
				customGroupReferenced = true
				break
			}
		}
	}
	hasCustomGroup := len(customProxyNames) > 0 || customGroupReferenced
	if hasCustomGroup && reservedGroupNames[customGroupName] {
		return nil, fmt.Errorf("自定义节点组名称 %q 与内置或已有策略组名称冲突", customGroupName)
	}

	cnDNS := splitComma(p.CnDNS, []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"})
	remoteDNS := splitComma(p.RemoteDNS, []string{"https://1.1.1.1/dns-query#Proxies", "https://8.8.8.8/dns-query#Proxies"})
	skipDomains := splitLines(p.SkipDomain)
	if len(skipDomains) == 0 {
		skipDomains = []string{"Mijia Cloud", "+.push.apple.com"}
	}

	mixedPortVal := p.MixedPort
	if mixedPortVal <= 0 {
		mixedPortVal = 7890
	}
	if !p.MixedEnabled {
		mixedPortVal = 0
	}
	bindAddr := "*"
	if !p.AllowLan {
		bindAddr = "127.0.0.1"
	}

	cfg := map[string]any{
		"mixed-port":          mixedPortVal,
		"tproxy-port":         p.TproxyPort,
		"allow-lan":           p.AllowLan,
		"bind-address":        bindAddr,
		"mode":                "rule",
		"log-level":           p.LogLevel,
		"ipv6":                p.IPv6,
		"unified-delay":       p.UnifiedDelay,
		"tcp-concurrent":      p.TCPConcurrent,
		"keep-alive-interval": p.KeepAlive,
		"find-process-mode":   "off",
		"geo-auto-update":     p.GeoAutoUpdate,
		"geox-url": map[string]any{
			"geoip":   "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
			"geosite": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
			"mmdb":    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
			"asn":     "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb",
		},
		"external-controller": p.ExternalController,
		"external-ui":         "/data/mihomo/ui",
		"profile": map[string]any{
			"store-selected": true,
			"store-fake-ip":  false,
		},
	}
	if p.GeoAutoUpdate {
		cfg["geo-update-interval"] = 24
	}
	if mark := DefaultRoutingMark(); mark > 0 {
		cfg["routing-mark"] = mark
	}
	if u, pass := strings.TrimSpace(p.MixedAuthUser), strings.TrimSpace(p.MixedAuthPass); u != "" && pass != "" {
		cfg["authentication"] = []string{u + ":" + pass}
	}

	hostsMap := map[string]any{}
	for _, h := range st.Hosts {
		if !h.Enabled || strings.TrimSpace(h.Domain) == "" {
			continue
		}
		ips := splitComma(h.IP, nil)
		if len(ips) > 1 {
			hostsMap[h.Domain] = ips
		} else if len(ips) == 1 {
			hostsMap[h.Domain] = ips[0]
		}
	}
	if len(hostsMap) > 0 {
		cfg["hosts"] = hostsMap
	}

	cfg["dns"] = map[string]any{
		"enable":                  true,
		"listen":                  fmt.Sprintf("0.0.0.0:%d", p.DNSPort),
		"ipv6":                    p.IPv6,
		"enhanced-mode":           "redir-host",
		"use-hosts":               p.UseHosts,
		"respect-rules":           p.RespectRules,
		"prefer-h3":               p.PreferH3,
		"default-nameserver":      cnDNS,
		"proxy-server-nameserver": cnDNS,
		"direct-nameserver":       cnDNS,
		"nameserver-policy": map[string]any{
			"geosite:private,cn": cnDNS,
		},
		"nameserver": remoteDNS,
	}

	cfg["sniffer"] = map[string]any{
		"enable":               p.SnifferEnabled,
		"force-dns-mapping":    true,
		"parse-pure-ip":        true,
		"override-destination": p.OverrideDest,
		"sniff": map[string]any{
			"HTTP": map[string]any{"ports": []any{80, "8080-8880"}, "override-destination": true},
			"TLS":  map[string]any{"ports": []any{443, 8443}},
			"QUIC": map[string]any{"ports": []any{443, 8443}},
		},
		"skip-domain": skipDomains,
	}

	providers := map[string]any{}
	for _, s := range enabledSubs {
		item := map[string]any{
			"type":     "http",
			"url":      s.URL,
			"path":     fmt.Sprintf("./proxy_providers/%s.yaml", s.Name),
			"interval": s.Interval,
			"proxy":    "Proxies",
		}
		if s.Prefix != "" {
			item["override"] = map[string]any{"additional-prefix": s.Prefix}
		}
		if s.Exclude != "" {
			item["exclude-filter"] = s.Exclude
		}
		if s.HealthCheck {
			item["health-check"] = map[string]any{
				"enable":   true,
				"url":      "https://www.gstatic.com/generate_204",
				"interval": 300,
			}
		}
		providers[s.Name] = item
	}
	if len(providers) > 0 {
		cfg["proxy-providers"] = providers
	}
	if len(customProxies) > 0 {
		cfg["proxies"] = customProxies
	}

	var groups []any
	mainType := st.MainGroupMode
	if mainType == "" {
		mainType = "select"
	}
	var mainProxies []string
	if hasCustomGroup {
		mainProxies = append(mainProxies, customGroupName)
	}
	mainProxies = append(mainProxies, regionNames...)
	mainProxies = append(mainProxies, "Direct")
	mainGroup := map[string]any{
		"name":    "Proxies",
		"type":    mainType,
		"proxies": mainProxies,
	}
	if mainType == "url-test" {
		mainGroup["url"] = "https://www.gstatic.com/generate_204"
		mainGroup["interval"] = 300
		mainGroup["tolerance"] = 50
	}
	if len(subNames) > 0 {
		mainGroup["use"] = subNames
	}
	groups = append(groups, mainGroup)
	groups = append(groups, map[string]any{
		"name":    "Direct",
		"type":    "select",
		"proxies": []string{"DIRECT"},
	})

	if hasCustomGroup {
		cgType := strings.TrimSpace(st.CustomNodeGroup.Type)
		switch cgType {
		case "select", "url-test", "fallback":
		default:
			cgType = "select"
		}
		cgProxies := append([]string{}, customProxyNames...)
		if len(cgProxies) == 0 {
			cgProxies = []string{"DIRECT"}
		}
		cg := map[string]any{
			"name":    customGroupName,
			"type":    cgType,
			"proxies": cgProxies,
		}
		if cgType == "url-test" || cgType == "fallback" {
			cgURL := strings.TrimSpace(st.CustomNodeGroup.URL)
			if cgURL == "" {
				cgURL = "https://www.gstatic.com/generate_204"
			}
			cgInterval := st.CustomNodeGroup.Interval
			if cgInterval <= 0 {
				cgInterval = 300
			}
			cg["url"] = cgURL
			cg["interval"] = cgInterval
			if cgType == "url-test" {
				cgTol := st.CustomNodeGroup.Tolerance
				if cgTol <= 0 {
					cgTol = 50
				}
				cg["tolerance"] = cgTol
			}
		}
		groups = append(groups, cg)
	}

	for _, m := range enabledModules {
		if m.GroupName == "Direct" || m.GroupName == "REJECT" {
			continue
		}
		seen := map[string]bool{}
		var candidates []string
		addCand := func(name string) {
			if name != "" && !seen[name] {
				seen[name] = true
				candidates = append(candidates, name)
			}
		}
		addCand(m.Target)
		addCand("Proxies")
		if hasCustomGroup {
			addCand(customGroupName)
		}
		for _, rn := range regionNames {
			addCand(rn)
		}
		addCand("Direct")
		groups = append(groups, map[string]any{
			"name":    m.GroupName,
			"type":    "select",
			"proxies": candidates,
		})
	}

	for _, r := range activeRegions {
		rg := map[string]any{
			"name":      r.ID,
			"type":      "url-test",
			"url":       "https://www.gstatic.com/generate_204",
			"interval":  300,
			"tolerance": 50,
			"filter":    r.Pattern,
		}
		if len(subNames) > 0 {
			rg["use"] = subNames
		} else {
			rg["proxies"] = []string{"DIRECT"}
		}
		groups = append(groups, rg)
	}
	cfg["proxy-groups"] = groups

	ruleProviders := map[string]any{}
	for _, m := range enabledModules {
		for _, rs := range m.Mrs {
			ruleProviders[rs.Key] = map[string]any{
				"type":     "http",
				"behavior": rs.Behavior,
				"format":   "mrs",
				"path":     fmt.Sprintf("./rules/%s.mrs", rs.Key),
				"url":      rs.URL,
				"interval": 86400,
			}
		}
	}
	if len(ruleProviders) > 0 {
		cfg["rule-providers"] = ruleProviders
	}

	var rules []string
	for _, c := range st.CustomRules {
		if !c.Enabled || strings.TrimSpace(c.Pattern) == "" {
			continue
		}
		suffix := ""
		if c.Type == "IP-CIDR" && !strings.Contains(c.Pattern, "no-resolve") {
			suffix = ",no-resolve"
		}
		rules = append(rules, fmt.Sprintf("%s,%s,%s%s", c.Type, c.Pattern, c.Target, suffix))
	}
	for _, m := range enabledModules {
		rules = append(rules, m.ExtraRules...)
	}
	finalPolicy := st.FinalPolicy
	if finalPolicy == "" {
		finalPolicy = "Proxies"
	}
	rules = append(rules, fmt.Sprintf("MATCH,%s", finalPolicy))
	cfg["rules"] = rules

	return cfg, nil
}

func countStats(cfg map[string]any) ScriptStats {
	st := ScriptStats{}
	if pp, ok := cfg["proxy-providers"].(map[string]any); ok {
		st.Subs = len(pp)
	}
	if prx, ok := cfg["proxies"].([]any); ok {
		st.Proxies = len(prx)
	} else if prx2, ok := cfg["proxies"].([]map[string]any); ok {
		st.Proxies = len(prx2)
	}
	if pg, ok := cfg["proxy-groups"].([]any); ok {
		st.Groups = len(pg)
	} else if pg2, ok := cfg["proxy-groups"].([]map[string]any); ok {
		st.Groups = len(pg2)
	}
	if r, ok := cfg["rules"].([]any); ok {
		st.Rules = len(r)
	} else if r2, ok := cfg["rules"].([]string); ok {
		st.Rules = len(r2)
	}
	if h, ok := cfg["hosts"].(map[string]any); ok {
		st.Hosts = len(h)
	}
	return st
}

func deepCloneMap(src map[string]any) (map[string]any, error) {
	b, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func RunOverrideScript(base map[string]any, code string, enabled bool) ScriptRunResult {
	cloned, err := deepCloneMap(base)
	if err != nil {
		return ScriptRunResult{Ok: false, Error: err.Error()}
	}
	before := countStats(cloned)
	var logs []ScriptLog

	if !enabled {
		return ScriptRunResult{
			Ok:          true,
			Config:      cloned,
			Logs:        []ScriptLog{},
			DurationMs:  0,
			BeforeStats: before,
			AfterStats:  before,
		}
	}

	vm := goja.New()
	timer := time.AfterFunc(3*time.Second, func() {
		vm.Interrupt("script execution timed out (3s)")
	})
	defer timer.Stop()

	formatArgs := func(args []goja.Value) string {
		parts := make([]string, 0, len(args))
		for _, a := range args {
			exp := a.Export()
			switch v := exp.(type) {
			case map[string]any, []any:
				jb, _ := json.Marshal(v)
				parts = append(parts, string(jb))
			default:
				parts = append(parts, fmt.Sprintf("%v", v))
			}
		}
		return strings.Join(parts, " ")
	}
	_ = vm.Set("console", map[string]any{
		"log": func(call goja.FunctionCall) goja.Value {
			logs = append(logs, ScriptLog{Level: "INFO", Text: formatArgs(call.Arguments)})
			return goja.Undefined()
		},
		"warn": func(call goja.FunctionCall) goja.Value {
			logs = append(logs, ScriptLog{Level: "WARN", Text: formatArgs(call.Arguments)})
			return goja.Undefined()
		},
		"error": func(call goja.FunctionCall) goja.Value {
			logs = append(logs, ScriptLog{Level: "ERROR", Text: formatArgs(call.Arguments)})
			return goja.Undefined()
		},
	})

	baseJSON, err := json.Marshal(cloned)
	if err != nil {
		return ScriptRunResult{Ok: false, Error: err.Error()}
	}
	_ = vm.Set("__baseConfigJSON", string(baseJSON))

	start := time.Now()
	if _, err := vm.RunString(code); err != nil {
		return ScriptRunResult{
			Ok:          false,
			Config:      cloned,
			Logs:        logs,
			Error:       err.Error(),
			DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			BeforeStats: before,
			AfterStats:  before,
		}
	}

	mainVal := vm.Get("main")
	if _, ok := goja.AssertFunction(mainVal); !ok {
		return ScriptRunResult{
			Ok:          false,
			Config:      cloned,
			Logs:        logs,
			Error:       "未定义 function main(config)",
			DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			BeforeStats: before,
			AfterStats:  before,
		}
	}

	resVal, err := vm.RunString(`main(JSON.parse(__baseConfigJSON))`)
	if err != nil {
		return ScriptRunResult{
			Ok:          false,
			Config:      cloned,
			Logs:        logs,
			Error:       err.Error(),
			DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			BeforeStats: before,
			AfterStats:  before,
		}
	}

	exported := resVal.Export()
	resMap, ok := exported.(map[string]any)
	if !ok || resMap == nil {
		return ScriptRunResult{
			Ok:          false,
			Config:      cloned,
			Logs:        logs,
			Error:       errors.New("main(config) 必须返回 config 对象").Error(),
			DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			BeforeStats: before,
			AfterStats:  before,
		}
	}

	if logs == nil {
		logs = []ScriptLog{}
	}
	return ScriptRunResult{
		Ok:          true,
		Config:      resMap,
		Logs:        logs,
		DurationMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		BeforeStats: before,
		AfterStats:  countStats(resMap),
	}
}

func MarshalConfigYAML(cfg map[string]any) (string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return "", err
	}
	_ = enc.Close()
	return buf.String(), nil
}

func ActiveScriptCode(st *PanelState) string {
	if st.ScriptSource == "remote" && strings.TrimSpace(st.ScriptRemoteCode) != "" {
		return st.ScriptRemoteCode
	}
	return st.ScriptCode
}

func CompileYAML(st *PanelState) CompileResult {
	base, err := BuildConfigMapWithErr(st)
	if err != nil {
		return CompileResult{
			Ok:    false,
			Error: err.Error(),
		}
	}
	runRes := RunOverrideScript(base, ActiveScriptCode(st), st.ScriptEnabled)
	if !runRes.Ok {
		return CompileResult{
			Ok:        false,
			Error:     runRes.Error,
			RunResult: runRes,
		}
	}
	body, err := MarshalConfigYAML(runRes.Config)
	if err != nil {
		return CompileResult{
			Ok:        false,
			Error:     err.Error(),
			RunResult: runRes,
		}
	}
	tag := ""
	if st.ScriptEnabled {
		if st.ScriptSource == "remote" && st.ScriptRemoteURL != "" {
			tag = fmt.Sprintf(" · 已执行远程脚本 (%s)", st.ScriptRemoteURL)
		} else {
			tag = " · 已执行 override.js"
		}
	}
	out := fmt.Sprintf("# 由 mihomo-gw 自动编译生成 (redir-host · 0 Fake-IP%s)\n%s", tag, body)
	if strings.TrimSpace(st.AdvancedParams.ExtraYAML) != "" {
		out += "\n# 用户附加高级 YAML 参数\n" + strings.TrimSpace(st.AdvancedParams.ExtraYAML) + "\n"
	}
	return CompileResult{
		Ok:        true,
		YAML:      out,
		RunResult: runRes,
	}
}
