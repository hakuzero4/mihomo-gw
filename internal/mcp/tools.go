package mcp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"mihomo-gw/internal/config"
	"mihomo-gw/internal/diag"
)

var subURLPattern = regexp.MustCompile(`(?im)^([ \t]*(?:-?[ \t]*)url\s*:\s*)(["']?https?://[^\r\n]+)$`)
var proxySecretPattern = regexp.MustCompile(`(?im)^([ \t]*(?:-[ \t]*)?(?:password|uuid|auth-str|obfs-password|private-key|token|psk)\s*:\s*)([^\r\n]+)$`)

// redactConfigYAML masks HTTP/HTTPS subscription URLs, custom node secrets, and proxy authentication credentials before exposing YAML to AI agents.
func redactConfigYAML(yamlText string) string {
	lines := strings.Split(yamlText, "\n")
	inProviders := false
	inRuleProviders := false
	inProxies := false
	inAuth := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inProviders = strings.HasPrefix(trimmed, "proxy-providers:")
			inRuleProviders = strings.HasPrefix(trimmed, "rule-providers:")
			inProxies = strings.HasPrefix(trimmed, "proxies:")
			inAuth = strings.HasPrefix(trimmed, "authentication:")
			continue
		}
		if inProviders && !inRuleProviders && subURLPattern.MatchString(line) {
			lines[i] = subURLPattern.ReplaceAllString(line, `${1}"[REDACTED_SUBSCRIPTION_URL]"`)
		}
		if inProxies && proxySecretPattern.MatchString(line) {
			lines[i] = proxySecretPattern.ReplaceAllString(line, `${1}"[REDACTED_PROXY_SECRET]"`)
		}
		if inAuth && strings.HasPrefix(trimmed, "-") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + `- "[REDACTED_PROXY_AUTH]"`
		}
	}
	return strings.Join(lines, "\n")
}

func resourceDefinitions() []map[string]any {
	return []map[string]any{
		{
			"uri":         "mihomo-gw://status",
			"name":        "gateway-status",
			"title":       "旁路由运行状态摘要（订阅已脱敏）",
			"description": "当前 mihomo-gw 运行状态、内存连接数、端口、TProxy 模式与脱敏订阅摘要",
			"mimeType":    "application/json",
		},
		{
			"uri":         "mihomo-gw://config/redacted",
			"name":        "config-yaml-redacted",
			"title":       "当前生效配置（订阅链接脱敏）",
			"description": "当前 /data/mihomo/config.yaml 内容，proxy-providers 中的订阅 URL 已替换为脱敏占位符",
			"mimeType":    "text/yaml",
		},
	}
}

func (h *Handler) readResource(uri string) ([]map[string]any, error) {
	switch uri {
	case "mihomo-gw://status":
		b, err := json.MarshalIndent(h.buildStatusSummary(), "", "  ")
		if err != nil {
			return nil, err
		}
		return []map[string]any{
			{"uri": uri, "mimeType": "application/json", "text": string(b)},
		}, nil
	case "mihomo-gw://config/redacted":
		txt, err := h.store.ReadConfigYAML()
		if err != nil {
			return nil, err
		}
		return []map[string]any{
			{"uri": uri, "mimeType": "text/yaml", "text": redactConfigYAML(txt)},
		}, nil
	default:
		return nil, fmt.Errorf("resource not found: %s", uri)
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "gw_status",
			"description": "查询 mihomo-gw 运行状态、内核版本、内存、连接数、分流占比、端口、TProxy 状态及脱敏订阅摘要（不含订阅 URL）。",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "gw_logs",
			"description": "查询面板与 mihomo 内核近期运行日志，可按日志级别和关键词过滤。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"level":   map[string]any{"type": "string", "enum": []string{"ALL", "INFO", "WARN", "ERROR"}, "description": "日志级别过滤，默认 ALL"},
					"keyword": map[string]any{"type": "string", "description": "不区分大小写的关键词过滤"},
					"limit":   map[string]any{"type": "integer", "description": "返回最近条数，默认 50，最大 200"},
				},
			},
		},
		{
			"name":        "gw_diag",
			"description": "执行真实网络诊断：dns（国内外域名直连/DoH 对比排 Fake-IP）、targets（连通性与 TTFB 探测）、domain（单域名解析与命中规则链排查）、ports（监听与 TProxy 健康）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": []string{"dns", "targets", "domain", "ports"}},
					"domain": map[string]any{"type": "string", "description": "当 action=domain 时必填，如 openai.com"},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "gw_proxies_list",
			"description": "查询策略组与节点状态。不传 group 时返回所有策略组精简摘要；传入 group 时返回该策略组内候选节点及最近延迟。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"group": map[string]any{"type": "string", "description": "可选策略组名称，如 Proxies、AI、香港节点"},
				},
			},
		},
		{
			"name":        "gw_proxy_select",
			"description": "切换指定 selector 策略组（如 Proxies、AI、Media、GitHub/Docker）当前使用的出口节点。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"group": map[string]any{"type": "string", "description": "策略组名称"},
					"proxy": map[string]any{"type": "string", "description": "目标节点或子策略组名称"},
				},
				"required": []string{"group", "proxy"},
			},
		},
		{
			"name":        "gw_proxy_delay",
			"description": "实时测试指定节点或策略组内节点的延迟（ms）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":       map[string]any{"type": "string", "description": "节点名称或策略组名称"},
					"url":        map[string]any{"type": "string", "description": "测速 URL，默认 https://www.gstatic.com/generate_204"},
					"timeout_ms": map[string]any{"type": "integer", "description": "超时毫秒数（1000-15000），默认 5000"},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":        "gw_rules_manage",
			"description": "查看或修改置顶自定义规则与内置 .mrs 规则模块开关/默认出口（可设置 apply=true 直接编译校验并热重载）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":  map[string]any{"type": "string", "enum": []string{"list", "add_custom", "remove_custom", "toggle_custom", "toggle_module", "set_module_target"}},
					"id":      map[string]any{"type": "string", "description": "自定义规则 ID 或规则模块 ID"},
					"type":    map[string]any{"type": "string", "description": "规则类型：DOMAIN-SUFFIX / DOMAIN / DOMAIN-KEYWORD / IP-CIDR / DST-PORT"},
					"pattern": map[string]any{"type": "string", "description": "匹配表达式"},
					"target":  map[string]any{"type": "string", "description": "目标策略（Direct / Proxies / REJECT / AI 等）"},
					"note":    map[string]any{"type": "string", "description": "备注"},
					"enabled": map[string]any{"type": "boolean", "description": "是否启用"},
					"apply":   map[string]any{"type": "boolean", "description": "是否在变更后立即编译校验、创建快照并热重载生效，默认 false"},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "gw_hosts_manage",
			"description": "查看或管理内网静态 Hosts 映射（如 *.lan）。支持 domain+ip 插入/更新或按 domain/id 删除。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":  map[string]any{"type": "string", "enum": []string{"list", "upsert", "remove"}},
					"id":      map[string]any{"type": "string", "description": "可选 Host 条目 ID"},
					"domain":  map[string]any{"type": "string", "description": "域名或通配符，如 nas.lan"},
					"ip":      map[string]any{"type": "string", "description": "IP 地址（支持逗号分隔多 IP）"},
					"note":    map[string]any{"type": "string", "description": "备注"},
					"enabled": map[string]any{"type": "boolean", "description": "是否启用，默认 true"},
					"apply":   map[string]any{"type": "boolean", "description": "是否立即编译校验并热重载生效，默认 false"},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "gw_script_manage",
			"description": "查看、试跑（goja 沙盒）或更新 FlClash 风格 main(config) 覆写脚本。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":  map[string]any{"type": "string", "enum": []string{"get", "dryrun", "set_local", "set_enabled"}},
					"code":    map[string]any{"type": "string", "description": "JS 脚本代码（包含 function main(config)）"},
					"enabled": map[string]any{"type": "boolean", "description": "是否启用覆写脚本"},
					"apply":   map[string]any{"type": "boolean", "description": "set_local/set_enabled 后是否立即校验重载，默认 false"},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "gw_config_apply",
			"description": "将当前 PanelState 编译为 config.yaml 并执行 mihomo -t 语法与规则集校验；dry_run=false 时自动生成回滚快照、写盘并热重载。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dry_run": map[string]any{"type": "boolean", "description": "为 true 时仅试编译并 mihomo -t 校验，不落盘，默认 false"},
					"note":    map[string]any{"type": "string", "description": "可选快照备注"},
				},
			},
		},
		{
			"name":        "gw_snapshots",
			"description": "查看配置快照列表或按快照 ID 安全回滚恢复。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": []string{"list", "restore"}},
					"id":     map[string]any{"type": "string", "description": "restore 时必填快照 ID"},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "gw_core_action",
			"description": "执行 mihomo 内核运维动作：reload（热重载）、restart（重启内核）、flush_dns（清 DNS 缓存）、check_update（检查更新）、apply_update（更新内核，需传 target）、rollback_update（回退内核）。",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":  map[string]any{"type": "string", "enum": []string{"reload", "restart", "flush_dns", "check_update", "apply_update", "rollback_update"}},
					"channel": map[string]any{"type": "string", "enum": []string{"stable", "prerelease"}, "description": "更新通道，默认 stable"},
					"target":  map[string]any{"type": "string", "enum": []string{"mihomo", "geodata"}, "description": "apply_update 时必填更新目标"},
				},
				"required": []string{"action"},
			},
		},
	}
}

func (h *Handler) buildStatusSummary() map[string]any {
	metrics := h.coreMgr.Metrics()
	tp := h.tproxyMgr.Status()
	st := h.store.GetState()
	subsSummary := make([]map[string]any, 0, len(st.Subscriptions))
	for _, sub := range st.Subscriptions {
		subsSummary = append(subsSummary, map[string]any{
			"id":          sub.ID,
			"name":        sub.Name,
			"enabled":     sub.Enabled,
			"interval":    sub.Interval,
			"healthCheck": sub.HealthCheck,
			"urlRedacted": true,
		})
	}
	return map[string]any{
		"running":         metrics.Running,
		"version":         metrics.Version,
		"uptime":          metrics.Uptime,
		"memoryMB":        metrics.MemoryMB,
		"activeConns":     metrics.ActiveConns,
		"dnsMode":         "redir-host · 0 Fake-IP",
		"ports":           h.ports,
		"tproxyEnabled":      tp.Enabled,
		"tproxyActive":       tp.Active,
		"tproxyDegraded":     tp.Degraded,
		"tproxyReason":       tp.Reason,
		"tproxyTablePresent": tp.TablePresent,
		"tproxyRulePresent":  tp.RulePresent,
		"tproxyRoutePresent": tp.RoutePresent,
		"tproxyHitPackets":   tp.HitPackets,
		"tproxyHitBytes":     tp.HitBytes,
		"tproxyLabel":        tp.ModeLabel,
		"splitStats":      metrics.SplitStats,
		"subscriptions":    subsSummary,
		"customNodesCount": len(st.CustomNodes),
		"customNodeGroup":  st.CustomNodeGroup.Name,
		"customRulesCount": len(st.CustomRules),
		"hostsCount":      len(st.Hosts),
		"scriptEnabled":   st.ScriptEnabled,
	}
}

func (h *Handler) compileTestAndApply(note string, dryRun bool) (map[string]any, error) {
	st := h.store.GetState()
	compiled := config.CompileYAML(&st)
	if !compiled.Ok {
		return nil, fmt.Errorf("config compile failed: %s", compiled.Error)
	}
	testOut, err := h.coreMgr.TestConfig(compiled.YAML)
	if err != nil {
		return nil, fmt.Errorf("mihomo -t failed: %v (%s)", err, strings.TrimSpace(testOut))
	}
	if dryRun {
		return map[string]any{
			"ok":         true,
			"dryRun":     true,
			"yamlBytes":  len(compiled.YAML),
			"testOutput": strings.TrimSpace(testOut),
			"scriptLogs": compiled.RunResult.Logs,
		}, nil
	}
	if strings.TrimSpace(note) == "" {
		note = "MCP 应用配置前自动快照"
	}
	snap, _ := h.store.CreateSnapshot(note, "")
	if err := h.store.WriteConfigYAML(compiled.YAML); err != nil {
		return nil, fmt.Errorf("write config.yaml failed: %w", err)
	}
	reloadedBy := "reload"
	if err := h.coreMgr.Reload(); err != nil {
		if rErr := h.coreMgr.Restart(); rErr != nil {
			return nil, fmt.Errorf("reload failed (%v) and restart failed (%v)", err, rErr)
		}
		reloadedBy = "restart"
	}
	return map[string]any{
		"ok":         true,
		"dryRun":     false,
		"snapshotId": snap.ID,
		"appliedVia": reloadedBy,
		"yamlBytes":  len(compiled.YAML),
		"scriptLogs": compiled.RunResult.Logs,
		"testOutput": strings.TrimSpace(testOut),
	}, nil
}

func argStr(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func argBool(args map[string]any, key string, def bool) bool {
	if args == nil {
		return def
	}
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

func argInt(args map[string]any, key string, def int) int {
	if args == nil {
		return def
	}
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return def
	}
}

func (h *Handler) callTool(name string, args map[string]any) (any, error) {
	switch name {
	case "gw_status":
		return h.buildStatusSummary(), nil

	case "gw_logs":
		level := strings.ToUpper(argStr(args, "level"))
		if level == "" {
			level = "ALL"
		}
		kw := strings.ToLower(argStr(args, "keyword"))
		limit := argInt(args, "limit", 50)
		if limit <= 0 {
			limit = 50
		} else if limit > 200 {
			limit = 200
		}
		all := h.coreMgr.Logs()
		filtered := make([]any, 0, limit)
		for i := len(all) - 1; i >= 0 && len(filtered) < limit; i-- {
			item := all[i]
			if level != "ALL" && item.Level != level {
				continue
			}
			if kw != "" && !strings.Contains(strings.ToLower(item.Msg), kw) && !strings.Contains(strings.ToLower(item.Src), kw) {
				continue
			}
			filtered = append(filtered, item)
		}
		// Reverse back to chronological order
		for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
			filtered[i], filtered[j] = filtered[j], filtered[i]
		}
		return map[string]any{"count": len(filtered), "logs": filtered}, nil

	case "gw_diag":
		action := argStr(args, "action")
		st := h.store.GetState()
		switch action {
		case "dns":
			return map[string]any{"results": diag.CheckDNS(st.AdvancedParams.DNSPort)}, nil
		case "targets":
			hasUpstream := false
			for _, sub := range st.Subscriptions {
				if sub.Enabled {
					hasUpstream = true
					break
				}
			}
			if !hasUpstream {
				for _, cn := range st.CustomNodes {
					if cn.Enabled {
						hasUpstream = true
						break
					}
				}
			}
			return map[string]any{"results": diag.CheckTargets(st.AdvancedParams.MixedPort, hasUpstream)}, nil
		case "domain":
			dom := argStr(args, "domain")
			if dom == "" {
				return nil, fmt.Errorf("domain is required when action=domain")
			}
			return diag.DiagnoseDomain(dom, st.AdvancedParams.DNSPort, &st), nil
		case "ports":
			tp := h.tproxyMgr.StatusFresh()
			return map[string]any{"ports": diag.CheckPorts(&st, tp)}, nil
		default:
			return nil, fmt.Errorf("unknown diag action: %s", action)
		}

	case "gw_proxies_list":
		return h.coreMgr.ListProxies(argStr(args, "group"))

	case "gw_proxy_select":
		group := argStr(args, "group")
		proxy := argStr(args, "proxy")
		if err := h.coreMgr.SelectProxy(group, proxy); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "group": group, "selected": proxy}, nil

	case "gw_proxy_delay":
		return h.coreMgr.TestProxyDelay(argStr(args, "name"), argStr(args, "url"), argInt(args, "timeout_ms", 5000))

	case "gw_rules_manage":
		return h.handleRulesManage(args)

	case "gw_hosts_manage":
		return h.handleHostsManage(args)

	case "gw_script_manage":
		return h.handleScriptManage(args)

	case "gw_config_apply":
		h.writeMu.Lock()
		defer h.writeMu.Unlock()
		return h.compileTestAndApply(argStr(args, "note"), argBool(args, "dry_run", false))

	case "gw_snapshots":
		return h.handleSnapshots(args)

	case "gw_core_action":
		return h.handleCoreAction(args)

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func (h *Handler) handleRulesManage(args map[string]any) (any, error) {
	action := argStr(args, "action")
	if action == "list" || action == "" {
		st := h.store.GetState()
		mods := make([]map[string]any, 0, len(st.RuleModules))
		for _, m := range st.RuleModules {
			mods = append(mods, map[string]any{
				"id":        m.ID,
				"name":      m.Name,
				"groupName": m.GroupName,
				"target":    m.Target,
				"enabled":   m.Enabled,
				"locked":    m.Locked,
			})
		}
		return map[string]any{
			"customRules": st.CustomRules,
			"ruleModules": mods,
			"finalPolicy": st.FinalPolicy,
		}, nil
	}

	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	prev := h.store.GetState()
	next := h.store.GetState()

	switch action {
	case "add_custom":
		rtype := strings.ToUpper(argStr(args, "type"))
		pattern := argStr(args, "pattern")
		target := argStr(args, "target")
		if rtype == "" || pattern == "" || target == "" {
			return nil, fmt.Errorf("type, pattern, and target are required for add_custom")
		}
		id := argStr(args, "id")
		if id == "" {
			id = fmt.Sprintf("cr-%d", time.Now().UnixMilli())
		}
		rule := config.CustomRule{
			ID:      id,
			Type:    rtype,
			Pattern: pattern,
			Target:  target,
			Note:    argStr(args, "note"),
			Enabled: argBool(args, "enabled", true),
		}
		next.CustomRules = append([]config.CustomRule{rule}, next.CustomRules...)

	case "remove_custom":
		id := argStr(args, "id")
		if id == "" {
			return nil, fmt.Errorf("id is required for remove_custom")
		}
		filtered := make([]config.CustomRule, 0, len(next.CustomRules))
		found := false
		for _, r := range next.CustomRules {
			if r.ID == id {
				found = true
				continue
			}
			filtered = append(filtered, r)
		}
		if !found {
			return nil, fmt.Errorf("custom rule %q not found", id)
		}
		next.CustomRules = filtered

	case "toggle_custom":
		id := argStr(args, "id")
		if id == "" {
			return nil, fmt.Errorf("id is required for toggle_custom")
		}
		found := false
		for i := range next.CustomRules {
			if next.CustomRules[i].ID == id {
				next.CustomRules[i].Enabled = argBool(args, "enabled", !next.CustomRules[i].Enabled)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("custom rule %q not found", id)
		}

	case "toggle_module":
		id := argStr(args, "id")
		if id == "" {
			return nil, fmt.Errorf("id is required for toggle_module")
		}
		found := false
		for i := range next.RuleModules {
			if next.RuleModules[i].ID == id {
				if next.RuleModules[i].Locked {
					return nil, fmt.Errorf("rule module %q is locked for domestic/LAN protection", id)
				}
				next.RuleModules[i].Enabled = argBool(args, "enabled", !next.RuleModules[i].Enabled)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("rule module %q not found", id)
		}

	case "set_module_target":
		id := argStr(args, "id")
		target := argStr(args, "target")
		if id == "" || target == "" {
			return nil, fmt.Errorf("id and target are required for set_module_target")
		}
		found := false
		for i := range next.RuleModules {
			if next.RuleModules[i].ID == id {
				next.RuleModules[i].Target = target
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("rule module %q not found", id)
		}

	default:
		return nil, fmt.Errorf("unknown rules action: %s", action)
	}

	if err := h.store.SaveState(next); err != nil {
		return nil, err
	}
	if argBool(args, "apply", false) {
		res, err := h.compileTestAndApply("MCP 修改规则后自动快照", false)
		if err != nil {
			_ = h.store.SaveState(prev)
			return nil, err
		}
		return map[string]any{"ok": true, "action": action, "applied": res}, nil
	}
	return map[string]any{"ok": true, "action": action, "applied": false, "customRulesCount": len(next.CustomRules)}, nil
}

func (h *Handler) handleHostsManage(args map[string]any) (any, error) {
	action := argStr(args, "action")
	if action == "list" || action == "" {
		st := h.store.GetState()
		return map[string]any{"useHosts": st.AdvancedParams.UseHosts, "hosts": st.Hosts}, nil
	}

	h.writeMu.Lock()
	defer h.writeMu.Unlock()

	prev := h.store.GetState()
	next := h.store.GetState()

	switch action {
	case "upsert":
		domain := argStr(args, "domain")
		ip := argStr(args, "ip")
		if domain == "" || ip == "" {
			return nil, fmt.Errorf("domain and ip are required for upsert")
		}
		id := argStr(args, "id")
		note := argStr(args, "note")
		enabled := argBool(args, "enabled", true)
		updated := false
		for i := range next.Hosts {
			if (id != "" && next.Hosts[i].ID == id) || strings.EqualFold(next.Hosts[i].Domain, domain) {
				next.Hosts[i].Domain = domain
				next.Hosts[i].IP = ip
				if note != "" {
					next.Hosts[i].Note = note
				}
				next.Hosts[i].Enabled = enabled
				updated = true
				break
			}
		}
		if !updated {
			if id == "" {
				id = fmt.Sprintf("h-%d", time.Now().UnixMilli())
			}
			next.Hosts = append(next.Hosts, config.HostEntry{
				ID: id, Domain: domain, IP: ip, Note: note, Enabled: enabled,
			})
		}

	case "remove":
		id := argStr(args, "id")
		domain := argStr(args, "domain")
		if id == "" && domain == "" {
			return nil, fmt.Errorf("id or domain is required for remove")
		}
		filtered := make([]config.HostEntry, 0, len(next.Hosts))
		found := false
		for _, item := range next.Hosts {
			if (id != "" && item.ID == id) || (domain != "" && strings.EqualFold(item.Domain, domain)) {
				found = true
				continue
			}
			filtered = append(filtered, item)
		}
		if !found {
			return nil, fmt.Errorf("host entry not found")
		}
		next.Hosts = filtered

	default:
		return nil, fmt.Errorf("unknown hosts action: %s", action)
	}

	if err := h.store.SaveState(next); err != nil {
		return nil, err
	}
	if argBool(args, "apply", false) {
		res, err := h.compileTestAndApply("MCP 修改 Hosts 后自动快照", false)
		if err != nil {
			_ = h.store.SaveState(prev)
			return nil, err
		}
		return map[string]any{"ok": true, "action": action, "applied": res}, nil
	}
	return map[string]any{"ok": true, "action": action, "applied": false, "hosts": next.Hosts}, nil
}

func (h *Handler) handleScriptManage(args map[string]any) (any, error) {
	action := argStr(args, "action")
	switch action {
	case "get", "":
		st := h.store.GetState()
		return map[string]any{
			"enabled":              st.ScriptEnabled,
			"source":               st.ScriptSource,
			"code":                 st.ScriptCode,
			"remoteUrl":            st.ScriptRemoteURL,
			"remoteSyncedAt":       st.ScriptRemoteSyncedAt,
			"remoteCode":           st.ScriptRemoteCode,
		}, nil

	case "dryrun":
		st := h.store.GetState()
		code := config.ActiveScriptCode(&st)
		if passed := argStr(args, "code"); passed != "" {
			code = passed
		}
		baseCfg := config.BuildConfigMap(&st)
		res := config.RunOverrideScript(baseCfg, code, true)
		if !res.Ok {
			return nil, fmt.Errorf("script dryrun failed: %s", res.Error)
		}
		return map[string]any{
			"ok":          true,
			"durationMs":  res.DurationMs,
			"beforeStats": res.BeforeStats,
			"afterStats":  res.AfterStats,
			"logs":        res.Logs,
		}, nil

	case "set_local":
		rawCode, ok := args["code"].(string)
		if !ok || strings.TrimSpace(rawCode) == "" {
			return nil, fmt.Errorf("code is required for set_local")
		}
		h.writeMu.Lock()
		defer h.writeMu.Unlock()
		prev := h.store.GetState()
		baseCfg := config.BuildConfigMap(&prev)
		res := config.RunOverrideScript(baseCfg, rawCode, true)
		if !res.Ok {
			return nil, fmt.Errorf("script validation failed: %s", res.Error)
		}
		next := h.store.GetState()
		next.ScriptCode = rawCode
		next.ScriptSource = "local"
		next.ScriptEnabled = argBool(args, "enabled", true)
		if err := h.store.SaveState(next); err != nil {
			return nil, err
		}
		if argBool(args, "apply", false) {
			applied, err := h.compileTestAndApply("MCP 更新覆写脚本后自动快照", false)
			if err != nil {
				_ = h.store.SaveState(prev)
				return nil, err
			}
			return map[string]any{"ok": true, "dryrun": res.AfterStats, "applied": applied}, nil
		}
		return map[string]any{"ok": true, "enabled": next.ScriptEnabled, "afterStats": res.AfterStats, "logs": res.Logs}, nil

	case "set_enabled":
		h.writeMu.Lock()
		defer h.writeMu.Unlock()
		prev := h.store.GetState()
		next := h.store.GetState()
		next.ScriptEnabled = argBool(args, "enabled", !next.ScriptEnabled)
		if err := h.store.SaveState(next); err != nil {
			return nil, err
		}
		if argBool(args, "apply", false) {
			applied, err := h.compileTestAndApply("MCP 切换覆写脚本开关后自动快照", false)
			if err != nil {
				_ = h.store.SaveState(prev)
				return nil, err
			}
			return map[string]any{"ok": true, "enabled": next.ScriptEnabled, "applied": applied}, nil
		}
		return map[string]any{"ok": true, "enabled": next.ScriptEnabled}, nil

	default:
		return nil, fmt.Errorf("unknown script action: %s", action)
	}
}

func (h *Handler) handleSnapshots(args map[string]any) (any, error) {
	action := argStr(args, "action")
	switch action {
	case "list", "":
		return map[string]any{"snapshots": h.store.ListSnapshots()}, nil
	case "restore":
		id := argStr(args, "id")
		if id == "" {
			return nil, fmt.Errorf("id is required for restore")
		}
		h.writeMu.Lock()
		defer h.writeMu.Unlock()
		meta, yamlText, err := h.store.ReadSnapshot(id)
		if err != nil {
			return nil, err
		}
		if out, err := h.coreMgr.TestConfig(yamlText); err != nil {
			return nil, fmt.Errorf("snapshot mihomo -t failed: %v (%s)", err, strings.TrimSpace(out))
		}
		guardSnap, _ := h.store.CreateSnapshot("MCP 恢复快照前自动备份", "")
		if err := h.store.WriteConfigYAML(yamlText); err != nil {
			return nil, err
		}
		if err := h.coreMgr.Reload(); err != nil {
			if rErr := h.coreMgr.Restart(); rErr != nil {
				return nil, fmt.Errorf("reload failed (%v) and restart failed (%v)", err, rErr)
			}
		}
		h.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("MCP restored snapshot %s", id))
		return map[string]any{"ok": true, "restored": meta, "guardSnapshotId": guardSnap.ID}, nil
	default:
		return nil, fmt.Errorf("unknown snapshots action: %s", action)
	}
}

func (h *Handler) handleCoreAction(args map[string]any) (any, error) {
	action := argStr(args, "action")
	ch := argStr(args, "channel")
	if ch == "" {
		ch = "stable"
	}
	switch action {
	case "reload":
		if err := h.coreMgr.Reload(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "reload"}, nil
	case "restart":
		if err := h.coreMgr.Restart(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "restart"}, nil
	case "flush_dns":
		if err := h.coreMgr.FlushDNS(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "flush_dns"}, nil
	case "check_update":
		return h.updaterMgr.Check(ch), nil
	case "apply_update":
		target := argStr(args, "target")
		if target == "" {
			return nil, fmt.Errorf("target (mihomo or geodata) is required for apply_update")
		}
		steps, err := h.updaterMgr.Apply(target, ch)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "target": target, "steps": steps}, nil
	case "rollback_update":
		if err := h.updaterMgr.Rollback(""); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": "rollback_update"}, nil
	default:
		return nil, fmt.Errorf("unknown core action: %s", action)
	}
}
