package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mihomo-gw/internal/ai"
	"mihomo-gw/internal/config"
	"mihomo-gw/internal/core"
	"mihomo-gw/internal/diag"
	"mihomo-gw/internal/mcp"
	"mihomo-gw/internal/tproxy"
	"mihomo-gw/internal/updater"
)

type Server struct {
	store      *config.Store
	coreMgr    *core.Manager
	tproxyMgr  *tproxy.Manager
	updaterMgr *updater.Manager
	mcpHandler http.Handler
	mcpToken   string
	panelHTML  string

	extPanelPort     int
	extZashboardPort int
	extMixedPort     int
	extDNSPort       int
}

type PortsConfig struct {
	PanelPort     int
	ZashboardPort int
	MixedPort     int
	DNSPort       int
}

func New(store *config.Store, coreMgr *core.Manager, tproxyMgr *tproxy.Manager, updaterMgr *updater.Manager, panelHTML string, ports PortsConfig, mcpToken string) *Server {
	mcpH := mcp.New(store, coreMgr, tproxyMgr, updaterMgr, mcp.PortsInfo{
		PanelPort:     ports.PanelPort,
		ZashboardPort: ports.ZashboardPort,
		MixedPort:     ports.MixedPort,
		DNSPort:       ports.DNSPort,
	}, mcpToken)
	return &Server{
		store:            store,
		coreMgr:          coreMgr,
		tproxyMgr:        tproxyMgr,
		updaterMgr:       updaterMgr,
		mcpHandler:       mcpH,
		mcpToken:         strings.TrimSpace(mcpToken),
		panelHTML:        panelHTML,
		extPanelPort:     ports.PanelPort,
		extZashboardPort: ports.ZashboardPort,
		extMixedPort:     ports.MixedPort,
		extDNSPort:       ports.DNSPort,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	compressed  bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	ct := strings.ToLower(g.Header().Get("Content-Type"))
	if code == http.StatusNoContent || code == http.StatusNotModified || g.Header().Get("Content-Encoding") != "" || strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "application/octet-stream") {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.compressed = true
	g.ResponseWriter.WriteHeader(code)
	g.gw = gzip.NewWriter(g.ResponseWriter)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(p))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.compressed && g.gw != nil {
		return g.gw.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.HasPrefix(p, "/mcp") ||
			strings.HasSuffix(p, "/download") {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer func() {
			if grw.gw != nil {
				_ = grw.gw.Close()
			}
		}()
		next.ServeHTTP(grw, r)
	})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if _, err := os.Stat(s.panelHTML); err == nil {
			http.ServeFile(w, r, s.panelHTML)
			return
		}
		_, _ = w.Write([]byte("<h1>mihomo-gw panel missing</h1>"))
	})

	vendorDir := filepath.Join(filepath.Dir(s.panelHTML), "vendor")
	mux.Handle("/vendor/", http.StripPrefix("/vendor/", http.FileServer(http.Dir(vendorDir))))

	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/nodes/parse", s.handleParseNodes)

	mux.HandleFunc("/api/diag/dns", s.handleDiagDNS)
	mux.HandleFunc("/api/diag/targets", s.handleDiagTargets)
	mux.HandleFunc("/api/diag/domain", s.handleDiagDomain)
	mux.HandleFunc("/api/diag/ports", s.handleDiagPorts)

	mux.HandleFunc("/api/script/fetch", s.handleScriptFetch)
	mux.HandleFunc("/api/script/dryrun", s.handleScriptDryRun)
	mux.HandleFunc("/api/script/ai-edit", s.handleScriptAIEdit)
	mux.HandleFunc("/api/ai/config", s.handleAIConfig)
	mux.HandleFunc("/api/ai/test", s.handleAITest)

	mux.HandleFunc("/api/config", s.handleGetConfig)
	mux.HandleFunc("/api/config/compile", s.handleCompileConfig)
	mux.HandleFunc("/api/config/test", s.handleTestConfig)
	mux.HandleFunc("/api/config/save", s.handleSaveConfig)

	mux.HandleFunc("/api/snapshots", s.handleSnapshots)
	mux.HandleFunc("/api/snapshots/", s.handleSnapshotItem)

	mux.HandleFunc("/api/core/reload", s.handleCoreReload)
	mux.HandleFunc("/api/core/restart", s.handleCoreRestart)
	mux.HandleFunc("/api/core/flush-dns", s.handleCoreFlushDNS)

	mux.HandleFunc("/api/updates/check", s.handleUpdatesCheck)
	mux.HandleFunc("/api/updates/apply", s.handleUpdatesApply)
	mux.HandleFunc("/api/updates/rollback", s.handleUpdatesRollback)

	mux.HandleFunc("/api/tproxy/status", s.handleTproxyStatus)
	mux.HandleFunc("/api/tproxy/apply", s.handleTproxyApply)
	mux.HandleFunc("/api/tproxy/flush", s.handleTproxyFlush)
	mux.HandleFunc("/api/proxy/mixed", s.handleMixedProxy)

	mux.Handle("/mcp", s.mcpHandler)
	mux.HandleFunc("/api/logs", s.handleLogs)

	return gzipMiddleware(mux)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	metrics := s.coreMgr.Metrics()
	tp := s.tproxyMgr.Status()
	st := s.store.GetState()
	writeJSON(w, 200, map[string]any{
		"ok":             true,
		"running":        metrics.Running,
		"version":        metrics.Version,
		"uptime":         metrics.Uptime,
		"memoryMB":       metrics.MemoryMB,
		"activeConns":    metrics.ActiveConns,
		"dnsMode":        "redir-host · 0 Fake-IP",
		"panelPort":      s.extPanelPort,
		"zashboardPort":  s.extZashboardPort,
		"mixedPort":      s.extMixedPort,
		"dnsPort":        s.extDNSPort,
		"tproxyEnabled":      tp.Enabled,
		"tproxyActive":       tp.Active,
		"tproxyDegraded":     tp.Degraded,
		"tproxyReason":       tp.Reason,
		"tproxyTablePresent": tp.TablePresent,
		"tproxyRulePresent":  tp.RulePresent,
		"tproxyRoutePresent": tp.RoutePresent,
		"tproxyHitPackets":   tp.HitPackets,
		"tproxyHitBytes":     tp.HitBytes,
		"tproxyAutoHeal":     tp.AutoHealEnabled,
		"tproxyHealCount":    tp.HealCount,
		"tproxyLastHealedAt": tp.LastHealedAt,
		"tproxyLastHealError": tp.LastHealError,
		"tproxyCheckedAt":    tp.CheckedAt,
		"tproxyLabel":        tp.ModeLabel,
		"mixedEnabled":    st.AdvancedParams.MixedEnabled,
		"allowLan":        st.AdvancedParams.AllowLan,
		"mixedAuthEnabled": strings.TrimSpace(st.AdvancedParams.MixedAuthUser) != "" && strings.TrimSpace(st.AdvancedParams.MixedAuthPass) != "",
		"trafficHistory":  metrics.TrafficHistory,
		"memHistory":      metrics.MemHistory,
		"connHistory":     metrics.ConnHistory,
		"splitStats":      metrics.SplitStats,
		"subsCount":       len(st.Subscriptions),
		"customNodesCount": len(st.CustomNodes),
		"mcpEnabled":      true,
		"mcpPath":         "/mcp",
		"mcpAuthRequired": s.mcpToken != "",
	})
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		st := s.store.GetState()
		st.AIConfig.APIKey = ""
		writeJSON(w, 200, st)
	case http.MethodPut, http.MethodPost:
		var next config.PanelState
		if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
		prev := s.store.GetState()
		next.AIConfig = prev.AIConfig
		if err := s.store.SaveState(next); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.coreMgr.AddLog("panel", "INFO", "saved panel state configuration")
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeErr(w, 405, "method not allowed")
	}
}

func (s *Server) handleParseNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Input string `json:"input"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	nodes, err := config.ParseProxyInput(body.Input)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "nodes": nodes})
}

func (s *Server) handleDiagDNS(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	res := diag.CheckDNS(st.AdvancedParams.DNSPort)
	s.coreMgr.AddLog("panel", "INFO", "completed DNS anti-pollution check (redir-host)")
	writeJSON(w, 200, map[string]any{"ok": true, "results": res})
}

func (s *Server) handleDiagTargets(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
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
	res := diag.CheckTargets(st.AdvancedParams.MixedPort, hasUpstream)
	s.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("completed targets TTFB probe via :%d", st.AdvancedParams.MixedPort))
	writeJSON(w, 200, map[string]any{"ok": true, "results": res})
}

func (s *Server) handleDiagDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Domain) == "" {
		writeErr(w, 400, "请输入合法域名")
		return
	}
	st := s.store.GetState()
	res := diag.DiagnoseDomain(strings.TrimSpace(body.Domain), st.AdvancedParams.DNSPort, &st)
	s.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("domain diag: %s -> %s (%s)", res.Domain, res.IP, res.Rule))
	writeJSON(w, 200, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleDiagPorts(w http.ResponseWriter, r *http.Request) {
	st := s.store.GetState()
	tp := s.tproxyMgr.StatusFresh()
	res := diag.CheckPorts(&st, tp)
	writeJSON(w, 200, map[string]any{"ok": true, "results": res})
}

func (s *Server) handleScriptFetch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !strings.HasPrefix(strings.ToLower(body.URL), "http") {
		writeErr(w, 400, "请提供合法的 http/https 脚本链接")
		return
	}

	st := s.store.GetState()
	var code string
	var lastErr error
	for _, useProxy := range []bool{true, false} {
		tr := &http.Transport{}
		if useProxy {
			if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", st.AdvancedParams.MixedPort)); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
		client := &http.Client{Timeout: 8 * time.Second, Transport: tr}
		req, _ := http.NewRequest(http.MethodGet, body.URL, nil)
		req.Header.Set("User-Agent", "mihomo-gw-script/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		if resp.StatusCode == 200 {
			code = string(raw)
			break
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if code == "" {
		msg := "拉取失败"
		if lastErr != nil {
			msg = lastErr.Error()
		}
		writeErr(w, 502, "拉取远程脚本失败: "+msg)
		return
	}

	// Quick validation with goja
	dry := config.RunOverrideScript(config.BuildConfigMap(&st), code, true)
	if !dry.Ok {
		writeErr(w, 400, "远程脚本校验未通过: "+dry.Error)
		return
	}

	st.ScriptSource = "remote"
	st.ScriptRemoteURL = body.URL
	st.ScriptRemoteCode = code
	st.ScriptRemoteSyncedAt = "已同步 (" + time.Now().Format("15:04:05") + ")"
	_ = s.store.SaveState(st)
	s.coreMgr.AddLog("panel", "INFO", "fetched remote override script from "+body.URL)
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"code":     code,
		"syncedAt": st.ScriptRemoteSyncedAt,
		"dryRun":   dry,
	})
}

func (s *Server) handleScriptDryRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		State   *config.PanelState `json:"state"`
		Code    string             `json:"code"`
		Enabled *bool              `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	st := s.store.GetState()
	if body.State != nil {
		st = *body.State
	}
	code := config.ActiveScriptCode(&st)
	if strings.TrimSpace(body.Code) != "" {
		code = body.Code
	}
	enabled := st.ScriptEnabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	res := config.RunOverrideScript(config.BuildConfigMap(&st), code, enabled)
	writeJSON(w, 200, res)
}

func (s *Server) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		st := s.store.GetState()
		writeJSON(w, 200, map[string]any{
			"ok":     true,
			"config": ai.ToPublic(ai.ResolveConfig(&st)),
		})
	case http.MethodPut, http.MethodPost:
		var body struct {
			Provider    string `json:"provider"`
			BaseURL     string `json:"baseUrl"`
			APIKey      string `json:"apiKey"`
			ClearAPIKey bool   `json:"clearApiKey"`
			Model       string `json:"model"`
			UseProxy    *bool  `json:"useProxy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
		st := s.store.GetState()
		st.AIConfig.Provider = ai.NormalizeProvider(body.Provider)
		st.AIConfig.BaseURL = strings.TrimRight(strings.TrimSpace(body.BaseURL), "/")
		st.AIConfig.Model = strings.TrimSpace(body.Model)
		if body.UseProxy != nil {
			st.AIConfig.UseProxy = *body.UseProxy
		}
		if body.ClearAPIKey {
			st.AIConfig.APIKey = ""
		} else if k := strings.TrimSpace(body.APIKey); k != "" {
			st.AIConfig.APIKey = k
		}
		if err := s.store.SaveState(st); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		pub := ai.ToPublic(ai.ResolveConfig(&st))
		s.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("updated AI model settings (provider=%s, model=%s, proxy=%v)", pub.Provider, pub.Model, pub.UseProxy))
		writeJSON(w, 200, map[string]any{
			"ok":     true,
			"config": pub,
		})
	default:
		writeErr(w, 405, "method not allowed")
	}
}

func (s *Server) handleAITest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Provider string `json:"provider"`
		BaseURL  string `json:"baseUrl"`
		APIKey   string `json:"apiKey"`
		Model    string `json:"model"`
		UseProxy *bool  `json:"useProxy"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	st := s.store.GetState()
	rc := ai.ResolveConfig(&st)
	if strings.TrimSpace(body.Provider) != "" {
		rc.Provider = ai.NormalizeProvider(body.Provider)
	}
	if strings.TrimSpace(body.BaseURL) != "" {
		rc.BaseURL = strings.TrimRight(strings.TrimSpace(body.BaseURL), "/")
	}
	if strings.TrimSpace(body.APIKey) != "" {
		rc.APIKey = strings.TrimSpace(body.APIKey)
	}
	if strings.TrimSpace(body.Model) != "" {
		rc.Model = strings.TrimSpace(body.Model)
	}
	if body.UseProxy != nil {
		rc.UseProxy = *body.UseProxy
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	latencyMs, reply, err := ai.TestConnection(ctx, rc, st.AdvancedParams.MixedPort)
	if err != nil {
		writeErr(w, 502, "模型连通性测试失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"latencyMs": latencyMs,
		"model":     rc.Model,
		"provider":  rc.Provider,
		"reply":     reply,
	})
}

func (s *Server) handleScriptAIEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Prompt string             `json:"prompt"`
		Code   string             `json:"code"`
		State  *config.PanelState `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}

	saved := s.store.GetState()
	rc := ai.ResolveConfig(&saved)
	st := saved
	if body.State != nil {
		st = *body.State
		st.AIConfig = saved.AIConfig
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := ai.GenerateScript(ctx, rc, saved.AdvancedParams.MixedPort, ai.ScriptEditRequest{
		Prompt:      body.Prompt,
		CurrentCode: body.Code,
		State:       &st,
	})
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	s.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("AI generated override.js (%s, ok=%v, repaired=%v): %s", res.Model, res.Ok, res.Repaired, res.Summary))
	writeJSON(w, 200, res)
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	txt, err := s.store.ReadConfigYAML()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "yaml": txt})
}

func (s *Server) handleCompileConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		State *config.PanelState `json:"state"`
		Apply bool               `json:"apply"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	st := s.store.GetState()
	if body.State != nil {
		prevAI := st.AIConfig
		st = *body.State
		st.AIConfig = prevAI
		_ = s.store.SaveState(st)
	}
	res := config.CompileYAML(&st)
	if !res.Ok {
		writeJSON(w, 400, res)
		return
	}
	if body.Apply {
		if out, err := s.coreMgr.TestConfig(res.YAML); err != nil {
			writeErr(w, 400, fmt.Sprintf("mihomo -t 校验未通过: %v\n%s", err, out))
			return
		}
		_, _ = s.store.CreateSnapshot("规则与脚本编译应用前自动快照", "")
		if err := s.store.WriteConfigYAML(res.YAML); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := s.coreMgr.Reload(); err != nil {
			_ = s.coreMgr.Restart()
		}
		s.coreMgr.AddLog("panel", "INFO", "compiled & applied new config.yaml")
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleTestConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML string `json:"yaml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.YAML) == "" {
		writeErr(w, 400, "empty YAML")
		return
	}
	out, err := s.coreMgr.TestConfig(body.YAML)
	if err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error(), "output": out})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": out})
}

func (s *Server) handleSaveConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML string `json:"yaml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.YAML) == "" {
		writeErr(w, 400, "empty YAML")
		return
	}
	if out, err := s.coreMgr.TestConfig(body.YAML); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "mihomo -t 校验失败: " + err.Error(), "output": out})
		return
	}
	_, _ = s.store.CreateSnapshot("保存并重载前自动快照", "")
	if err := s.store.WriteConfigYAML(body.YAML); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.coreMgr.Reload(); err != nil {
		_ = s.coreMgr.Restart()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "snapshots": s.store.ListSnapshots()})
}

func (s *Server) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, map[string]any{"ok": true, "snapshots": s.store.ListSnapshots()})
	case http.MethodPost:
		var body struct {
			Note string `json:"note"`
			YAML string `json:"yaml"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		meta, err := s.store.CreateSnapshot(body.Note, body.YAML)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "snapshot": meta, "snapshots": s.store.ListSnapshots()})
	default:
		writeErr(w, 405, "method not allowed")
	}
}

func (s *Server) handleSnapshotItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/snapshots/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	id, action := parts[0], parts[1]
	meta, yamlText, err := s.store.ReadSnapshot(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	switch action {
	case "content":
		writeJSON(w, 200, map[string]any{"ok": true, "meta": meta, "yaml": yamlText})
	case "download":
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="mihomo-%s.yaml"`, id))
		_, _ = w.Write([]byte(yamlText))
	case "restore":
		if out, err := s.coreMgr.TestConfig(yamlText); err != nil {
			writeErr(w, 400, fmt.Sprintf("快照校验失败: %v (%s)", err, out))
			return
		}
		if err := s.store.WriteConfigYAML(yamlText); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		_ = s.coreMgr.Reload()
		s.coreMgr.AddLog("panel", "INFO", "restored config snapshot "+meta.Time)
		writeJSON(w, 200, map[string]any{"ok": true, "yaml": yamlText})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleCoreReload(w http.ResponseWriter, r *http.Request) {
	if err := s.coreMgr.Reload(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleCoreRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.coreMgr.Restart(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleCoreFlushDNS(w http.ResponseWriter, r *http.Request) {
	if err := s.coreMgr.FlushDNS(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleUpdatesCheck(w http.ResponseWriter, r *http.Request) {
	channel := r.URL.Query().Get("channel")
	if channel == "" {
		channel = "stable"
	}
	forceRefresh := r.URL.Query().Get("refresh") == "1"
	res := s.updaterMgr.CheckWithOptions(channel, forceRefresh)
	writeJSON(w, 200, res)
}

func (s *Server) handleUpdatesApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		Channel string `json:"channel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		writeErr(w, 400, "missing component id")
		return
	}
	logs, err := s.updaterMgr.Apply(body.ID, body.Channel)
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error(), "logs": logs})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"logs":    logs,
		"version": s.coreMgr.Version(),
		"backups": s.updaterMgr.ListBackups(),
	})
}

func (s *Server) handleUpdatesRollback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Version == "" {
		writeErr(w, 400, "missing version")
		return
	}
	if err := s.updaterMgr.Rollback(body.Version); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.coreMgr.AddLog("panel", "WARN", "rolled back mihomo core to "+body.Version)
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"version": s.coreMgr.Version(),
		"backups": s.updaterMgr.ListBackups(),
	})
}

func (s *Server) handleTproxyStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("refresh") == "1" {
		writeJSON(w, 200, s.tproxyMgr.StatusFresh())
		return
	}
	writeJSON(w, 200, s.tproxyMgr.Status())
}

func (s *Server) handleTproxyApply(w http.ResponseWriter, r *http.Request) {
	if err := s.tproxyMgr.Apply(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st := s.tproxyMgr.StatusFresh()
	s.coreMgr.AddLog("tproxy", "INFO", "apply requested: "+st.ModeLabel)
	writeJSON(w, 200, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleTproxyFlush(w http.ResponseWriter, r *http.Request) {
	if err := s.tproxyMgr.Flush(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st := s.tproxyMgr.StatusFresh()
	s.coreMgr.AddLog("tproxy", "WARN", "flush requested: "+st.ModeLabel)
	writeJSON(w, 200, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleMixedProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		MixedEnabled  bool   `json:"mixedEnabled"`
		AllowLan      bool   `json:"allowLan"`
		MixedAuthUser string `json:"mixedAuthUser"`
		MixedAuthPass string `json:"mixedAuthPass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}

	prev := s.store.GetState()
	next := s.store.GetState()
	next.AdvancedParams.MixedEnabled = body.MixedEnabled
	next.AdvancedParams.AllowLan = body.AllowLan
	next.AdvancedParams.MixedAuthUser = strings.TrimSpace(body.MixedAuthUser)
	next.AdvancedParams.MixedAuthPass = strings.TrimSpace(body.MixedAuthPass)

	compiled := config.CompileYAML(&next)
	if !compiled.Ok {
		writeErr(w, 400, "编译配置失败: "+compiled.Error)
		return
	}
	if out, err := s.coreMgr.TestConfig(compiled.YAML); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "mihomo -t 校验失败: " + err.Error(), "output": out})
		return
	}
	_, _ = s.store.CreateSnapshot("调整 7890 混合代理前自动快照", "")
	if err := s.store.SaveState(next); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.store.WriteConfigYAML(compiled.YAML); err != nil {
		_ = s.store.SaveState(prev)
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.coreMgr.Reload(); err != nil {
		if rErr := s.coreMgr.Restart(); rErr != nil {
			_ = s.store.SaveState(prev)
			writeErr(w, 500, "应用配置重载失败: "+rErr.Error())
			return
		}
	}
	authEnabled := next.AdvancedParams.MixedAuthUser != "" && next.AdvancedParams.MixedAuthPass != ""
	s.coreMgr.AddLog("panel", "INFO", fmt.Sprintf("updated mixed proxy (enabled=%v, allowLan=%v, auth=%v)", next.AdvancedParams.MixedEnabled, next.AdvancedParams.AllowLan, authEnabled))
	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"mixedEnabled":     next.AdvancedParams.MixedEnabled,
		"allowLan":         next.AdvancedParams.AllowLan,
		"mixedAuthEnabled": authEnabled,
		"yaml":             compiled.YAML,
		"snapshots":        s.store.ListSnapshots(),
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	logs := s.coreMgr.Logs()
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n < len(logs) {
			logs = logs[len(logs)-n:]
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "logs": logs})
}

// CopyDir recursively copies a static directory (used to seed /data/mihomo/ui once)
func CopyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}
