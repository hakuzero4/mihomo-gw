package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type LogEntry struct {
	TS    string `json:"ts"`
	Src   string `json:"src"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type TrafficPoint struct {
	DL float64 `json:"dl"` // MB/s
	UL float64 `json:"ul"` // MB/s
}

type SplitStat struct {
	Label string `json:"label"`
	Count int    `json:"count"`
	Pct   int    `json:"pct"`
	Color string `json:"color"`
}

type Manager struct {
	mu          sync.RWMutex
	dataDir     string
	binPath     string
	fallbackBin string
	mihomoDir   string
	configPath  string
	ctrlAddr    string

	cmd       *exec.Cmd
	running   bool
	version   string
	startedAt time.Time
	stopCh    chan struct{}

	logs           []LogEntry
	trafficHistory []TrafficPoint
	memHistory     []int
	connHistory    []int
	memoryMB       int
	activeConns    int
	directCount    int
	proxyCount     int
	rejectCount    int
}

func NewManager(dataDir, fallbackBin string) (*Manager, error) {
	binPath := filepath.Join(dataDir, "bin", "mihomo")
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		if _, err2 := os.Stat(fallbackBin); err2 == nil {
			if err := copyFile(fallbackBin, binPath, 0o755); err != nil {
				return nil, fmt.Errorf("init mihomo binary failed: %w", err)
			}
		}
	}

	// Seed geodata (GeoIP.dat, GeoSite.dat, Country.mmdb) and bundled .mrs rules into /data/mihomo
	mihomoDir := filepath.Join(dataDir, "mihomo")
	seedGeodataAndRules(mihomoDir)

	m := &Manager{
		dataDir:     dataDir,
		binPath:     binPath,
		fallbackBin: fallbackBin,
		mihomoDir:   mihomoDir,
		configPath:  filepath.Join(mihomoDir, "config.yaml"),
		ctrlAddr:    "http://127.0.0.1:9090",
		stopCh:      make(chan struct{}),
		logs:        make([]LogEntry, 0, 500),
		directCount: 1,
	}
	for i := 0; i < 24; i++ {
		m.trafficHistory = append(m.trafficHistory, TrafficPoint{DL: 0, UL: 0})
	}
	for i := 0; i < 14; i++ {
		m.memHistory = append(m.memHistory, 0)
		m.connHistory = append(m.connHistory, 0)
	}
	m.version = m.readBinaryVersion(binPath)
	return m, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

var verRe = regexp.MustCompile(`v\d+\.\d+\.\d+|alpha-[0-9a-f]+`)

func (m *Manager) readBinaryVersion(path string) string {
	out, err := exec.Command(path, "-v").CombinedOutput()
	if err != nil {
		return "unknown"
	}
	if match := verRe.FindString(string(out)); match != "" {
		return match
	}
	return strings.TrimSpace(strings.Split(string(out), "\n")[0])
}

func (m *Manager) AddLog(src, level, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = append(m.logs, LogEntry{
		TS:    time.Now().Format("15:04:05"),
		Src:   src,
		Level: level,
		Msg:   msg,
	})
	if len(m.logs) > 500 {
		m.logs = m.logs[len(m.logs)-500:]
	}
}

func (m *Manager) Logs() []LogEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]LogEntry, len(m.logs))
	copy(out, m.logs)
	return out
}

func (m *Manager) BinPath() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.binPath
}

func (m *Manager) Version() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.version
}

func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

func (m *Manager) RefreshVersion() string {
	v := m.readBinaryVersion(m.binPath)
	m.mu.Lock()
	m.version = v
	m.mu.Unlock()
	return v
}

func (m *Manager) Start() error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	cmd := exec.Command(m.binPath, "-d", m.mihomoDir, "-f", m.configPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.mu.Unlock()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if err := cmd.Start(); err != nil {
		m.mu.Unlock()
		return err
	}
	m.cmd = cmd
	m.running = true
	m.startedAt = time.Now()
	m.mu.Unlock()

	m.AddLog("panel", "INFO", fmt.Sprintf("started mihomo %s (pid=%d)", m.version, cmd.Process.Pid))

	go m.pipeLogs(stdout)
	go m.pipeLogs(stderr)
	go func() {
		err := cmd.Wait()
		m.mu.Lock()
		if m.cmd == cmd {
			m.running = false
		}
		m.mu.Unlock()
		if err != nil {
			m.AddLog("mihomo", "WARN", fmt.Sprintf("mihomo process exited: %v", err))
		}
	}()
	go m.collectLoop()
	return nil
}

func (m *Manager) pipeLogs(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		lvl := "INFO"
		low := strings.ToLower(line)
		if strings.Contains(low, "level=warning") || strings.Contains(low, "[warn") {
			lvl = "WARN"
		} else if strings.Contains(low, "level=error") || strings.Contains(low, "level=fatal") || strings.Contains(low, "[err") {
			lvl = "ERROR"
		}
		m.AddLog("mihomo", lvl, line)
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cmd := m.cmd
	m.running = false
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
}

func (m *Manager) Restart() error {
	m.Stop()
	time.Sleep(250 * time.Millisecond)
	return m.Start()
}

func (m *Manager) TestConfig(yamlText string) (string, error) {
	tmpFile := filepath.Join(m.mihomoDir, ".config.test.yaml")
	if err := os.WriteFile(tmpFile, []byte(yamlText), 0o644); err != nil {
		return "", err
	}
	defer os.Remove(tmpFile)

	out, err := exec.Command(m.binPath, "-t", "-d", m.mihomoDir, "-f", tmpFile).CombinedOutput()
	return string(out), err
}

func (m *Manager) Reload() error {
	body, _ := json.Marshal(map[string]string{"path": m.configPath})
	req, err := http.NewRequest(http.MethodPut, m.ctrlAddr+"/configs?force=true", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("reload HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	m.AddLog("mihomo", "INFO", "reloaded config.yaml via controller API")
	return nil
}

func (m *Manager) FlushDNS() error {
	// Mihomo supports clearing fakeip/dns via restart or POST /cache/fakeip/flush if available;
	// for redir-host, reloading configs refreshes DNS cache cleanly.
	if err := m.Reload(); err != nil {
		return err
	}
	m.AddLog("mihomo", "INFO", "flushed DNS resolver state")
	return nil
}

func (m *Manager) UpgradeProviders() error {
	client := &http.Client{Timeout: 8 * time.Second}
	// Query existing proxy providers and update each
	resp, err := client.Get(m.ctrlAddr + "/providers/proxies")
	if err == nil {
		defer resp.Body.Close()
		var parsed struct {
			Providers map[string]any `json:"providers"`
		}
		if json.NewDecoder(resp.Body).Decode(&parsed) == nil {
			for name := range parsed.Providers {
				if name == "default" {
					continue
				}
				req, _ := http.NewRequest(http.MethodPut, m.ctrlAddr+"/providers/proxies/"+name, nil)
				if r2, e2 := client.Do(req); e2 == nil {
					r2.Body.Close()
				}
			}
		}
	}
	resp2, err2 := client.Get(m.ctrlAddr + "/providers/rules")
	if err2 == nil {
		defer resp2.Body.Close()
		var parsed struct {
			Providers map[string]any `json:"providers"`
		}
		if json.NewDecoder(resp2.Body).Decode(&parsed) == nil {
			for name := range parsed.Providers {
				req, _ := http.NewRequest(http.MethodPut, m.ctrlAddr+"/providers/rules/"+name, nil)
				if r2, e2 := client.Do(req); e2 == nil {
					r2.Body.Close()
				}
			}
		}
	}
	m.AddLog("mihomo", "INFO", "triggered proxy & rule providers refresh")
	return nil
}

func (m *Manager) collectLoop() {
	client := &http.Client{Timeout: 2 * time.Second}
	var prevDown, prevUp int64
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.mu.RLock()
			running := m.running
			m.mu.RUnlock()
			if !running {
				return
			}

			// 1. Fetch memory
			memMB := m.memoryMB
			if r, err := client.Get(m.ctrlAddr + "/memory"); err == nil {
				var mem struct {
					Inuse int64 `json:"inuse"`
				}
				if json.NewDecoder(r.Body).Decode(&mem) == nil && mem.Inuse > 0 {
					memMB = int(mem.Inuse / (1024 * 1024))
				}
				r.Body.Close()
			}

			// 2. Fetch connections snapshot
			dlRate, ulRate := 0.0, 0.0
			connsCnt := 0
			dirC, prxC, rejC := 0, 0, 0
			if r, err := client.Get(m.ctrlAddr + "/connections"); err == nil {
				var snap struct {
					DownloadTotal int64 `json:"downloadTotal"`
					UploadTotal   int64 `json:"uploadTotal"`
					Connections   []struct {
						Chains []string `json:"chains"`
					} `json:"connections"`
				}
				if json.NewDecoder(r.Body).Decode(&snap) == nil {
					connsCnt = len(snap.Connections)
					if prevDown > 0 && snap.DownloadTotal >= prevDown {
						dlRate = float64(snap.DownloadTotal-prevDown) / (2.0 * 1024 * 1024)
					}
					if prevUp > 0 && snap.UploadTotal >= prevUp {
						ulRate = float64(snap.UploadTotal-prevUp) / (2.0 * 1024 * 1024)
					}
					prevDown = snap.DownloadTotal
					prevUp = snap.UploadTotal
					for _, c := range snap.Connections {
						joined := strings.Join(c.Chains, ",")
						if strings.Contains(joined, "REJECT") {
							rejC++
						} else if strings.Contains(joined, "DIRECT") || strings.Contains(joined, "Direct") {
							dirC++
						} else {
							prxC++
						}
					}
				}
				r.Body.Close()
			}

			m.mu.Lock()
			m.memoryMB = memMB
			m.activeConns = connsCnt
			m.directCount += dirC
			m.proxyCount += prxC
			m.rejectCount += rejC
			m.trafficHistory = append(m.trafficHistory[1:], TrafficPoint{DL: dlRate, UL: ulRate})
			m.memHistory = append(m.memHistory[1:], memMB)
			m.connHistory = append(m.connHistory[1:], connsCnt)
			m.mu.Unlock()
		}
	}
}

type MetricsSnapshot struct {
	Running        bool           `json:"running"`
	Version        string         `json:"version"`
	Uptime         string         `json:"uptime"`
	MemoryMB       int            `json:"memoryMB"`
	ActiveConns    int            `json:"activeConns"`
	TrafficHistory []TrafficPoint `json:"trafficHistory"`
	MemHistory     []int          `json:"memHistory"`
	ConnHistory    []int          `json:"connHistory"`
	SplitStats     []SplitStat    `json:"splitStats"`
}

func (m *Manager) Metrics() MetricsSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	up := "0m"
	if !m.startedAt.IsZero() && m.running {
		d := time.Since(m.startedAt)
		if d.Hours() >= 24 {
			up = fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
		} else if d.Hours() >= 1 {
			up = fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
		} else {
			up = fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
		}
	}

	th := make([]TrafficPoint, len(m.trafficHistory))
	copy(th, m.trafficHistory)
	mh := make([]int, len(m.memHistory))
	copy(mh, m.memHistory)
	ch := make([]int, len(m.connHistory))
	copy(ch, m.connHistory)

	tot := m.directCount + m.proxyCount + m.rejectCount
	if tot == 0 {
		tot = 1
	}
	dirPct := (m.directCount * 100) / tot
	prxPct := (m.proxyCount * 100) / tot
	rejPct := 100 - dirPct - prxPct
	if rejPct < 0 {
		rejPct = 0
	}

	return MetricsSnapshot{
		Running:        m.running,
		Version:        m.version,
		Uptime:         up,
		MemoryMB:       m.memoryMB,
		ActiveConns:    m.activeConns,
		TrafficHistory: th,
		MemHistory:     mh,
		ConnHistory:    ch,
		SplitStats: []SplitStat{
			{Label: "国内直连", Count: m.directCount, Pct: dirPct, Color: "var(--accent)"},
			{Label: "代理转发", Count: m.proxyCount, Pct: prxPct, Color: "#64748b"},
			{Label: "规则拦截", Count: m.rejectCount, Pct: rejPct, Color: "var(--warn)"},
		},
	}
}

func seedGeodataAndRules(mihomoDir string) {
	geoPairs := []struct {
		srcName string
		targets []string
	}{
		{"geoip.dat", []string{"geoip.dat", "GeoIP.dat"}},
		{"geosite.dat", []string{"geosite.dat", "GeoSite.dat"}},
		{"country.mmdb", []string{"country.mmdb", "Country.mmdb"}},
	}
	for _, item := range geoPairs {
		src := filepath.Join("/usr/share/mihomo-gw/geodata", item.srcName)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		primary := filepath.Join(mihomoDir, item.targets[0])
		if _, err := os.Stat(primary); os.IsNotExist(err) {
			_ = copyFile(src, primary, 0o644)
		}
		for _, alias := range item.targets[1:] {
			dst := filepath.Join(mihomoDir, alias)
			if _, err := os.Lstat(dst); os.IsNotExist(err) {
				if err := os.Symlink(item.targets[0], dst); err != nil {
					_ = copyFile(primary, dst, 0o644)
				}
			}
		}
	}

	rulesSrcDir := "/usr/share/mihomo-gw/rules"
	rulesDstDir := filepath.Join(mihomoDir, "rules")
	entries, err := os.ReadDir(rulesSrcDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(rulesDstDir, 0o755)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		dst := filepath.Join(rulesDstDir, entry.Name())
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			_ = copyFile(filepath.Join(rulesSrcDir, entry.Name()), dst, 0o644)
		}
	}
}

func isProxyGroupType(t string) bool {
	switch t {
	case "Selector", "URLTest", "Fallback", "LoadBalance", "Relay":
		return true
	default:
		return false
	}
}

func extractLatestDelay(item map[string]any) int {
	hist, ok := item["history"].([]any)
	if !ok || len(hist) == 0 {
		return 0
	}
	if last, ok := hist[len(hist)-1].(map[string]any); ok {
		if d, ok := last["delay"].(float64); ok {
			return int(d)
		}
	}
	return 0
}

func (m *Manager) fetchAllProxies() (map[string]map[string]any, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(m.ctrlAddr + "/proxies")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("controller GET /proxies HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var payload struct {
		Proxies map[string]map[string]any `json:"proxies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Proxies, nil
}

// ListProxies returns either details for a specific proxy/group or a compact summary of all selector/url-test groups.
func (m *Manager) ListProxies(group string) (map[string]any, error) {
	proxies, err := m.fetchAllProxies()
	if err != nil {
		return nil, err
	}

	group = strings.TrimSpace(group)
	if group != "" {
		item, ok := proxies[group]
		if !ok {
			return nil, fmt.Errorf("proxy or group %q not found", group)
		}
		var allItems []map[string]any
		if rawAll, ok := item["all"].([]any); ok {
			for _, rawName := range rawAll {
				name, _ := rawName.(string)
				if name == "" {
					continue
				}
				entry := map[string]any{"name": name}
				if sub, exists := proxies[name]; exists {
					entry["type"] = sub["type"]
					entry["delay"] = extractLatestDelay(sub)
					if subNow, hasNow := sub["now"]; hasNow {
						entry["now"] = subNow
					}
				}
				allItems = append(allItems, entry)
			}
		}
		return map[string]any{
			"name":    group,
			"type":    item["type"],
			"now":     item["now"],
			"delay":   extractLatestDelay(item),
			"all":     allItems,
			"count":   len(allItems),
		}, nil
	}

	var groups []map[string]any
	names := make([]string, 0, len(proxies))
	for name := range proxies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		item := proxies[name]
		ptype, _ := item["type"].(string)
		if !isProxyGroupType(ptype) {
			continue
		}
		cnt := 0
		if rawAll, ok := item["all"].([]any); ok {
			cnt = len(rawAll)
		}
		groups = append(groups, map[string]any{
			"name":  name,
			"type":  ptype,
			"now":   item["now"],
			"count": cnt,
		})
	}
	return map[string]any{
		"groups": groups,
		"total":  len(groups),
	}, nil
}

// SelectProxy switches the active node for a selector group.
func (m *Manager) SelectProxy(group, proxyName string) error {
	group = strings.TrimSpace(group)
	proxyName = strings.TrimSpace(proxyName)
	if group == "" || proxyName == "" {
		return fmt.Errorf("group and proxy are required")
	}
	body, _ := json.Marshal(map[string]string{"name": proxyName})
	req, err := http.NewRequest(http.MethodPut, m.ctrlAddr+"/proxies/"+url.PathEscape(group), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("select proxy HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	m.AddLog("panel", "INFO", fmt.Sprintf("MCP switched proxy group %q -> %q", group, proxyName))
	return nil
}

// TestProxyDelay measures latency for a single node or every node inside a group.
func (m *Manager) TestProxyDelay(name, testURL string, timeoutMs int) (map[string]any, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("proxy or group name is required")
	}
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	} else if timeoutMs > 15000 {
		timeoutMs = 15000
	}

	proxies, err := m.fetchAllProxies()
	if err != nil {
		return nil, err
	}
	item, ok := proxies[name]
	if !ok {
		return nil, fmt.Errorf("proxy or group %q not found", name)
	}
	ptype, _ := item["type"].(string)

	q := url.Values{}
	q.Set("url", testURL)
	q.Set("timeout", fmt.Sprintf("%d", timeoutMs))

	escaped := url.PathEscape(name)
	endpoint := m.ctrlAddr + "/proxies/" + escaped + "/delay?" + q.Encode()
	isGroup := isProxyGroupType(ptype)
	if isGroup {
		endpoint = m.ctrlAddr + "/group/" + escaped + "/delay?" + q.Encode()
	}

	client := &http.Client{Timeout: time.Duration(timeoutMs+3000) * time.Millisecond}
	resp, err := client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("delay test HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("decode delay response: %w", err)
	}
	return map[string]any{
		"name":       name,
		"type":       ptype,
		"isGroup":    isGroup,
		"testUrl":    testURL,
		"timeoutMs":  timeoutMs,
		"result":     decoded,
	}, nil
}
