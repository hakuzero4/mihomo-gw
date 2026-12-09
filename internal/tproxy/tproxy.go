package tproxy

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Status struct {
	Enabled         bool   `json:"enabled"`
	Active          bool   `json:"active"`
	ExpectedActive  bool   `json:"expectedActive"`
	Degraded        bool   `json:"degraded"`
	TablePresent    bool   `json:"tablePresent"`
	RulePresent     bool   `json:"rulePresent"`
	RoutePresent    bool   `json:"routePresent"`
	HitPackets      uint64 `json:"hitPackets"`
	HitBytes        uint64 `json:"hitBytes"`
	AutoHealEnabled bool   `json:"autoHealEnabled"`
	HealCount       uint64 `json:"healCount"`
	LastHealedAt    string `json:"lastHealedAt,omitempty"`
	LastHealError   string `json:"lastHealError,omitempty"`
	Reason          string `json:"reason"`
	ModeLabel       string `json:"modeLabel"`
	RulesText       string `json:"rulesText"`
	LiveRulesText   string `json:"liveRulesText"`
	CheckedAt       string `json:"checkedAt"`
}

type probeResult struct {
	tablePresent bool
	rulePresent  bool
	routePresent bool
	hitPackets   uint64
	hitBytes     uint64
	liveRules    string
	tableErr     string
	ruleErr      string
	routeErr     string
}

type Manager struct {
	mu              sync.RWMutex
	probeMu         sync.Mutex
	opMu            sync.Mutex
	enabled         bool
	desired         bool
	port            int
	cacheTTL        time.Duration
	cachedStatus    Status
	cachedAt        time.Time
	hasCache        bool
	lastDegraded    bool
	autoHealEnabled bool
	healCount       uint64
	lastHealedAt    string
	lastHealError   string
	healFailStreak  int
	nextHealAt      time.Time
	onStateChange   func(level, msg string)
	probeFn         func() probeResult
	applyFn         func() error
	readyFn         func() bool
}

var counterRe = regexp.MustCompile(`counter\s+packets\s+(\d+)\s+bytes\s+(\d+)`)

func NewManager(enabled bool, tproxyPort int) *Manager {
	if tproxyPort == 0 {
		tproxyPort = 7896
	}
	m := &Manager{
		enabled:  enabled,
		desired:  enabled,
		port:     tproxyPort,
		cacheTTL: 2 * time.Second,
	}
	m.probeFn = m.defaultProbe
	m.applyFn = m.defaultApply
	m.readyFn = m.defaultReady
	return m
}

// SetOnStateChange sets a callback invoked when TProxy runtime health transitions between degraded and normal.
func (m *Manager) SetOnStateChange(fn func(level, msg string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onStateChange = fn
}

// SetReadyCheck sets a readiness check invoked before watchdog auto-recovery applies kernel TProxy rules.
func (m *Manager) SetReadyCheck(fn func() bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readyFn = fn
}

// PortReady checks whether the local TProxy port is accepting TCP connections.
func (m *Manager) PortReady() bool {
	return m.defaultReady()
}

func (m *Manager) defaultReady() bool {
	m.mu.RLock()
	port := m.port
	m.mu.RUnlock()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (m *Manager) RulesText() string {
	return fmt.Sprintf(`# /etc/nftables/mihomo-gw.nft (容器启停自动挂载与清理，支持宿主机本机出站 + 局域网透明代理)
table inet mihomo_gw {
  set lan_v4 {
    type ipv4_addr
    flags interval
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
                 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }
  }

  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta nfproto != ipv4 return
    meta mark 0xff return
    iifname "lo" meta mark 0x1 meta l4proto { tcp, udp } counter tproxy ip to :%d accept
    fib daddr type { local, broadcast, multicast, anycast } return
    ip daddr @lan_v4 return
    udp dport { 53, 123 } return
    tcp dport 53 return
    meta l4proto { tcp, udp } counter tproxy ip to :%d meta mark set 0x1 accept
  }

  chain output {
    type route hook output priority mangle; policy accept;
    meta nfproto != ipv4 return
    meta mark 0xff return
    fib daddr type { local, broadcast, multicast, anycast } return
    ip daddr @lan_v4 return
    udp dport { 53, 123 } return
    tcp dport 53 return
    meta l4proto { tcp, udp } counter meta mark set 0x1 accept
  }
}

# 策略路由:
# ip rule add fwmark 0x1 table 100
# ip route replace local 0.0.0.0/0 dev lo table 100
`, m.port, m.port)
}

// ParseNftTableOutput validates `nft list table inet mihomo_gw` output and sums counter packets/bytes on tproxy rules.
func ParseNftTableOutput(out string) (bool, uint64, uint64) {
	if !strings.Contains(out, "chain prerouting") || !strings.Contains(out, "tproxy") {
		return false, 0, 0
	}
	var pkts, bytes uint64
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "tproxy") || !strings.Contains(line, "counter packets ") {
			continue
		}
		if match := counterRe.FindStringSubmatch(line); len(match) == 3 {
			if p, err := strconv.ParseUint(match[1], 10, 64); err == nil {
				pkts += p
			}
			if b, err := strconv.ParseUint(match[2], 10, 64); err == nil {
				bytes += b
			}
		}
	}
	return true, pkts, bytes
}

// CheckIPRuleOutput validates `ip rule show` contains the fwmark 0x1 -> table 100 lookup rule.
func CheckIPRuleOutput(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" {
			continue
		}
		hasMark := strings.Contains(l, "fwmark 0x1") || strings.Contains(l, "fwmark 1 ") || strings.HasSuffix(l, "fwmark 1")
		hasTable := strings.Contains(l, "lookup 100") || strings.Contains(l, "table 100")
		if hasMark && hasTable {
			return true
		}
	}
	return false
}

// CheckIPRouteTable100Output validates `ip route show table 100` contains local default dev lo.
func CheckIPRouteTable100Output(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" {
			continue
		}
		if strings.Contains(l, "local ") && strings.Contains(l, "dev lo") && (strings.Contains(l, "default") || strings.Contains(l, "0.0.0.0/0")) {
			return true
		}
	}
	return false
}

func (m *Manager) defaultProbe() probeResult {
	var res probeResult

	if out, err := exec.Command("nft", "list", "table", "inet", "mihomo_gw").CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		res.tableErr = msg
	} else {
		raw := string(out)
		ok, pkts, bytes := ParseNftTableOutput(raw)
		res.tablePresent = ok
		res.hitPackets = pkts
		res.hitBytes = bytes
		if ok {
			res.liveRules = raw
		} else {
			res.tableErr = "table inet mihomo_gw 缺少 prerouting/tproxy 规则"
		}
	}

	if out, err := exec.Command("ip", "rule", "show").CombinedOutput(); err != nil {
		res.ruleErr = err.Error()
	} else if CheckIPRuleOutput(string(out)) {
		res.rulePresent = true
	} else {
		res.ruleErr = "缺少 fwmark 0x1 -> lookup 100"
	}

	if out, err := exec.Command("ip", "route", "show", "table", "100").CombinedOutput(); err != nil {
		res.routeErr = err.Error()
	} else if CheckIPRouteTable100Output(string(out)) {
		res.routePresent = true
	} else {
		res.routeErr = "缺少 local default dev lo (table 100)"
	}

	return res
}

func (m *Manager) Status() Status {
	return m.getStatus(false)
}

func (m *Manager) StatusFresh() Status {
	return m.getStatus(true)
}

func (m *Manager) getStatus(force bool) Status {
	m.mu.RLock()
	enabled := m.enabled
	desired := m.desired
	autoHeal := m.autoHealEnabled
	healCount := m.healCount
	lastHealedAt := m.lastHealedAt
	lastHealErr := m.lastHealError
	if !enabled {
		m.mu.RUnlock()
		return Status{
			Enabled:         false,
			Active:          false,
			AutoHealEnabled: autoHeal,
			HealCount:       healCount,
			LastHealedAt:    lastHealedAt,
			LastHealError:   lastHealErr,
			ModeLabel:       "已旁路（ENABLE_TPROXY=false 安全测试模式）",
			RulesText:       m.RulesText(),
			LiveRulesText:   m.RulesText(),
			CheckedAt:       time.Now().Format("15:04:05"),
		}
	}
	if !force && m.hasCache && time.Since(m.cachedAt) < m.cacheTTL {
		st := m.cachedStatus
		m.mu.RUnlock()
		return st
	}
	probeFn := m.probeFn
	m.mu.RUnlock()

	m.probeMu.Lock()
	defer m.probeMu.Unlock()

	m.mu.RLock()
	desired = m.desired
	if !force && m.hasCache && time.Since(m.cachedAt) < m.cacheTTL {
		st := m.cachedStatus
		m.mu.RUnlock()
		return st
	}
	m.mu.RUnlock()

	pr := probeFn()
	actualActive := pr.tablePresent && pr.rulePresent && pr.routePresent
	degraded := desired && !actualActive

	var missing []string
	if !pr.tablePresent {
		missing = append(missing, "未检测到 nftables 表 (table inet mihomo_gw)")
	}
	if !pr.rulePresent {
		missing = append(missing, "缺少策略路由 (ip rule fwmark 0x1)")
	}
	if !pr.routePresent {
		missing = append(missing, "缺少回环路由 (ip route table 100)")
	}

	label := "已清理（直连旁路）"
	reason := ""
	if actualActive {
		label = "规则已挂载"
	} else if degraded {
		label = "规则已失效"
		reason = strings.Join(missing, "；")
	} else {
		reason = "已手动清理规则，非 CN 转发流量当前直连旁路"
	}

	liveText := strings.TrimSpace(pr.liveRules)
	if liveText != "" {
		liveText += "\n"
	}

	st := Status{
		Enabled:        true,
		Active:         actualActive,
		ExpectedActive: desired,
		Degraded:       degraded,
		TablePresent:   pr.tablePresent,
		RulePresent:    pr.rulePresent,
		RoutePresent:   pr.routePresent,
		HitPackets:     pr.hitPackets,
		HitBytes:       pr.hitBytes,
		Reason:         reason,
		ModeLabel:      label,
		RulesText:      m.RulesText(),
		LiveRulesText:  liveText,
		CheckedAt:      time.Now().Format("15:04:05"),
	}

	var notifyLevel, notifyMsg string
	m.mu.Lock()
	st.AutoHealEnabled = m.autoHealEnabled
	st.HealCount = m.healCount
	st.LastHealedAt = m.lastHealedAt
	st.LastHealError = m.lastHealError
	m.cachedStatus = st
	m.cachedAt = time.Now()
	m.hasCache = true
	if m.onStateChange != nil {
		if degraded && !m.lastDegraded {
			notifyLevel = "ERROR"
			notifyMsg = "TProxy kernel rule check failed: " + reason
		} else if !degraded && actualActive && m.lastDegraded {
			notifyLevel = "INFO"
			notifyMsg = "TProxy kernel rules recovered (table inet mihomo_gw active)"
		}
	}
	m.lastDegraded = degraded
	cb := m.onStateChange
	m.mu.Unlock()

	if cb != nil && notifyMsg != "" {
		cb(notifyLevel, notifyMsg)
	}
	return st
}

func (m *Manager) defaultApply() error {
	_ = m.flushCommands()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(m.RulesText())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "rule", "add", "fwmark", "0x1", "table", "100").CombinedOutput(); err != nil {
		_ = m.flushCommands()
		return fmt.Errorf("ip rule add failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100").CombinedOutput(); err != nil {
		_ = m.flushCommands()
		return fmt.Errorf("ip route replace failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) Apply() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if !m.enabled {
		m.desired = false
		m.hasCache = false
		m.mu.Unlock()
		return nil
	}
	m.desired = true
	m.hasCache = false
	applyFn := m.applyFn
	m.mu.Unlock()

	if err := applyFn(); err != nil {
		m.invalidateCache()
		return err
	}

	st := m.StatusFresh()
	if !st.Active {
		return fmt.Errorf("tproxy applied but kernel verification failed: %s", st.Reason)
	}
	m.mu.Lock()
	m.healFailStreak = 0
	m.nextHealAt = time.Time{}
	m.lastHealError = ""
	m.hasCache = false
	m.mu.Unlock()
	return nil
}

func (m *Manager) Flush() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if !m.enabled {
		m.desired = false
		m.hasCache = false
		m.mu.Unlock()
		return nil
	}
	m.desired = false
	m.hasCache = false
	m.healFailStreak = 0
	m.nextHealAt = time.Time{}
	m.lastHealError = ""
	m.mu.Unlock()

	err := m.flushCommands()
	_ = m.StatusFresh()
	return err
}

// StartWatchdog launches a background loop that checks TProxy rules and auto-reapplies them when missing.
func (m *Manager) StartWatchdog(ctx context.Context, interval time.Duration) {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	m.autoHealEnabled = true
	m.hasCache = false
	m.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				m.WatchdogTick(now)
			}
		}
	}()
}

// WatchdogTick runs a single TProxy health verification and auto-recovery pass.
func (m *Manager) WatchdogTick(now time.Time) {
	m.mu.RLock()
	enabled := m.enabled
	desired := m.desired
	nextHealAt := m.nextHealAt
	readyFn := m.readyFn
	m.mu.RUnlock()

	if !enabled || !desired {
		return
	}

	st := m.StatusFresh()
	if st.Active {
		m.mu.Lock()
		m.healFailStreak = 0
		m.nextHealAt = time.Time{}
		m.lastHealError = ""
		m.mu.Unlock()
		return
	}

	if now.Before(nextHealAt) {
		return
	}

	if readyFn != nil && !readyFn() {
		m.mu.Lock()
		m.lastHealError = "mihomo 未就绪或 TProxy 端口未监听，暂缓自动恢复"
		m.hasCache = false
		m.mu.Unlock()
		return
	}

	err := m.Apply()
	if err == nil {
		m.mu.Lock()
		m.healCount++
		m.lastHealedAt = now.Format("15:04:05")
		m.lastHealError = ""
		m.healFailStreak = 0
		m.nextHealAt = time.Time{}
		m.hasCache = false
		count := m.healCount
		cb := m.onStateChange
		m.mu.Unlock()
		if cb != nil {
			cb("WARN", fmt.Sprintf("TProxy rules auto-recovered (#%d): %s", count, st.Reason))
		}
		return
	}

	m.mu.Lock()
	m.healFailStreak++
	shift := m.healFailStreak - 1
	if shift > 4 {
		shift = 4
	}
	backoff := (15 * time.Second) << shift
	if backoff > 300*time.Second {
		backoff = 300 * time.Second
	}
	m.nextHealAt = now.Add(backoff)
	m.lastHealError = err.Error()
	m.hasCache = false
	streak := m.healFailStreak
	cb := m.onStateChange
	m.mu.Unlock()
	if cb != nil {
		cb("ERROR", fmt.Sprintf("TProxy auto-recovery failed (attempt #%d, retry in %s): %v", streak, backoff, err))
	}
}

func (m *Manager) invalidateCache() {
	m.mu.Lock()
	m.hasCache = false
	m.mu.Unlock()
}

func (m *Manager) flushCommands() error {
	_ = exec.Command("nft", "delete", "table", "inet", "mihomo_gw").Run()
	for i := 0; i < 16; i++ {
		if err := exec.Command("ip", "rule", "del", "fwmark", "0x1", "table", "100").Run(); err != nil {
			break
		}
	}
	_ = exec.Command("ip", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "100").Run()
	return nil
}
