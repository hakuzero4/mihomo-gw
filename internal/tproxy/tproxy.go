package tproxy

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

type Status struct {
	Enabled   bool   `json:"enabled"`
	Active    bool   `json:"active"`
	ModeLabel string `json:"modeLabel"`
	RulesText string `json:"rulesText"`
}

type Manager struct {
	mu      sync.RWMutex
	enabled bool
	active  bool
	port    int
}

func NewManager(enabled bool, tproxyPort int) *Manager {
	if tproxyPort == 0 {
		tproxyPort = 7896
	}
	return &Manager{
		enabled: enabled,
		active:  false,
		port:    tproxyPort,
	}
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
    iifname "lo" meta mark 0x1 meta l4proto { tcp, udp } tproxy ip to :%d accept
    fib daddr type { local, broadcast, multicast, anycast } return
    ip daddr @lan_v4 return
    udp dport { 53, 123 } return
    tcp dport 53 return
    meta l4proto { tcp, udp } tproxy ip to :%d meta mark set 0x1 accept
  }

  chain output {
    type route hook output priority mangle; policy accept;
    meta nfproto != ipv4 return
    meta mark 0xff return
    fib daddr type { local, broadcast, multicast, anycast } return
    ip daddr @lan_v4 return
    udp dport { 53, 123 } return
    tcp dport 53 return
    meta l4proto { tcp, udp } meta mark set 0x1 accept
  }
}

# 策略路由:
# ip rule add fwmark 0x1 table 100
# ip route replace local 0.0.0.0/0 dev lo table 100
`, m.port, m.port)
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	label := "已旁路（ENABLE_TPROXY=false 安全测试模式）"
	if m.enabled {
		if m.active {
			label = "规则已挂载"
		} else {
			label = "已清理（直连旁路）"
		}
	}
	return Status{
		Enabled:   m.enabled,
		Active:    m.active,
		ModeLabel: label,
		RulesText: m.RulesText(),
	}
}

func (m *Manager) Apply() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		m.active = false
		return nil
	}
	_ = m.flushLocked()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(m.RulesText())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "rule", "add", "fwmark", "0x1", "table", "100").CombinedOutput(); err != nil {
		_ = m.flushLocked()
		return fmt.Errorf("ip rule add failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100").CombinedOutput(); err != nil {
		_ = m.flushLocked()
		return fmt.Errorf("ip route replace failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	m.active = true
	return nil
}

func (m *Manager) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		m.active = false
		return nil
	}
	return m.flushLocked()
}

func (m *Manager) flushLocked() error {
	_ = exec.Command("nft", "delete", "table", "inet", "mihomo_gw").Run()
	for i := 0; i < 16; i++ {
		if err := exec.Command("ip", "rule", "del", "fwmark", "0x1", "table", "100").Run(); err != nil {
			break
		}
	}
	_ = exec.Command("ip", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "100").Run()
	m.active = false
	return nil
}
