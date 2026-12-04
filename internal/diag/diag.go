package diag

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"mihomo-gw/internal/config"
	"mihomo-gw/internal/tproxy"
)

type DNSCheckResult struct {
	Domain   string `json:"domain"`
	Upstream string `json:"upstream"`
	IP       string `json:"ip"`
	RTT      int    `json:"rtt"`
	Ok       bool   `json:"ok"`
	Tag      string `json:"tag"`
}

type TargetCheckResult struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Status string `json:"status"`
	TTFB   int    `json:"ttfb"`
	Group  string `json:"group"`
	Level  string `json:"level"`
	Label  string `json:"label"`
}

type DomainDiagResult struct {
	Domain   string `json:"domain"`
	IP       string `json:"ip"`
	IsFakeIP bool   `json:"isFakeIp"`
	RTT      int    `json:"rtt"`
	Upstream string `json:"upstream"`
	Rule     string `json:"rule"`
}

type PortHealthItem struct {
	Name  string `json:"name"`
	Desc  string `json:"desc"`
	Ok    bool   `json:"ok"`
	Badge string `json:"badge"`
}

func isFakeIP(ipStr string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	// 198.18.0.0/15 or 28.0.0.0/8
	if ip[0] == 198 && (ip[1] == 18 || ip[1] == 19) {
		return true
	}
	if ip[0] == 28 {
		return true
	}
	return false
}

// queryDNSUDP sends a minimal DNS A query directly to dnsAddr (e.g., 127.0.0.1:53)
func queryDNSUDP(dnsAddr, domain string, timeout time.Duration) (string, int, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return "", 0, fmt.Errorf("empty domain")
	}

	var pkt []byte
	// Header: ID=0x1234, RD=1, QDCOUNT=1
	pkt = append(pkt, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", 0, fmt.Errorf("invalid label in %s", domain)
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0x00, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN

	start := time.Now()
	conn, err := net.DialTimeout("udp", dnsAddr, timeout)
	if err != nil {
		return "", 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		return "", 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return "", 0, err
	}
	rtt := int(time.Since(start).Milliseconds())
	if rtt == 0 {
		rtt = 1
	}
	if n < 12 {
		return "", rtt, fmt.Errorf("short DNS response")
	}
	ancount := binary.BigEndian.Uint16(buf[6:8])
	if ancount == 0 {
		return "", rtt, fmt.Errorf("no answer records")
	}

	// Skip Question section
	idx := 12
	for idx < n {
		l := int(buf[idx])
		if l == 0 {
			idx++
			break
		}
		if l&0xC0 == 0xC0 {
			idx += 2
			break
		}
		idx += l + 1
	}
	idx += 4 // QTYPE + QCLASS

	for i := 0; i < int(ancount) && idx+12 <= n; i++ {
		if buf[idx]&0xC0 == 0xC0 {
			idx += 2
		} else {
			for idx < n && buf[idx] != 0 {
				idx += int(buf[idx]) + 1
			}
			idx++
		}
		if idx+10 > n {
			break
		}
		rtype := binary.BigEndian.Uint16(buf[idx : idx+2])
		rdlen := int(binary.BigEndian.Uint16(buf[idx+8 : idx+10]))
		idx += 10
		if idx+rdlen > n {
			break
		}
		if rtype == 1 && rdlen == 4 {
			ip := net.IPv4(buf[idx], buf[idx+1], buf[idx+2], buf[idx+3]).String()
			return ip, rtt, nil
		}
		idx += rdlen
	}
	return "", rtt, fmt.Errorf("no A record found")
}

func CheckDNS(dnsPort int) []DNSCheckResult {
	addr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	cases := []struct {
		domain   string
		upstream string
		isCN     bool
	}{
		{"baidu.com", "国内白名单直连", true},
		{"bilibili.com", "国内白名单直连", true},
		{"google.com", "DoH 加密查询", false},
		{"github.com", "DoH 加密查询", false},
		{"ghcr.io", "DoH 加密查询", false},
	}

	results := make([]DNSCheckResult, len(cases))
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Add(1)
		go func(idx int, dom, up string, isCN bool) {
			defer wg.Done()
			ip, rtt, err := queryDNSUDP(addr, dom, 4*time.Second)
			if err != nil {
				results[idx] = DNSCheckResult{
					Domain:   dom,
					Upstream: up,
					IP:       "解析失败",
					RTT:      rtt,
					Ok:       false,
					Tag:      err.Error(),
				}
				return
			}
			fake := isFakeIP(ip)
			tag := "无污染真 IP · 非 Fake-IP"
			if isCN {
				tag = "国内真 IP · 直连"
			}
			if fake {
				tag = "异常: 命中 Fake-IP"
			}
			results[idx] = DNSCheckResult{
				Domain:   dom,
				Upstream: up,
				IP:       ip,
				RTT:      rtt,
				Ok:       !fake,
				Tag:      tag,
			}
		}(i, c.domain, c.upstream, c.isCN)
	}
	wg.Wait()
	return results
}

func CheckTargets(mixedPort int, hasSubs bool) []TargetCheckResult {
	targets := []struct {
		name  string
		label string
		url   string
		group string
	}{
		{"Google 204", "gstatic.com/generate_204", "https://www.gstatic.com/generate_204", "Proxies"},
		{"GitHub API", "api.github.com", "https://api.github.com", "GitHub/Docker"},
		{"Docker Hub", "registry-1.docker.io", "https://registry-1.docker.io/v2/", "GitHub/Docker"},
		{"GHCR (ghcr.io)", "ghcr.io", "https://ghcr.io/v2/", "GitHub/Docker"},
		{"YouTube", "www.youtube.com", "https://www.youtube.com", "Media"},
		{"OpenAI API", "api.openai.com", "https://api.openai.com/v1/models", "AI"},
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	results := make([]TargetCheckResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, name, label, rawURL, grp string) {
			defer wg.Done()
			groupTag := grp
			if !hasSubs {
				groupTag = grp + " (DIRECT)"
			}
			start := time.Now()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodHead, rawURL, nil)
			req.Header.Set("User-Agent", "mihomo-gw-diag/1.0")
			resp, err := client.Do(req)
			ttfb := int(time.Since(start).Milliseconds())
			if err != nil {
				results[idx] = TargetCheckResult{
					Name:   name,
					URL:    label,
					Status: "ERR",
					TTFB:   ttfb,
					Group:  groupTag,
					Level:  "danger",
					Label:  "超时/不可达",
				}
				return
			}
			resp.Body.Close()
			lvl := "ok"
			eval := "畅通"
			if ttfb > 500 {
				lvl = "warn"
				eval = "偏慢"
			} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
				eval = "TLS 可达"
			}
			results[idx] = TargetCheckResult{
				Name:   name,
				URL:    label,
				Status: fmt.Sprintf("%d", resp.StatusCode),
				TTFB:   ttfb,
				Group:  groupTag,
				Level:  lvl,
				Label:  eval,
			}
		}(i, tgt.name, tgt.label, tgt.url, tgt.group)
	}
	wg.Wait()
	return results
}

func DiagnoseDomain(domain string, dnsPort int, st *config.PanelState) DomainDiagResult {
	addr := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	ip, rtt, err := queryDNSUDP(addr, domain, 4*time.Second)
	if err != nil {
		ip = "解析失败: " + err.Error()
	}
	fake := isFakeIP(ip)

	low := strings.ToLower(domain)
	rule := fmt.Sprintf("MATCH -> %s", st.FinalPolicy)
	upstream := "DoH 加密查询 (非白名单兜底)"
	for _, cr := range st.CustomRules {
		if !cr.Enabled {
			continue
		}
		pat := strings.ToLower(cr.Pattern)
		if (cr.Type == "DOMAIN" && low == pat) ||
			(cr.Type == "DOMAIN-SUFFIX" && (low == pat || strings.HasSuffix(low, "."+pat))) ||
			(cr.Type == "DOMAIN-KEYWORD" && strings.Contains(low, pat)) {
			rule = fmt.Sprintf("%s,%s -> %s", cr.Type, cr.Pattern, cr.Target)
			break
		}
	}
	if strings.HasSuffix(low, ".cn") || strings.Contains(low, "bilibili.com") || strings.Contains(low, "baidu.com") || strings.Contains(low, "qq.com") {
		upstream = "国内直连 DNS (白名单)"
		if strings.HasPrefix(rule, "MATCH") {
			rule = "geosite:cn -> Direct"
		}
	}

	return DomainDiagResult{
		Domain:   domain,
		IP:       ip,
		IsFakeIP: fake,
		RTT:      rtt,
		Upstream: upstream,
		Rule:     rule,
	}
}

func tcpListening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func CheckPorts(st *config.PanelState, tp tproxy.Status) []PortHealthItem {
	p := st.AdvancedParams
	ipFwd := false
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		ipFwd = strings.TrimSpace(string(b)) == "1"
	}

	dnsOk := tcpListening(p.DNSPort)
	mixedOk := tcpListening(p.MixedPort)
	tproxyListen := tcpListening(p.TproxyPort)
	ctrlOk := tcpListening(9090)

	tproxyBadge := "安全测试模式 (未启用)"
	tproxyDesc := "Prerouting / Output 透明劫持规则状态"
	tproxyOk := true
	if tp.Enabled {
		if tp.Active {
			if tp.HitPackets > 0 {
				tproxyBadge = fmt.Sprintf("已挂载 · 命中 %d 包", tp.HitPackets)
			} else {
				tproxyBadge = "已挂载 · 0 命中"
				tproxyDesc = "规则已挂载但命中为 0，请确认主路由策略路由是否指向本机"
			}
		} else if tp.Degraded {
			tproxyBadge = "规则已失效"
			tproxyOk = false
			if strings.TrimSpace(tp.Reason) != "" {
				tproxyDesc = tp.Reason
			}
		} else {
			tproxyBadge = "已清理 (旁路)"
			tproxyOk = false
		}
	}

	return []PortHealthItem{
		{
			Name:  fmt.Sprintf("%d (TCP/UDP)", p.DNSPort),
			Desc:  "防污染 DNS · 兼容 RouterOS Netwatch 探活",
			Ok:    dnsOk,
			Badge: ternary(dnsOk, "监听中", "未监听"),
		},
		{
			Name:  fmt.Sprintf("%d (TCP/UDP)", p.MixedPort),
			Desc:  "HTTP/SOCKS5 混合代理口 · 供 Docker 与终端使用",
			Ok:    !p.MixedEnabled || mixedOk,
			Badge: ternary(!p.MixedEnabled, "已关闭", ternary(mixedOk, "监听中", "未监听")),
		},
		{
			Name:  fmt.Sprintf("%d (TCP/UDP)", p.TproxyPort),
			Desc:  "mihomo TProxy 透明代理接收口",
			Ok:    tproxyListen,
			Badge: ternary(tproxyListen, "监听中", "未监听"),
		},
		{
			Name:  "9090 (TCP)",
			Desc:  "mihomo REST 控制器与内置 Zashboard 面板",
			Ok:    ctrlOk,
			Badge: ternary(ctrlOk, "监听中", "未监听"),
		},
		{
			Name:  "net.ipv4.ip_forward",
			Desc:  "Linux 内核 IPv4 转发状态检查",
			Ok:    ipFwd,
			Badge: ternary(ipFwd, "已启用 (1)", "未启用 (0)"),
		},
		{
			Name:  "nftables mihomo_gw",
			Desc:  tproxyDesc,
			Ok:    tproxyOk,
			Badge: tproxyBadge,
		},
	}
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
