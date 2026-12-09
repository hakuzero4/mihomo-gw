package tproxy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRulesTextSupportsHostOutputAndTrailingNewline(t *testing.T) {
	mgr := NewManager(true, 7896)
	txt := mgr.RulesText()
	if !strings.HasSuffix(txt, "\n") {
		t.Fatalf("RulesText must end with trailing newline for nftables lexer compatibility")
	}
	for _, want := range []string{
		"240.0.0.0/4",
		"meta nfproto != ipv4 return",
		"meta mark 0xff return",
		`iifname "lo" meta mark 0x1 meta l4proto { tcp, udp } counter tproxy ip to :7896 accept`,
		`meta l4proto { tcp, udp } counter tproxy ip to :7896 meta mark set 0x1 accept`,
		`meta l4proto { tcp, udp } counter meta mark set 0x1 accept`,
		"chain output {",
		"type route hook output priority mangle; policy accept;",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q in RulesText:\n%s", want, txt)
		}
	}
}

func TestParseNftTableOutput(t *testing.T) {
	sample := `table inet mihomo_gw {
	set lan_v4 {
		type ipv4_addr
		flags interval
		elements = { 10.0.0.0/8 }
	}

	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		meta nfproto != ipv4 return
		meta mark 0xff return
		iifname "lo" meta mark 0x1 meta l4proto { tcp, udp } counter packets 12 bytes 1024 tproxy ip to :7896 accept
		fib daddr type { local, broadcast, multicast, anycast } return
		ip daddr @lan_v4 return
		meta l4proto { tcp, udp } counter packets 100 bytes 8000 tproxy ip to :7896 meta mark set 0x1 accept
	}

	chain output {
		type route hook output priority mangle; policy accept;
		meta l4proto { tcp, udp } counter packets 50 bytes 4000 meta mark set 0x1 accept
	}
}`
	ok, pkts, bytes := ParseNftTableOutput(sample)
	if !ok {
		t.Fatalf("expected ParseNftTableOutput ok=true")
	}
	// Must only sum tproxy rules (12 + 100 = 112), excluding output chain mark counter (50).
	if pkts != 112 || bytes != 9024 {
		t.Fatalf("unexpected hit counters: pkts=%d bytes=%d (want 112, 9024)", pkts, bytes)
	}

	if okEmpty, _, _ := ParseNftTableOutput("table inet other { chain input {} }"); okEmpty {
		t.Fatalf("expected false when prerouting/tproxy rules are missing")
	}
}

func TestCheckIPRuleAndRouteOutput(t *testing.T) {
	rules := `0:	from all lookup local
32765:	from all fwmark 0x1 lookup 100
32766:	from all lookup main`
	if !CheckIPRuleOutput(rules) {
		t.Fatalf("expected CheckIPRuleOutput true")
	}
	if CheckIPRuleOutput("32766:\tfrom all lookup main\n") {
		t.Fatalf("expected CheckIPRuleOutput false when fwmark 0x1 rule is missing")
	}

	routes := "local default dev lo table 100 scope host\n"
	if !CheckIPRouteTable100Output(routes) {
		t.Fatalf("expected CheckIPRouteTable100Output true")
	}
	if !CheckIPRouteTable100Output("local 0.0.0.0/0 dev lo scope host\n") {
		t.Fatalf("expected CheckIPRouteTable100Output true for 0.0.0.0/0")
	}
	if CheckIPRouteTable100Output("") {
		t.Fatalf("expected CheckIPRouteTable100Output false for empty table")
	}
}

func TestManagerLiveProbeStates(t *testing.T) {
	// Isolated mode must never probe kernel.
	isoMgr := NewManager(false, 7896)
	isoMgr.probeFn = func() probeResult {
		t.Fatalf("probeFn should not run when ENABLE_TPROXY=false")
		return probeResult{}
	}
	isoSt := isoMgr.StatusFresh()
	if isoSt.Enabled || isoSt.Degraded || isoSt.Active {
		t.Fatalf("unexpected isolated status: %+v", isoSt)
	}

	// Enabled mode: transitions across active (0 hits -> hits), degraded, recovered, and intentional flush.
	mgr := NewManager(true, 7896)
	var changes []string
	mgr.SetOnStateChange(func(level, msg string) {
		changes = append(changes, level+":"+msg)
	})

	cur := probeResult{tablePresent: true, rulePresent: true, routePresent: true, hitPackets: 0, hitBytes: 0, liveRules: "table inet mihomo_gw {}"}
	mgr.probeFn = func() probeResult { return cur }

	st := mgr.StatusFresh()
	if !st.Active || st.Degraded || !st.TablePresent || !st.RulePresent || !st.RoutePresent || st.HitPackets != 0 {
		t.Fatalf("expected active 0-hit status, got %+v", st)
	}

	cur.hitPackets = 42
	cur.hitBytes = 12345
	st = mgr.StatusFresh()
	if !st.Active || st.HitPackets != 42 || st.HitBytes != 12345 || st.ModeLabel != "规则已挂载" {
		t.Fatalf("expected active 42-hit status, got %+v", st)
	}

	// Simulate kernel rules dropped externally.
	cur.tablePresent = false
	cur.liveRules = ""
	st = mgr.StatusFresh()
	if st.Active || !st.Degraded || st.ModeLabel != "规则已失效" || !strings.Contains(st.Reason, "nftables") {
		t.Fatalf("expected degraded status with nftables reason, got %+v", st)
	}
	if len(changes) != 1 || !strings.HasPrefix(changes[0], "ERROR:") {
		t.Fatalf("expected 1 ERROR transition log, got %v", changes)
	}

	// Missing ip rule only also degrades.
	cur.tablePresent = true
	cur.rulePresent = false
	st = mgr.StatusFresh()
	if st.Active || !st.Degraded || !strings.Contains(st.Reason, "ip rule") {
		t.Fatalf("expected degraded status for missing ip rule, got %+v", st)
	}

	// Recovery triggers INFO transition.
	cur.rulePresent = true
	st = mgr.StatusFresh()
	if !st.Active || st.Degraded {
		t.Fatalf("expected recovered active status, got %+v", st)
	}
	if len(changes) != 2 || !strings.HasPrefix(changes[1], "INFO:") {
		t.Fatalf("expected INFO recovery log, got %v", changes)
	}

	// Intentional flush clears desired flag so missing rules report bypass instead of degraded.
	mgr.mu.Lock()
	mgr.desired = false
	mgr.mu.Unlock()
	cur.tablePresent = false
	cur.rulePresent = false
	cur.routePresent = false
	st = mgr.StatusFresh()
	if st.Active || st.Degraded || st.ModeLabel != "已清理（直连旁路）" {
		t.Fatalf("expected intentional bypass status, got %+v", st)
	}
}

func TestWatchdogAutoRecoveryAndGuards(t *testing.T) {
	mgr := NewManager(true, 7896)
	cur := probeResult{tablePresent: true, rulePresent: true, routePresent: true, liveRules: "table inet mihomo_gw {}"}
	ready := true
	var applyErr error
	applyCalls := 0
	var logs []string

	mgr.probeFn = func() probeResult { return cur }
	mgr.SetReadyCheck(func() bool { return ready })
	mgr.applyFn = func() error {
		applyCalls++
		if applyErr != nil {
			return applyErr
		}
		cur.tablePresent = true
		cur.rulePresent = true
		cur.routePresent = true
		cur.liveRules = "table inet mihomo_gw {}"
		return nil
	}
	mgr.SetOnStateChange(func(level, msg string) {
		logs = append(logs, level+":"+msg)
	})

	ctx, cancel := context.WithCancel(context.Background())
	mgr.StartWatchdog(ctx, time.Hour)
	defer cancel()

	// 1. Rules drop while desired=true & ready=true -> should auto-recover.
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.Local)
	cur.tablePresent = false
	cur.liveRules = ""
	mgr.WatchdogTick(t0)

	if applyCalls != 1 {
		t.Fatalf("expected 1 apply call during auto-recovery, got %d", applyCalls)
	}
	st := mgr.StatusFresh()
	if !st.Active || st.Degraded || !st.AutoHealEnabled || st.HealCount != 1 || st.LastHealedAt != "12:00:00" {
		t.Fatalf("unexpected status after auto-recovery: %+v", st)
	}
	foundWarnRecover := false
	for _, l := range logs {
		if strings.HasPrefix(l, "WARN:TProxy rules auto-recovered (#1)") {
			foundWarnRecover = true
		}
	}
	if !foundWarnRecover {
		t.Fatalf("expected WARN auto-recovery log, got %v", logs)
	}

	// 2. When not ready, watchdog must NOT reapply rules.
	ready = false
	cur.rulePresent = false
	mgr.WatchdogTick(t0.Add(20 * time.Second))
	if applyCalls != 1 {
		t.Fatalf("expected applyCalls to remain 1 when not ready, got %d", applyCalls)
	}
	st = mgr.StatusFresh()
	if st.LastHealError == "" {
		t.Fatalf("expected LastHealError when ready check fails")
	}

	// 3. Apply failure triggers exponential backoff and resets on subsequent success.
	ready = true
	applyErr = fmt.Errorf("mock nft failure")
	t1 := t0.Add(30 * time.Second)
	mgr.WatchdogTick(t1)
	if applyCalls != 2 {
		t.Fatalf("expected applyCalls=2 on retry, got %d", applyCalls)
	}
	// Backoff is 15s -> tick at +5s must be skipped.
	mgr.WatchdogTick(t1.Add(5 * time.Second))
	if applyCalls != 2 {
		t.Fatalf("expected backoff to skip retry at +5s, got %d", applyCalls)
	}
	// After backoff expires (+16s) and error clears, recovery succeeds and resets streak.
	applyErr = nil
	mgr.WatchdogTick(t1.Add(16 * time.Second))
	if applyCalls != 3 {
		t.Fatalf("expected applyCalls=3 after backoff, got %d", applyCalls)
	}
	st = mgr.StatusFresh()
	if !st.Active || st.HealCount != 2 || st.LastHealError != "" {
		t.Fatalf("unexpected status after second recovery: %+v", st)
	}

	// 4. Intentional Flush sets desired=false -> watchdog must NOT recover.
	mgr.mu.Lock()
	mgr.desired = false
	mgr.mu.Unlock()
	cur.tablePresent = false
	cur.rulePresent = false
	cur.routePresent = false
	mgr.WatchdogTick(t1.Add(40 * time.Second))
	if applyCalls != 3 {
		t.Fatalf("expected watchdog not to recover after manual Flush, got %d", applyCalls)
	}
}
