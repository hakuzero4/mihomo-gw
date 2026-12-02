package tproxy

import (
	"strings"
	"testing"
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
		`iifname "lo" meta mark 0x1 meta l4proto { tcp, udp } tproxy ip to :7896 accept`,
		"chain output {",
		"type route hook output priority mangle; policy accept;",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q in RulesText:\n%s", want, txt)
		}
	}
}
