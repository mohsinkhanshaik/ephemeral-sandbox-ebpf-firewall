package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/dnsproxy"
	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/policy"
)

func TestPolicyFileRoundTrip(t *testing.T) {
	var n nameLog
	n.add(dnsproxy.Query{Name: "api.example.com", Answers: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}})
	n.add(dnsproxy.Query{Name: "unused.example.com", Answers: []netip.Addr{netip.MustParseAddr("192.0.2.9")}})
	out := n.policyFile([]string{"sh", "-c", "evil\n1.2.3.4"}, []deniedDest{
		{Dst: "192.0.2.1:443", Proto: "tcp"}, {Dst: "[2001:db8::1]:443", Proto: "tcp"},
		{Dst: "198.51.100.7:22", Proto: "tcp"}, {Dst: "[2001:db8::2]:53", Proto: "udp"},
		{Dst: "api.example.com", Proto: "dns"}, {Dst: "unused.example.com", Proto: "dns"},
		{Dst: "192.0.2.5:0", Proto: "icmp"},
	})
	rules, names, err := policy.ParsePolicy(strings.NewReader(out), "p", nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.String())
	}
	for _, r := range names {
		got = append(got, r.String())
	}
	if g := strings.Join(got, " "); g != "198.51.100.7/32:22 [2001:db8::2/128]:53 api.example.com:443" {
		t.Fatalf("rules %q\n%s", g, out)
	}
	if !strings.Contains(out, "# looked up, but never connected to: unused.example.com\n") || !strings.Contains(out, "# not covered: icmp") {
		t.Fatalf("notes missing:\n%s", out)
	}
}

func TestLogLimiter(t *testing.T) {
	l := newLogLimiter(10, 5)
	now := time.Now()
	n := 0
	for i := 0; i < 100; i++ {
		if l.allow(now) {
			n++
		}
	}
	if n != 10 || l.count() != 90 {
		t.Fatalf("%d allowed, %d skipped", n, l.count())
	}
	if !l.allow(now.Add(time.Second)) {
		t.Fatal("did not refill")
	}
}

func TestPrintable(t *testing.T) {
	if got := printable([]string{"echo", "a b", "\x1b[2J", ""}); got != `echo "a b" "\x1b[2J" ""` {
		t.Fatalf("got %s", got)
	}
}
