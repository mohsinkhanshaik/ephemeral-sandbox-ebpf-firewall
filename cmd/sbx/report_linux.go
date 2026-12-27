package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/dnsproxy"
)

// logLimiter keeps a workload that hammers the firewall from filling the
// disk with log lines. Everything still counts in the summary.
type logLimiter struct {
	mu      sync.Mutex
	burst   float64
	perSec  float64
	tokens  float64
	last    time.Time
	skipped uint64
}

func newLogLimiter(burst, perSec float64) *logLimiter {
	return &logLimiter{burst: burst, perSec: perSec, tokens: burst}
}

func (l *logLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.perSec)
	}
	l.last = now
	if l.tokens < 1 {
		l.skipped++
		return false
	}
	l.tokens--
	return true
}

func (l *logLimiter) count() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.skipped
}

// nameLog remembers which name an address came from, to write policies in
// terms of names.
type nameLog struct {
	mu sync.Mutex
	m  map[netip.Addr]string
}

const maxNamesTracked = 4096

func (n *nameLog) add(q dnsproxy.Query) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[netip.Addr]string{}
	}
	for _, a := range q.Answers {
		if _, ok := n.m[a]; ok || len(n.m) < maxNamesTracked {
			n.m[a] = q.Name // the latest lookup is what the workload used
		}
	}
}

// policyFile turns what an audited run would have been denied into an
// --allow-file that allows exactly that.
func (n *nameLog) policyFile(command []string, denied []deniedDest) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	rules := map[string]bool{}
	notes := map[string]bool{}
	used := map[string]bool{}
	for _, d := range denied {
		switch d.Proto {
		case "tcp", "udp":
			ap, err := netip.ParseAddrPort(d.Dst)
			if err != nil {
				continue
			}
			if name, ok := n.m[ap.Addr()]; ok {
				used[name] = true
				rules[fmt.Sprintf("name:%s:%d", name, ap.Port())] = true
			} else {
				rules[ap.String()] = true
			}
		case "dns":
		default:
			notes[fmt.Sprintf("# not covered: %s to %s", d.Proto, d.Dst)] = true
		}
	}
	for _, d := range denied {
		if d.Proto == "dns" && !used[d.Dst] {
			notes["# looked up, but never connected to: "+d.Dst] = true
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Egress that %s needed, written by sbx --write-policy on %s.\n", printable(command), time.Now().UTC().Format(time.DateOnly))
	b.WriteString("# It allows everything the run tried, wanted or not: review it, then use it with\n# sbx run --allow-file FILE.\n")
	for _, set := range []map[string]bool{rules, notes} {
		lines := make([]string, 0, len(set))
		for l := range set {
			lines = append(lines, l)
		}
		sort.Strings(lines)
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}
