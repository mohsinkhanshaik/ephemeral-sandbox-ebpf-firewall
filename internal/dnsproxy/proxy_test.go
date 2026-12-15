package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/policy"
)

// query builds a DNS query for name/qtype.
func query(id uint16, name string, qtype uint16) []byte {
	m := make([]byte, headerLen)
	binary.BigEndian.PutUint16(m, id)
	m[2] = 0x01 // RD
	binary.BigEndian.PutUint16(m[4:], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(m, qtype), 1)
}

// answer turns a query into a response with the given addresses; the
// answers point back at the question name (compression), as real servers do.
func answer(q []byte, addrs ...netip.Addr) []byte {
	r := append([]byte{}, q...)
	r[2] |= 0x80
	r[3] = 0x80
	binary.BigEndian.PutUint16(r[6:], uint16(len(addrs)))
	for _, a := range addrs {
		typ, data := uint16(typeA), a.AsSlice()
		if a.Is6() {
			typ = typeAAAA
		}
		r = append(r, 0xC0, headerLen) // pointer to the question name
		r = binary.BigEndian.AppendUint16(r, typ)
		r = binary.BigEndian.AppendUint16(r, 1)
		r = binary.BigEndian.AppendUint32(r, 60)
		r = binary.BigEndian.AppendUint16(r, uint16(len(data)))
		r = append(r, data...)
	}
	return r
}

// upstream is a fake resolver on 127.0.0.1 (UDP and TCP) that answers every
// A query with 10.0.0.1 + 10.0.0.2 and AAAA with 2001:db8::1.
type upstream struct {
	addr netip.AddrPort
	mu   sync.Mutex
	hits int
}

func startUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	l, err := net.Listen("tcp4", pc.LocalAddr().String())
	if err != nil {
		t.Skipf("cannot bind TCP on the UDP port: %v", err)
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	u.addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	respond := func(q []byte) []byte {
		u.mu.Lock()
		u.hits++
		u.mu.Unlock()
		_, qq, err := parseQuery(q)
		if err != nil {
			return nil
		}
		if qq.qtype == typeAAAA {
			return answer(q, netip.MustParseAddr("2001:db8::1"))
		}
		return answer(q, netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"))
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := respond(buf[:n]); r != nil {
				pc.WriteTo(r, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCP(c)
				if err == nil {
					writeTCP(c, respond(q))
				}
			}()
		}
	}()
	return u
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits
}

type recorder struct {
	mu      sync.Mutex
	learned []string
	queries []Query
}

func (r *recorder) learn(a netip.Addr, port uint16) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.learned = append(r.learned, netip.AddrPortFrom(a, port).String())
	return nil
}

func (r *recorder) onQuery(q Query) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, q)
}

func newProxy(t *testing.T, up *upstream, audit bool, names ...string) (*Proxy, *recorder) {
	t.Helper()
	var rules []policy.NameRule
	for _, n := range names {
		r, err := policy.ParseName(n)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	rec := &recorder{}
	p, err := Listen(Config{Names: rules, Upstreams: []netip.AddrPort{up.addr}, Learn: rec.learn,
		OnQuery: rec.onQuery, AuditOnly: audit, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, rec
}

func rcode(msg []byte) int { return int(msg[3] & 0x0F) }

func TestAllowedNameIsForwardedAndLearned(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, false, "api.example.com:443")
	q := query(0x1234, "API.Example.com", typeA)
	resp := p.Handle(context.Background(), q, "udp")
	if resp == nil || rcode(resp) != 0 || binary.BigEndian.Uint16(resp) != 0x1234 {
		t.Fatalf("bad response %x", resp)
	}
	want := "10.0.0.1:443 10.0.0.2:443"
	if got := strings.Join(rec.learned, " "); got != want {
		t.Fatalf("learned %q, want %q", got, want)
	}
	// Learned once per address and port.
	p.Handle(context.Background(), q, "udp")
	if len(rec.learned) != 2 {
		t.Fatalf("re-learned: %v", rec.learned)
	}
	if q := rec.queries[0]; q.Verdict != "allow" || q.Name != "api.example.com" || q.Type != "A" || len(q.Answers) != 2 {
		t.Fatalf("query report %+v", q)
	}
}

func TestDeniedNameGetsNXDomainWithoutUpstream(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, false, "api.example.com:443")
	// A typical exfiltration attempt: data encoded in the query name.
	resp := p.Handle(context.Background(), query(7, "c2VjcmV0.evil.example.net", typeTXT), "udp")
	if rcode(resp) != rcodeNXDomain || binary.BigEndian.Uint16(resp) != 7 || resp[2]&0x80 == 0 {
		t.Fatalf("want NXDOMAIN response, got %x", resp)
	}
	if up.count() != 0 {
		t.Fatal("denied query reached the upstream resolver")
	}
	if len(rec.learned) != 0 || rec.queries[0].Verdict != "deny" {
		t.Fatalf("learned=%v queries=%+v", rec.learned, rec.queries)
	}
	// The question is echoed so stub resolvers accept the answer.
	if !strings.Contains(string(resp), "c2VjcmV0") {
		t.Fatal("question not echoed in the NXDOMAIN answer")
	}
}

func TestWildcardAnyPortAndIPv6(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, false, "*.cdn.example.com")
	if resp := p.Handle(context.Background(), query(1, "a.b.cdn.example.com", typeAAAA), "udp"); rcode(resp) != 0 {
		t.Fatalf("rcode %d", rcode(resp))
	}
	if got := strings.Join(rec.learned, " "); got != "[2001:db8::1]:0" {
		t.Fatalf("learned %q", got)
	}
	if resp := p.Handle(context.Background(), query(2, "cdn.example.com", typeA), "udp"); rcode(resp) != rcodeNXDomain {
		t.Fatal("the wildcard matched its own apex")
	}
}

func TestAuditForwardsButDoesNotLearn(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, true, "api.example.com:443")
	resp := p.Handle(context.Background(), query(3, "other.example.org", typeA), "udp")
	if rcode(resp) != 0 || up.count() != 1 {
		t.Fatalf("audit mode should forward: rcode=%d hits=%d", rcode(resp), up.count())
	}
	if len(rec.learned) != 0 || rec.queries[0].Verdict != "audit" {
		t.Fatalf("learned=%v queries=%+v", rec.learned, rec.queries)
	}
}

func TestFailuresBecomeServFail(t *testing.T) {
	up := startUpstream(t)
	p, _ := newProxy(t, up, false, "api.example.com")
	p.cfg.Learn = func(netip.Addr, uint16) error { return errors.New("map full") }
	if resp := p.Handle(context.Background(), query(4, "api.example.com", typeA), "udp"); rcode(resp) != rcodeServFail {
		t.Fatal("a failed firewall update must not hand out the address")
	}

	dead := netip.MustParseAddrPort("127.0.0.1:9") // discard port: nothing answers
	p2, err := Listen(Config{Names: p.cfg.Names, Upstreams: []netip.AddrPort{dead}, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if resp := p2.Handle(context.Background(), query(5, "api.example.com", typeA), "udp"); rcode(resp) != rcodeServFail {
		t.Fatalf("dead upstream: rcode %d", rcode(resp))
	}
}

func TestMalformedQueries(t *testing.T) {
	up := startUpstream(t)
	p, _ := newProxy(t, up, false, "api.example.com")
	if p.Handle(context.Background(), []byte{1, 2, 3}, "udp") != nil {
		t.Error("answered a runt")
	}
	noQuestion := make([]byte, headerLen)
	if resp := p.Handle(context.Background(), noQuestion, "udp"); rcode(resp) != rcodeFormErr {
		t.Errorf("no question: %x", resp)
	}
	loop := query(6, "x", typeA)
	loop[headerLen] = 0xC0
	loop[headerLen+1] = headerLen // a name that points at itself
	if resp := p.Handle(context.Background(), loop, "udp"); rcode(resp) != rcodeFormErr {
		t.Errorf("pointer loop: %x", resp)
	}
	if up.count() != 0 {
		t.Error("malformed queries reached the upstream")
	}
}

func TestServeOverUDPAndTCP(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, false, "api.example.com:443")
	p.Serve()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p.Port())))

	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(query(10, "api.example.com", typeA))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || rcode(buf[:n]) != 0 {
		t.Fatalf("udp: %v %x", err, buf[:n])
	}

	tc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(2 * time.Second))
	for _, q := range [][]byte{query(11, "api.example.com", typeAAAA), query(12, "nope.example.com", typeA)} {
		if err := writeTCP(tc, q); err != nil {
			t.Fatal(err)
		}
	}
	r1, err1 := readTCP(tc)
	r2, err2 := readTCP(tc)
	if err1 != nil || err2 != nil || rcode(r1) != 0 || rcode(r2) != rcodeNXDomain {
		t.Fatalf("tcp: %v %v %x %x", err1, err2, r1, r2)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !strings.Contains(strings.Join(rec.learned, " "), "[2001:db8::1]:443") {
		t.Fatalf("AAAA over TCP not learned: %v", rec.learned)
	}
}

const typeTXT = 16
