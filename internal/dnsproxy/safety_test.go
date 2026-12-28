package dnsproxy

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// rr appends a resource record; owner and any name in rdata are uncompressed.
func rr(msg []byte, owner string, typ uint16, rdata []byte) []byte {
	msg = append(msg, wireName(owner)...)
	msg = binary.BigEndian.AppendUint16(msg, typ)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 60)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	binary.BigEndian.PutUint16(msg[6:], binary.BigEndian.Uint16(msg[6:])+1)
	return append(msg, rdata...)
}

func wireName(n string) []byte {
	q := query(0, n, typeA)
	return q[headerLen : len(q)-4]
}

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func TestOnlyAnswersToTheQuestionCount(t *testing.T) {
	q := query(1, "api.example.com", typeA)
	_, qq, _ := parseQuery(q)
	r := answer(q) // no records yet
	r = rr(r, "edge.cdn.net", typeA, ip("192.0.2.2"))
	r = rr(r, "Alias.example.net", typeCNAME, wireName("edge.cdn.net"))
	r = rr(r, "api.example.com", typeCNAME, wireName("alias.example.net"))
	r = rr(r, "bank.example.org", typeA, ip("192.0.2.66")) // nobody asked
	addrs, _, err := answersTo(r, qq)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "192.0.2.2" {
		t.Fatalf("addrs = %v, %v", addrs, err)
	}
	if _, _, err := answersTo(answer(query(1, "other.example.com", typeA), netip.MustParseAddr("192.0.2.1")), qq); err == nil {
		t.Fatal("an answer to another question was accepted")
	}
	// Aliases that point at each other must end.
	loop := rr(rr(answer(q), "api.example.com", typeCNAME, wireName("b.example.com")), "b.example.com", typeCNAME, wireName("api.example.com"))
	if addrs, _, err := answersTo(loop, qq); err != nil || len(addrs) != 0 {
		t.Fatalf("loop: %v %v", addrs, err)
	}
}

// The single label "evil.example" below com is not a name below example.com.
func TestDotInsideALabel(t *testing.T) {
	up := startUpstream(t)
	p, rec := newProxy(t, up, false, "*.example.com")
	m := query(1, "x", typeA)[:headerLen]
	for _, l := range []string{"evil.example", "com"} {
		m = append(append(m, byte(len(l))), l...)
	}
	m = append(m, 0, 0, 1, 0, 1)
	if resp := p.Handle(context.Background(), m, "udp"); rcode(resp) != rcodeNXDomain || up.count() != 0 {
		t.Fatalf("forwarded: %+v", rec.queries)
	}
	if n := rec.queries[0].Name; n != `evil\046example.com` {
		t.Fatalf("name = %q", n)
	}
}

func TestOnlyStandardQueries(t *testing.T) {
	up := startUpstream(t)
	p, _ := newProxy(t, up, false, "example.com")
	for _, opcode := range []byte{1, 2, 4, 5} { // IQUERY STATUS NOTIFY UPDATE
		q := query(9, "example.com", typeA)
		q[2] |= opcode << 3
		if resp := p.Handle(context.Background(), q, "udp"); rcode(resp) != rcodeNotImp {
			t.Errorf("opcode %d: rcode %d", opcode, rcode(resp))
		}
	}
	if up.count() != 0 {
		t.Fatal("forwarded")
	}
}

func TestRefusedAddresses(t *testing.T) {
	p := &Proxy{}
	for _, a := range []string{"127.0.0.1", "127.9.9.9", "0.0.0.0", "0.1.2.3", "169.254.169.254", "224.0.0.1", "255.255.255.255",
		"::1", "::", "fe80::1", "ff02::1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16"} {
		if !p.refused(netip.MustParseAddr(a)) {
			t.Errorf("%s must not be opened by a name", a)
		}
	}
	for _, a := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd12::1"} {
		if p.refused(netip.MustParseAddr(a)) {
			t.Errorf("%s refused by default; internal names must keep working", a)
		}
		if !(&Proxy{cfg: Config{BlockPrivate: true}}).refused(netip.MustParseAddr(a)) {
			t.Errorf("%s not refused with BlockPrivate", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "2606:4700::1111"} {
		if (&Proxy{cfg: Config{BlockPrivate: true}}).refused(netip.MustParseAddr(a)) {
			t.Errorf("%s refused", a)
		}
	}
}

func TestCloseDoesNotWaitForUpstreams(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	up := &upstream{addr: netip.MustParseAddrPort(silent.LocalAddr().String())}
	p, _ := newProxy(t, up, false, "a.example.com")
	p.cfg.Timeout = 30 * time.Second
	p.Serve()
	addr := net.JoinHostPort("127.0.0.1", itoa(p.Port()))
	c, _ := net.Dial("udp", addr)
	defer c.Close()
	c.Write(query(1, "a.example.com", typeA))
	idle, _ := net.Dial("tcp", addr)
	defer idle.Close()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	p.Close()
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %s", d)
	}
}

func TestConnectionsAreLimited(t *testing.T) {
	p, _ := newProxy(t, startUpstream(t), false, "a.example.com")
	p.Serve()
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i := 0; i < cap(p.conns)+20; i++ {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(p.Port())))
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	last := open[len(open)-1]
	last.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := last.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("connection over the limit was kept: %v", err)
	}
}

func itoa(p uint16) string {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), p).String()[len("0.0.0.0:"):]
}

// A name in the question that points at bytes outside it is refused: it would
// mean something else in the reply.
func TestQuestionWithPointerIsRefused(t *testing.T) {
	plain := query(1, "a.example.com", typeA)
	after := append(append([]byte{}, plain[:headerLen]...), 0xC0, headerLen+6, 0, typeA, 0, 1)
	after = append(after, wireName("a.example.com")...)
	header := append(append([]byte{}, plain[:headerLen]...), 0xC0, 6, 0, typeA, 0, 1)
	partly := append(append([]byte{}, plain[:headerLen]...), 1, 'a', 0xC0, headerLen+8, 0, typeA, 0, 1)
	partly = append(partly, wireName("example.com")...)
	for name, q := range map[string][]byte{"after the question": after, "into the header": header, "after a label": partly} {
		if _, _, err := parseQuery(q); err == nil {
			t.Errorf("pointer %s was accepted", name)
		}
	}
	if _, q, err := parseQuery(plain); err != nil || q.name != "a.example.com" {
		t.Errorf("a plain query was refused: %v", err)
	}
}

// Whatever the bytes, the parsers must not panic, and must agree on what a
// query asks.
func FuzzWire(f *testing.F) {
	q := query(1, "www.example.com", typeA)
	f.Add(q, answer(q, netip.MustParseAddr("192.0.2.1")))
	f.Add(append(append([]byte{}, q[:headerLen]...), 0xC0, headerLen+6, 0, typeA, 0, 1, 1, 'a', 0), []byte{})
	f.Add([]byte{}, rr(answer(q), "www.example.com", typeCNAME, wireName("x.net")))
	f.Fuzz(func(t *testing.T, query, resp []byte) {
		_, qq, err := parseQuery(query)
		if err == nil {
			r := reply(query, qq, rcodeNXDomain)
			if r[2]&0x80 == 0 || len(r) > len(query) {
				t.Fatalf("bad reply %x", r)
			}
			if _, _, err := answersTo(r, qq); err != nil {
				t.Fatalf("own reply rejected: %v", err)
			}
		}
		_, _, _ = answersTo(resp, qq)
	})
}
