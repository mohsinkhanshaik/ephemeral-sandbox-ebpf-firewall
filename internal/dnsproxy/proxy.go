// Package dnsproxy is sbx's filtering DNS proxy. The firewall redirects the
// sandbox's port-53 traffic to it. It answers only names the policy allows,
// adds the addresses in those answers to the firewall before the workload
// sees them, and answers every other name with NXDOMAIN, so DNS cannot be
// used to reach, or to smuggle data to, anything outside the policy.
package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/policy"
)

// Query is one DNS question the sandbox asked.
type Query struct {
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	Proto   string       `json:"proto"`   // udp or tcp
	Verdict string       `json:"verdict"` // allow, deny or audit
	Rcode   int          `json:"rcode"`
	Answers []netip.Addr `json:"answers,omitempty"`
	// Refused are answers the firewall was not opened for (see Config).
	Refused []netip.Addr `json:"refused,omitempty"`
	Err     string       `json:"err,omitempty"`
}

// Config configures a Proxy.
type Config struct {
	Names     []policy.NameRule
	Upstreams []netip.AddrPort
	// Learn opens the firewall for addr on port (0 = any). It runs before
	// the answer is returned, so the workload's connect sees the rule.
	Learn func(addr netip.Addr, port uint16) error
	// BlockPrivate also refuses to open the firewall for private addresses.
	// Loopback, link-local, multicast and cloud metadata addresses are always
	// refused: whoever controls an allowed name controls its answers, and
	// must not be able to point it at the host or its credentials. An IP rule
	// can still allow such an address.
	BlockPrivate bool
	// OnQuery is called for every query, after it is answered.
	OnQuery func(Query)
	// AuditOnly forwards every name; unmatched ones are reported as "audit".
	AuditOnly bool
	// Timeout bounds each upstream attempt (default 3s).
	Timeout time.Duration
}

// Proxy listens on loopback, UDP and TCP on the same port.
type Proxy struct {
	cfg   Config
	port  uint16
	udp   []net.PacketConn
	tcp   []net.Listener
	has6  bool
	wg    sync.WaitGroup
	slots chan struct{} // UDP queries being answered
	conns chan struct{} // TCP connections open

	ctx    context.Context // ends when the proxy is closed
	cancel context.CancelFunc

	mu      sync.Mutex
	learned map[learnKey]bool
}

type learnKey struct {
	addr netip.Addr
	port uint16
}

// Listen binds 127.0.0.1 and, if available, [::1] on one free port.
func Listen(cfg Config) (*Proxy, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("dns proxy: no upstream resolvers")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	p := &Proxy{cfg: cfg, learned: map[learnKey]bool{}, slots: make(chan struct{}, 128), conns: make(chan struct{}, 64)}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		u, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("dns proxy: %w", err)
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		t, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			u.Close()
			lastErr = err
			continue
		}
		p.port = uint16(port)
		p.udp = append(p.udp, u)
		p.tcp = append(p.tcp, t)
		// IPv6 loopback is optional (hosts without IPv6).
		if u6, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
			if t6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err == nil {
				p.udp = append(p.udp, u6)
				p.tcp = append(p.tcp, t6)
				p.has6 = true
			} else {
				u6.Close()
			}
		}
		return p, nil
	}
	return nil, fmt.Errorf("dns proxy: no free port for both UDP and TCP: %w", lastErr)
}

// Port is the port the proxy listens on.
func (p *Proxy) Port() uint16 { return p.port }

// HasIPv6 reports whether the proxy also listens on [::1].
func (p *Proxy) HasIPv6() bool { return p.has6 }

// Serve starts answering queries; it returns at once.
func (p *Proxy) Serve() {
	for _, u := range p.udp {
		p.wg.Add(1)
		go p.serveUDP(u)
	}
	for _, t := range p.tcp {
		p.wg.Add(1)
		go p.serveTCP(t)
	}
}

// Close stops the listeners, abandons queries that still wait for an
// upstream, and returns when nothing is running any more.
func (p *Proxy) Close() error {
	p.cancel()
	var errs []error
	for _, u := range p.udp {
		errs = append(errs, u.Close())
	}
	for _, t := range p.tcp {
		errs = append(errs, t.Close())
	}
	p.wg.Wait()
	return errors.Join(errs...)
}

func (p *Proxy) serveUDP(conn net.PacketConn) {
	defer p.wg.Done()
	for {
		buf := make([]byte, 65535)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.slots <- struct{}{}
		p.wg.Add(1)
		go func(msg []byte) {
			defer func() { <-p.slots; p.wg.Done() }()
			if out := p.Handle(p.ctx, msg, "udp"); out != nil {
				_, _ = conn.WriteTo(out, from)
			}
		}(buf[:n])
	}
}

func (p *Proxy) serveTCP(l net.Listener) {
	defer p.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// The proxy runs outside the sandbox's limits, so it needs its own.
		select {
		case p.conns <- struct{}{}:
		default:
			c.Close()
			continue
		}
		p.wg.Add(1)
		go func() {
			defer func() { <-p.conns; p.wg.Done() }()
			defer c.Close()
			defer context.AfterFunc(p.ctx, func() { c.Close() })()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				msg, err := readTCP(c)
				if err != nil {
					return
				}
				out := p.Handle(p.ctx, msg, "tcp")
				if out == nil || writeTCP(c, out) != nil {
					return
				}
			}
		}()
	}
}

func readTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeTCP(w io.Writer, msg []byte) error {
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	copy(out[2:], msg)
	_, err := w.Write(out)
	return err
}

// ports returns the ports the policy allows for name, or nil if none.
func (p *Proxy) ports(name string) []uint16 {
	var out []uint16
	seen := map[uint16]bool{}
	for _, r := range p.cfg.Names {
		if !r.Matches(name) {
			continue
		}
		if r.Port == 0 {
			return []uint16{0}
		}
		if !seen[r.Port] {
			seen[r.Port] = true
			out = append(out, r.Port)
		}
	}
	return out
}

// Handle answers one query message and returns the response, or nil to stay
// silent (the message was too short to answer).
func (p *Proxy) Handle(ctx context.Context, msg []byte, proto string) []byte {
	if len(msg) < headerLen {
		return nil
	}
	_, q, err := parseQuery(msg)
	if errors.Is(err, errOpcode) {
		p.report(Query{Proto: proto, Verdict: "deny", Rcode: rcodeNotImp, Err: err.Error()})
		return reply(msg, question{}, rcodeNotImp)
	}
	if err != nil {
		p.report(Query{Proto: proto, Verdict: "deny", Rcode: rcodeFormErr, Err: "malformed query"})
		return reply(msg, question{}, rcodeFormErr)
	}
	qr := Query{Name: q.name, Type: typeName(q.qtype), Proto: proto, Verdict: "allow"}
	ports := p.ports(q.name)
	if ports == nil {
		if !p.cfg.AuditOnly {
			qr.Verdict, qr.Rcode = "deny", rcodeNXDomain
			p.report(qr)
			return reply(msg, q, rcodeNXDomain)
		}
		qr.Verdict = "audit"
	}

	resp, err := p.forward(ctx, msg, proto)
	if err != nil {
		qr.Rcode, qr.Err = rcodeServFail, err.Error()
		p.report(qr)
		return reply(msg, q, rcodeServFail)
	}
	addrs, rcode, err := answersTo(resp, q)
	qr.Rcode, qr.Answers = rcode, addrs
	if err != nil {
		qr.Rcode, qr.Err = rcodeServFail, "upstream: "+err.Error()
		p.report(qr)
		return reply(msg, q, rcodeServFail)
	}
	if ports != nil {
		for _, a := range addrs {
			if p.refused(a) {
				qr.Refused = append(qr.Refused, a)
				continue
			}
			for _, port := range ports {
				if err := p.learn(a, port); err != nil {
					qr.Rcode, qr.Err = rcodeServFail, "open firewall: "+err.Error()
					p.report(qr)
					return reply(msg, q, rcodeServFail)
				}
			}
		}
	}
	p.report(qr)
	return resp
}

// metadata services outside the link-local range.
var metadataAddrs = map[netip.Addr]bool{
	netip.MustParseAddr("fd00:ec2::254"):   true, // AWS
	netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud
	netip.MustParseAddr("168.63.129.16"):   true, // Azure
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (p *Proxy) refused(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || metadataAddrs[a] ||
		(a.Is4() && a.As4()[0] == 0) || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	return p.cfg.BlockPrivate && (a.IsPrivate() || cgnat.Contains(a))
}

func (p *Proxy) learn(a netip.Addr, port uint16) error {
	if p.cfg.Learn == nil {
		return nil
	}
	k := learnKey{a, port}
	p.mu.Lock()
	done := p.learned[k]
	p.mu.Unlock()
	if done {
		return nil
	}
	if err := p.cfg.Learn(a, port); err != nil {
		return err
	}
	p.mu.Lock()
	p.learned[k] = true
	p.mu.Unlock()
	return nil
}

func (p *Proxy) report(q Query) {
	if p.cfg.OnQuery != nil {
		p.cfg.OnQuery(q)
	}
}

// forward sends msg to each upstream in turn until one answers.
func (p *Proxy) forward(ctx context.Context, msg []byte, proto string) ([]byte, error) {
	var errs []error
	for _, up := range p.cfg.Upstreams {
		var resp []byte
		var err error
		if proto == "tcp" {
			resp, err = p.forwardTCP(ctx, up, msg)
		} else {
			resp, err = p.forwardUDP(ctx, up, msg)
		}
		if err == nil {
			return resp, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", up, err))
	}
	return nil, errors.Join(errs...)
}

func (p *Proxy) forwardUDP(ctx context.Context, up netip.AddrPort, msg []byte) ([]byte, error) {
	d := net.Dialer{Timeout: p.cfg.Timeout}
	c, err := d.DialContext(ctx, "udp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	_ = c.SetDeadline(time.Now().Add(p.cfg.Timeout))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// Ignore stray datagrams that are not the answer to this query.
		if n >= headerLen && buf[0] == msg[0] && buf[1] == msg[1] && buf[2]&0x80 != 0 {
			return buf[:n], nil
		}
	}
}

func (p *Proxy) forwardTCP(ctx context.Context, up netip.AddrPort, msg []byte) ([]byte, error) {
	d := net.Dialer{Timeout: p.cfg.Timeout}
	c, err := d.DialContext(ctx, "tcp", up.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	_ = c.SetDeadline(time.Now().Add(p.cfg.Timeout))
	if err := writeTCP(c, msg); err != nil {
		return nil, err
	}
	return readTCP(c)
}
