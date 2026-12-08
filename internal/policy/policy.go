// Package policy parses egress allow rules and encodes them into the layout
// the eBPF LPM tries expect. It is pure Go and builds on any platform.
package policy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Rule allows egress to an IPv4 or IPv6 prefix, optionally on a single port.
type Rule struct {
	Net  netip.Prefix
	Port uint16 // 0 = any port
}

// Is6 reports whether the rule is for IPv6.
func (r Rule) Is6() bool { return r.Net.Addr().Is6() }

func (r Rule) String() string {
	port := "*"
	if r.Port != 0 {
		port = strconv.Itoa(int(r.Port))
	}
	if r.Is6() {
		return "[" + r.Net.String() + "]:" + port
	}
	return r.Net.String() + ":" + port
}

// Resolver looks up the addresses of a hostname.
type Resolver func(host string) ([]netip.Addr, error)

// SystemResolver resolves with the host's resolver.
func SystemResolver(host string) ([]netip.Addr, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// Parse turns one --allow value into rules. Accepted forms:
//
//	1.1.1.1                 single host, any port
//	1.1.1.1:443             single host, one port
//	10.0.0.0/8              prefix, any port
//	10.0.0.0/8:5432         prefix, one port
//	2001:db8::1             IPv6 host, any port
//	2001:db8::/32           IPv6 prefix, any port
//	[2001:db8::1]:443       IPv6 host, one port
//	[2001:db8::/32]:443     IPv6 prefix, one port
//	example.com:443         hostname (A and AAAA), resolved once at sandbox start
//
// ":*" may be used for "any port" in every form.
func Parse(s string, resolve Resolver) ([]Rule, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty rule")
	}
	host, port, err := splitPort(s)
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", s, err)
	}

	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", s, err)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("rule %q: IPv4-mapped prefixes need at least /96", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return []Rule{{Net: p.Masked(), Port: port}}, nil
	}

	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return nil, fmt.Errorf("rule %q: IPv6 zones are not supported", s)
		}
		a = a.Unmap()
		return []Rule{{Net: netip.PrefixFrom(a, a.BitLen()), Port: port}}, nil
	}
	if strings.Contains(host, ":") {
		return nil, fmt.Errorf("rule %q: invalid IPv6 address", s)
	}

	if resolve == nil {
		return nil, fmt.Errorf("rule %q: hostnames need a resolver", s)
	}
	addrs, err := resolve(host)
	if err != nil {
		return nil, fmt.Errorf("rule %q: resolve: %w", s, err)
	}
	var rules []Rule
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.Zone() != "" || seen[a] {
			continue
		}
		seen[a] = true
		rules = append(rules, Rule{Net: netip.PrefixFrom(a, a.BitLen()), Port: port})
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("rule %q: no addresses found", s)
	}
	return rules, nil
}

// splitPort splits "host[:port]", "[v6][:port]" or a bare IPv6 literal.
func splitPort(s string) (string, uint16, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", 0, errors.New("missing ]")
		}
		host, rest := s[1:end], s[end+1:]
		if rest == "" {
			return host, 0, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, fmt.Errorf("unexpected %q after ]", rest)
		}
		p, err := parsePort(rest[1:])
		return host, p, err
	}
	if strings.Count(s, ":") > 1 {
		// A bare IPv6 address or prefix; use [addr]:port for a port.
		return s, 0, nil
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0, nil
	}
	p, err := parsePort(s[i+1:])
	return s[:i], p, err
}

func parsePort(p string) (uint16, error) {
	if p == "*" {
		return 0, nil
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	return uint16(n), nil
}

// ParseFile reads rules from a file: one --allow value per line, with blank
// lines and "#" comments ignored.
func ParseFile(path string, resolve Resolver) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseReader(f, path, resolve)
}

// ParseReader is ParseFile on an open reader; name is used in errors. Every
// bad line is reported, not just the first.
func ParseReader(r io.Reader, name string, resolve Resolver) ([]Rule, error) {
	var rules []Rule
	var errs []error
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		rs, err := Parse(text, resolve)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s:%d: %w", name, line, err))
			continue
		}
		rules = append(rules, rs...)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return rules, nil
}

// Loopback allows all of 127.0.0.0/8.
func Loopback() Rule {
	return Rule{Net: netip.MustParsePrefix("127.0.0.0/8")}
}

// Loopback6 allows ::1.
func Loopback6() Rule {
	return Rule{Net: netip.MustParsePrefix("::1/128")}
}

// ParseResolvConf returns a port-53 rule for every nameserver.
func ParseResolvConf(r io.Reader) ([]Rule, error) {
	var rules []Rule
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		rules = append(rules, Rule{Net: netip.PrefixFrom(a, a.BitLen()), Port: 53})
	}
	return rules, sc.Err()
}

// Key mirrors struct lpm_key in bpf/firewall.bpf.c.
type Key struct {
	Prefixlen uint32
	Port      uint16 // network byte order
	Addr      uint32 // network byte order
}

// Key encodes an IPv4 rule for the LPM trie.
func (r Rule) Key() Key {
	return Key{
		Prefixlen: 32 + uint32(r.Net.Bits()),
		Port:      Htons(r.Port),
		Addr:      AddrToKernel(r.Net.Addr()),
	}
}

// Key6 mirrors struct lpm_key6 in bpf/firewall.bpf.c.
type Key6 struct {
	Prefixlen uint32
	Port      uint16 // network byte order
	Addr      [4]uint32
}

// Key6 encodes an IPv6 rule for the LPM trie.
func (r Rule) Key6() Key6 {
	return Key6{
		Prefixlen: 32 + uint32(r.Net.Bits()),
		Port:      Htons(r.Port),
		Addr:      Addr6ToKernel(r.Net.Addr()),
	}
}

// Htons converts a host-order port to the value the kernel stores in memory.
func Htons(p uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], p)
	return binary.NativeEndian.Uint16(b[:])
}

// Ntohs is the inverse of Htons.
func Ntohs(p uint16) uint16 {
	var b [2]byte
	binary.NativeEndian.PutUint16(b[:], p)
	return binary.BigEndian.Uint16(b[:])
}

// AddrToKernel encodes an IPv4 address as a network-order uint32.
func AddrToKernel(a netip.Addr) uint32 {
	b := a.As4()
	return binary.NativeEndian.Uint32(b[:])
}

// AddrFromKernel decodes a network-order uint32 into an address.
func AddrFromKernel(v uint32) netip.Addr {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// Addr6ToKernel encodes an IPv6 address as four network-order uint32s.
func Addr6ToKernel(a netip.Addr) [4]uint32 {
	b := a.As16()
	var out [4]uint32
	for i := range out {
		out[i] = binary.NativeEndian.Uint32(b[i*4:])
	}
	return out
}

// Addr6FromKernel decodes four network-order uint32s into an address.
func Addr6FromKernel(v [4]uint32) netip.Addr {
	var b [16]byte
	for i := range v {
		binary.NativeEndian.PutUint32(b[i*4:], v[i])
	}
	return netip.AddrFrom16(b)
}
