package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// NameRule allows egress to whatever addresses a DNS name resolves to while
// the sandbox runs, optionally on one port. The names are enforced by sbx's
// DNS proxy: only matching names resolve, and the addresses in their answers
// are added to the firewall before the answer reaches the workload.
type NameRule struct {
	// Pattern is a lower-case name without the trailing dot. "*.example.com"
	// matches any name below example.com (not example.com itself).
	Pattern string
	Port    uint16 // 0 = any port
}

func (n NameRule) String() string {
	port := "*"
	if n.Port != 0 {
		port = strconv.Itoa(int(n.Port))
	}
	return n.Pattern + ":" + port
}

// Matches reports whether a queried name (any case, trailing dot optional)
// falls under the rule.
func (n NameRule) Matches(name string) bool {
	name = CanonicalName(name)
	if rest, ok := strings.CutPrefix(n.Pattern, "*."); ok {
		return strings.HasSuffix(name, "."+rest)
	}
	return name == n.Pattern
}

// CanonicalName lower-cases a DNS name and drops the trailing dot.
func CanonicalName(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// IsNamePattern reports whether an --allow value is a name rule, which only
// the DNS proxy can enforce: a wildcard ("*.example.com:443") or an exact name
// marked as one ("name:api.example.com:443").
func IsNamePattern(s string) bool {
	s = strings.TrimSpace(s)
	_, marked := cutNamePrefix(s)
	return marked || strings.HasPrefix(s, "*.")
}

// cutNamePrefix removes "name:". "name:443" is not marked: that is a host
// called "name".
func cutNamePrefix(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "name:")
	if !ok {
		return s, false
	}
	if _, err := parsePort(rest); err == nil {
		return s, false
	}
	return rest, true
}

// ParseName parses "NAME[:PORT]" or "*.SUFFIX[:PORT]"; ":*" means any port.
func ParseName(s string) (NameRule, error) {
	s, _ = cutNamePrefix(strings.TrimSpace(s))
	host, port, err := splitPort(s)
	if err != nil {
		return NameRule{}, fmt.Errorf("name rule %q: %w", s, err)
	}
	host = CanonicalName(host)
	check := strings.TrimPrefix(host, "*.")
	if err := validName(check); err != nil {
		return NameRule{}, fmt.Errorf("name rule %q: %w", s, err)
	}
	if strings.Contains(check, "*") {
		return NameRule{}, fmt.Errorf("name rule %q: only a leading \"*.\" wildcard is supported", s)
	}
	if host != check && !strings.Contains(check, ".") {
		return NameRule{}, fmt.Errorf("name rule %q: a wildcard needs at least two labels after it (*.example.com)", s)
	}
	return NameRule{Pattern: host, Port: port}, nil
}

func validName(n string) error {
	if n == "" {
		return errors.New("empty name")
	}
	if len(n) > 253 {
		return errors.New("name longer than 253 characters")
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid label %q", label)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '*') {
				return fmt.Errorf("invalid character %q", c)
			}
		}
	}
	return nil
}

// ParsePolicy reads a policy file like ParseReader, but also accepts
// name rules ("*.example.com:443", "name:api.example.com:443"), which it
// returns separately.
func ParsePolicy(r io.Reader, name string, resolve Resolver) ([]Rule, []NameRule, error) {
	var rules []Rule
	var names []NameRule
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
		if IsNamePattern(text) {
			n, err := ParseName(text)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s:%d: %w", name, line, err))
				continue
			}
			names = append(names, n)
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
		return nil, nil, err
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return rules, names, nil
}
