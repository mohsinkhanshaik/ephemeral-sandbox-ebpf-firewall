package policy

import (
	"strings"
	"testing"
)

func TestParseName(t *testing.T) {
	for in, want := range map[string]NameRule{
		"api.github.com:443":          {"api.github.com", 443},
		"API.GitHub.com.":             {"api.github.com", 0},
		"*.githubusercontent.com:443": {"*.githubusercontent.com", 443},
		"*.example.com:*":             {"*.example.com", 0},
		"_dmarc.example.com":          {"_dmarc.example.com", 0},
		"name:api.github.com:443":     {"api.github.com", 443},
		"name:443":                    {"name", 443},
	} {
		got, err := ParseName(in)
		if err != nil || got != want {
			t.Errorf("ParseName(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "*.com", "a.*.com", "**.a.com", "bad name.com", "a..b", "x.com:0", "x.com:70000",
		strings.Repeat("a", 64) + ".com"} {
		if _, err := ParseName(in); err == nil {
			t.Errorf("ParseName(%q) accepted", in)
		}
	}
}

func TestNameMatches(t *testing.T) {
	exact := NameRule{Pattern: "api.github.com"}
	wild := NameRule{Pattern: "*.github.com"}
	cases := []struct {
		r    NameRule
		name string
		want bool
	}{
		{exact, "api.github.com", true},
		{exact, "API.GITHUB.COM.", true},
		{exact, "x.api.github.com", false},
		{exact, "github.com", false},
		{wild, "api.github.com", true},
		{wild, "a.b.github.com.", true},
		{wild, "github.com", false},
		{wild, "evilgithub.com", false},
		{wild, "github.com.evil.net", false},
	}
	for _, c := range cases {
		if got := c.r.Matches(c.name); got != c.want {
			t.Errorf("%s.Matches(%q) = %v", c.r, c.name, got)
		}
	}
}

func TestParsePolicyMixed(t *testing.T) {
	in := "10.0.0.1:443\n*.example.com:443  # CDN\n\n[2001:db8::1]:80\n"
	rules, names, err := ParsePolicy(strings.NewReader(in), "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || len(names) != 1 || names[0] != (NameRule{"*.example.com", 443}) {
		t.Fatalf("rules=%v names=%v", rules, names)
	}
	_, _, err = ParsePolicy(strings.NewReader("*.com\n1.2.3.4:x\n"), "p", nil)
	if err == nil || !strings.Contains(err.Error(), "p:1") || !strings.Contains(err.Error(), "p:2") {
		t.Fatalf("want both bad lines reported, got %v", err)
	}
}

func TestIsNamePattern(t *testing.T) {
	for in, want := range map[string]bool{
		"*.example.com:443": true, "name:api.example.com:443": true, "name:api.example.com": true,
		"api.example.com:443": false, "name:443": false, "name:*": false, "1.1.1.1:443": false, "2001:db8::1": false,
	} {
		if got := IsNamePattern(in); got != want {
			t.Errorf("IsNamePattern(%q) = %v", in, got)
		}
	}
}

func FuzzPolicy(f *testing.F) {
	for _, s := range []string{"1.1.1.1:443", "[2001:db8::/32]:443", "*.a.com:*", "name:x.y:1", "::ffff:1.2.3.4/100"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if n, err := ParseName(s); err == nil {
			// What we print can be read back.
			if back, err := ParseName(n.String()); err != nil || back != n {
				t.Fatalf("%q -> %v -> %v, %v", s, n, back, err)
			}
		}
		rules, err := Parse(s, nil)
		if err != nil {
			return
		}
		for _, r := range rules {
			back, err := Parse(r.String(), nil)
			if err != nil || len(back) != 1 || back[0] != r {
				t.Fatalf("%q -> %v -> %v, %v", s, r, back, err)
			}
			if r.Is6() {
				r.Key6()
			} else {
				r.Key()
			}
		}
	})
}
