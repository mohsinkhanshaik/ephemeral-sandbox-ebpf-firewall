package firewall

import "testing"

func TestParseDevice(t *testing.T) {
	d, err := ParseDevice("/dev/null")
	if err != nil || len(d) != 1 || d[0].Block || d[0].Major != 1 || d[0].Minor != 3 || d[0].Access != accRead|accWrite {
		t.Fatalf("got %+v, %v", d, err)
	}
	if d, err := ParseDevice("/dev/[nz]*:r"); err != nil || len(d) < 2 || d[0].Access != accRead {
		t.Fatalf("glob: %+v, %v", d, err)
	}
	for _, bad := range []string{"", "/dev/null:", "/dev/null:x", "/dev/does-not-exist", "/etc/passwd", "/dev/[", "/dev"} {
		if d, err := ParseDevice(bad); err == nil {
			t.Errorf("ParseDevice(%q) = %+v", bad, d)
		}
	}
}
