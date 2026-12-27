package firewall

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Device access bits, BPF_DEVCG_ACC_*.
const (
	accMknod = 1
	accRead  = 2
	accWrite = 4

	devBlock = 1
	devChar  = 2

	anyMinor = ^uint32(0)
)

// Device allows access to one device node, or to every minor of a major.
type Device struct {
	Block        bool
	Major, Minor uint32
	Access       uint32
}

func char(major, minor uint32) Device {
	return Device{Major: major, Minor: minor, Access: accMknod | accRead | accWrite}
}

// DefaultDevices are the nodes ordinary programs need, the same set
// container runtimes allow. Disks, /dev/mem, /dev/kvm, GPUs, input devices
// and the rest need an explicit rule.
func DefaultDevices() []Device {
	out := []Device{
		char(1, 3), char(1, 5), char(1, 7), char(1, 8), char(1, 9), // null zero full random urandom
		char(5, 0), char(5, 2), // tty ptmx
	}
	for major := uint32(136); major < 144; major++ { // pseudo-terminals
		out = append(out, char(major, anyMinor))
	}
	return out
}

// StdioDevices allows the device nodes behind sbx's own stdin, stdout and
// stderr, such as a serial console, so that /dev/stdout keeps working.
func StdioDevices() []Device {
	var out []Device
	for fd := 0; fd <= 2; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR {
			out = append(out, Device{Major: unix.Major(st.Rdev), Minor: unix.Minor(st.Rdev), Access: accRead | accWrite})
		}
	}
	return out
}

// ParseDevice parses an --allow-device value: PATH[:ACCESS], where PATH may
// be a glob (/dev/dri/*) and ACCESS is any of "rw" (the default is both).
func ParseDevice(s string) ([]Device, error) {
	p, mode, found := strings.Cut(s, ":")
	access := uint32(accRead | accWrite)
	if found {
		access = 0
		for _, c := range mode {
			switch c {
			case 'r':
				access |= accRead
			case 'w':
				access |= accWrite
			default:
				return nil, fmt.Errorf("device %q: access %q is not a combination of r and w", s, mode)
			}
		}
		if access == 0 {
			return nil, fmt.Errorf("device %q: empty access", s)
		}
	}
	paths, err := filepath.Glob(p)
	if err != nil {
		return nil, fmt.Errorf("device %q: %w", s, err)
	}
	var out []Device
	for _, p := range paths {
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			return nil, fmt.Errorf("device %s: %w", p, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFCHR, unix.S_IFBLK:
			out = append(out, Device{Block: st.Mode&unix.S_IFMT == unix.S_IFBLK,
				Major: unix.Major(st.Rdev), Minor: unix.Minor(st.Rdev), Access: access})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("device %q: no such device node", s)
	}
	return out, nil
}

func (fw *Firewall) allowDevice(d Device) error {
	k := firewallDevKey{Type: devChar, Major: d.Major, Minor: d.Minor}
	if d.Block {
		k.Type = devBlock
	}
	var have uint32
	if err := fw.objs.AllowDev.Lookup(k, &have); err == nil {
		d.Access |= have
	}
	if err := fw.objs.AllowDev.Put(k, d.Access); err != nil {
		return fmt.Errorf("allow device %d:%d: %w", d.Major, d.Minor, err)
	}
	return nil
}
