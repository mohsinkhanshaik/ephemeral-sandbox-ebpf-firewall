//go:build linux && (amd64 || arm64)

package harden

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SeccompSupported reports whether this architecture has a seccomp filter.
const SeccompSupported = true

// The seccomp filter is a denylist aimed at the ways a sandboxed process could
// undo the sandbox or attack the kernel, not at ordinary programs:
//
//   - eBPF and perf (detach or tamper with the firewall programs)
//   - mount APIs, pivot_root, unshare/setns and namespace flags on clone
//     (escape the mount, PID or network view; new user namespaces are a large
//     kernel attack surface)
//   - kernel modules, kexec, reboot, swap, clock and accounting control
//   - keyrings, userfaultfd, open_by_handle_at, fanotify
//   - sockets other than unix, IPv4, IPv6 and netlink. The firewall hooks see
//     IP traffic only: a packet socket (AF_PACKET, or the old SOCK_PACKET
//     type) writes whole frames to the network card, and a vsock talks to the
//     hypervisor, both past the firewall
//   - TIOCSTI and TIOCLINUX, which type into the terminal sbx was started
//     from, as if the user had
//
// clone3 and io_uring return ENOSYS rather than EPERM, so libc and runtimes
// fall back to clone and ordinary I/O, as they do on older kernels.
// Syscalls from a foreign ABI (x32, or a mismatched audit arch) kill the
// process, so the filter cannot be sidestepped through a second syscall table.

// Classic BPF opcodes.
const (
	bpfLD   = 0x00
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJMP  = 0x05
	bpfJEQ  = 0x10
	bpfJGE  = 0x30
	bpfJSET = 0x40
	bpfK    = 0x00
	bpfRET  = 0x06
	bpfALU  = 0x04
	bpfAND  = 0x50

	retAllow       = 0x7fff0000 // SECCOMP_RET_ALLOW
	retErrno       = 0x00050000 // SECCOMP_RET_ERRNO
	retKillProcess = 0x80000000 // SECCOMP_RET_KILL_PROCESS

	offNr   = 0  // struct seccomp_data.nr
	offArch = 4  // .arch
	offArg0 = 16 // .args[0], low 32 bits on little-endian
	offArg1 = 24 // .args[1]; the kernel takes these as 32-bit ints, so the high half does not matter

	// CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET.
	// (CLONE_NEWTIME shares a bit with CSIGNAL in clone(2) and is clone3-only.)
	cloneNamespaces = 0x7E020000
)

// Socket families a sandbox can use; everything else is EAFNOSUPPORT, which
// programs already handle as "not in this kernel".
var allowedFamilies = []uint32{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK}

const (
	sockTypeMask = 0xf // SOCK_NONBLOCK and SOCK_CLOEXEC are above it
	sockPacket   = 10  // AF_INET + SOCK_PACKET is an alias of AF_PACKET
)

var deniedIoctls = []uint32{unix.TIOCSTI, unix.TIOCLINUX}

var deniedEPERM = []uintptr{
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE,
	unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR,
	unix.SYS_UNSHARE, unix.SYS_SETNS,
	unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
	unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_REBOOT,
	unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_ACCT, unix.SYS_QUOTACTL, unix.SYS_QUOTACTL_FD,
	unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_CLOCK_ADJTIME, unix.SYS_ADJTIMEX,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_USERFAULTFD, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_LOOKUP_DCOOKIE,
	unix.SYS_FANOTIFY_INIT, unix.SYS_SYSLOG, unix.SYS_VHANGUP,
}

var deniedENOSYS = []uintptr{
	unix.SYS_CLONE3,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}

type insn struct {
	code   uint16
	jt, jf string // jump labels; "" = fall through
	k      uint32
	label  string // this instruction's label
}

func stmt(code uint16, k uint32) insn { return insn{code: code, k: k} }

// Filter returns the seccomp program for this architecture.
func Filter() ([]unix.SockFilter, error) {
	if auditArch == 0 {
		return nil, fmt.Errorf("seccomp: unsupported architecture %s", runtime.GOARCH)
	}
	var p []insn
	p = append(p,
		stmt(bpfLD|bpfW|bpfABS, offArch),
		insn{code: bpfJMP | bpfJEQ | bpfK, k: auditArch, jf: "kill"},
		stmt(bpfLD|bpfW|bpfABS, offNr),
	)
	if foreignABIBit != 0 {
		p = append(p, insn{code: bpfJMP | bpfJGE | bpfK, k: foreignABIBit, jt: "kill"})
	}
	for _, nr := range append(append([]uintptr(nil), deniedEPERM...), archDenied...) {
		p = append(p, insn{code: bpfJMP | bpfJEQ | bpfK, k: uint32(nr), jt: "eperm"})
	}
	for _, nr := range deniedENOSYS {
		p = append(p, insn{code: bpfJMP | bpfJEQ | bpfK, k: uint32(nr), jt: "enosys"})
	}
	p = append(p,
		insn{code: bpfJMP | bpfJEQ | bpfK, k: uint32(unix.SYS_CLONE), jt: "clone"},
		insn{code: bpfJMP | bpfJEQ | bpfK, k: uint32(unix.SYS_SOCKET), jt: "socket"},
		insn{code: bpfJMP | bpfJEQ | bpfK, k: uint32(unix.SYS_IOCTL), jt: "ioctl"},
		stmt(bpfRET|bpfK, retAllow),

		insn{code: bpfLD | bpfW | bpfABS, k: offArg1, label: "ioctl"},
	)
	for _, nr := range deniedIoctls {
		p = append(p, insn{code: bpfJMP | bpfJEQ | bpfK, k: nr, jt: "eperm"})
	}
	p = append(p,
		stmt(bpfRET|bpfK, retAllow),

		insn{code: bpfLD | bpfW | bpfABS, k: offArg1, label: "socket"},
		stmt(bpfALU|bpfAND|bpfK, sockTypeMask),
		insn{code: bpfJMP | bpfJEQ | bpfK, k: sockPacket, jt: "family"},
		stmt(bpfLD|bpfW|bpfABS, offArg0),
	)
	for _, f := range allowedFamilies {
		p = append(p, insn{code: bpfJMP | bpfJEQ | bpfK, k: f, jt: "allow"})
	}
	p = append(p,
		insn{code: bpfRET | bpfK, k: retErrno | uint32(unix.EAFNOSUPPORT), label: "family"},

		insn{code: bpfLD | bpfW | bpfABS, k: offArg0, label: "clone"},
		insn{code: bpfJMP | bpfJSET | bpfK, k: cloneNamespaces, jt: "eperm"},
		insn{code: bpfRET | bpfK, k: retAllow, label: "allow"},
		insn{code: bpfRET | bpfK, k: retErrno | uint32(unix.EPERM), label: "eperm"},
		insn{code: bpfRET | bpfK, k: retErrno | uint32(unix.ENOSYS), label: "enosys"},
		insn{code: bpfRET | bpfK, k: retKillProcess, label: "kill"},
	)
	return assemble(p)
}

func assemble(p []insn) ([]unix.SockFilter, error) {
	labels := map[string]int{}
	for i, in := range p {
		if in.label != "" {
			labels[in.label] = i
		}
	}
	jump := func(pc int, label string) (uint8, error) {
		if label == "" {
			return 0, nil
		}
		target, ok := labels[label]
		if !ok {
			return 0, fmt.Errorf("seccomp: unknown label %q", label)
		}
		off := target - pc - 1
		if off < 0 || off > 255 {
			return 0, fmt.Errorf("seccomp: jump to %q out of range (%d)", label, off)
		}
		return uint8(off), nil
	}
	out := make([]unix.SockFilter, len(p))
	for i, in := range p {
		jt, err := jump(i, in.jt)
		if err != nil {
			return nil, err
		}
		jf, err := jump(i, in.jf)
		if err != nil {
			return nil, err
		}
		out[i] = unix.SockFilter{Code: in.code, Jt: jt, Jf: jf, K: in.k}
	}
	return out, nil
}

// InstallSeccomp sets no_new_privs and loads the filter on the calling
// thread, which is inherited across execve. Callers lock the OS thread.
func InstallSeccomp() error {
	filter, err := Filter()
	if err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	err = unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0)
	runtime.KeepAlive(filter)
	if err != nil {
		if errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("load seccomp filter (kernel without CONFIG_SECCOMP_FILTER?): %w", err)
		}
		return fmt.Errorf("load seccomp filter: %w", err)
	}
	return nil
}
