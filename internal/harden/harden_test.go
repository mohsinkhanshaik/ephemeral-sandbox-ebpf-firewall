//go:build linux && (amd64 || arm64)

package harden

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const childEnv = "SBX_HARDEN_TEST_CHILD"

// TestMain doubles as the child process for TestSeccompInChild: the filter
// has to be installed in a fresh process because it can never be removed.
func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		runtime.LockOSThread()
		os.Exit(seccompChild())
	}
	os.Exit(m.Run())
}

func seccompChild() int {
	if err := InstallSeccomp(); err != nil {
		fmt.Println("install:", err)
		return 2
	}
	fails := 0
	check := func(name string, got, want error) {
		if !errors.Is(got, want) {
			fmt.Printf("FAIL %s: got %v, want %v\n", name, got, want)
			fails++
		}
	}
	check("unshare(CLONE_NEWUSER)", unix.Unshare(unix.CLONE_NEWUSER), unix.EPERM)
	check("unshare(CLONE_NEWNET)", unix.Unshare(unix.CLONE_NEWNET), unix.EPERM)
	_, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_SESSION_KEYRING, false)
	check("keyctl", err, unix.EPERM)
	_, _, e := unix.Syscall(unix.SYS_BPF, 0, 0, 0)
	check("bpf", e, unix.EPERM)
	_, _, e = unix.Syscall(unix.SYS_PERF_EVENT_OPEN, 0, 0, 0)
	check("perf_event_open", e, unix.EPERM)
	check("mount", unix.Mount("none", "/mnt", "tmpfs", 0, ""), unix.EPERM)
	_, _, e = unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
	check("clone3", e, unix.ENOSYS)
	_, _, e = unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
	check("io_uring_setup", e, unix.ENOSYS)

	for _, f := range []int{unix.AF_PACKET, unix.AF_VSOCK, unix.AF_ALG, unix.AF_XDP, unix.AF_BLUETOOTH} {
		_, err := unix.Socket(f, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		check(fmt.Sprintf("socket family %d", f), err, unix.EAFNOSUPPORT)
	}
	_, err = unix.Socket(unix.AF_INET, unix.SOCK_PACKET|unix.SOCK_NONBLOCK, 0)
	check("SOCK_PACKET", err, unix.EAFNOSUPPORT)
	for _, f := range []int{unix.AF_UNIX, unix.AF_INET, unix.AF_NETLINK} {
		fd, err := unix.Socket(f, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		check(fmt.Sprintf("socket family %d", f), err, nil)
		unix.Close(fd)
	}
	check("TIOCSTI", unix.IoctlSetPointerInt(0, unix.TIOCSTI, 'x'), unix.EPERM)
	check("TIOCLINUX", unix.IoctlSetPointerInt(0, unix.TIOCLINUX, 0), unix.EPERM)

	// Ordinary process creation and exec keep working...
	if err := exec.Command("true").Run(); err != nil {
		fmt.Println("FAIL fork+exec true:", err)
		fails++
	}
	// ...but not into new namespaces.
	cmd := exec.Command("true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}
	check("clone(CLONE_NEWUSER)", cmd.Run(), unix.EPERM)

	status, _ := os.ReadFile("/proc/self/status")
	if !strings.Contains(string(status), "NoNewPrivs:\t1") {
		fmt.Println("FAIL no_new_privs not set")
		fails++
	}
	if fails > 0 {
		return 1
	}
	fmt.Println("ok")
	return 0
}

func TestSeccompInChild(t *testing.T) {
	// Sanity: without the filter, an unprivileged user namespace is normally
	// allowed, so EPERM in the child really comes from seccomp.
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ok") {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

func TestFilterShape(t *testing.T) {
	f, err := Filter()
	if err != nil {
		t.Fatal(err)
	}
	if len(f) < 10 || len(f) > 200 {
		t.Fatalf("unexpected filter length %d", len(f))
	}
	// First instruction loads the arch; the program ends in three returns.
	if f[0].Code != bpfLD|bpfW|bpfABS || f[0].K != offArch {
		t.Fatalf("first insn = %+v", f[0])
	}
	for _, in := range f[len(f)-3:] {
		if in.Code != bpfRET|bpfK {
			t.Fatalf("tail insn = %+v", in)
		}
	}
	if f[len(f)-1].K != retKillProcess {
		t.Fatal("foreign arch must kill")
	}
}

func TestAssembleRejectsBadJumps(t *testing.T) {
	if _, err := assemble([]insn{{code: bpfJMP | bpfJEQ, jt: "nowhere"}}); err == nil {
		t.Fatal("unknown label accepted")
	}
	p := []insn{{code: bpfJMP | bpfJEQ, jt: "far"}}
	for i := 0; i < 300; i++ {
		p = append(p, stmt(bpfRET|bpfK, retAllow))
	}
	p = append(p, insn{code: bpfRET | bpfK, label: "far"})
	if _, err := assemble(p); err == nil {
		t.Fatal("out-of-range jump accepted")
	}
}

func TestConfigEnvRoundTrip(t *testing.T) {
	c := Config{Hostname: "sbx-1", UID: 65534, GID: 65534, Workdir: "/tmp/w", ReadOnly: true, KeepCaps: DefaultRootCaps, Seccomp: true}
	kv, err := c.Env()
	if err != nil {
		t.Fatal(err)
	}
	name, val, _ := strings.Cut(kv, "=")
	var back Config
	if name != EnvConfig || json.Unmarshal([]byte(val), &back) != nil || back.Hostname != "sbx-1" || len(back.KeepCaps) != len(DefaultRootCaps) {
		t.Fatalf("round trip: %q -> %+v", kv, back)
	}
}

func TestDefaultRootCapsExcludeDangerous(t *testing.T) {
	for _, c := range DefaultRootCaps {
		switch c {
		case unix.CAP_SYS_ADMIN, unix.CAP_BPF, unix.CAP_PERFMON, unix.CAP_NET_ADMIN, unix.CAP_SYS_PTRACE,
			unix.CAP_SYS_MODULE, unix.CAP_MKNOD, unix.CAP_SYS_RAWIO, unix.CAP_DAC_READ_SEARCH, unix.CAP_SETFCAP:
			t.Errorf("capability %d must not be kept", c)
		}
	}
}

func TestMainRejectsMissingConfig(t *testing.T) {
	t.Setenv(EnvConfig, "")
	if err := Main([]string{"true"}); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv(EnvConfig, "{bad")
	if err := Main([]string{"true"}); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("err = %v", err)
	}
}

func TestCloseOnExecFrom(t *testing.T) {
	// Leave the test binary's own descriptors alone: look only at a high one.
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	const high = 500
	if err := unix.Dup2(p[0], high); err != nil {
		t.Skip(err)
	}
	defer unix.Close(high)
	if err := closeOnExecFrom(high); err != nil {
		t.Fatal(err)
	}
	if fl, err := unix.FcntlInt(high, unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC == 0 {
		t.Fatalf("flags %x, %v", fl, err)
	}
	if fl, _ := unix.FcntlInt(uintptr(p[0]), unix.F_GETFD, 0); fl&unix.FD_CLOEXEC != 0 {
		t.Fatal("a descriptor below the limit was changed")
	}
}
