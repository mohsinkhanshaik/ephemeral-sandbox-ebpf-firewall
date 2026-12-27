//go:build linux

// Package harden runs inside a new sandbox, between clone and the workload's
// execve. The sbx binary re-executes itself as the sandbox's first process
// (already inside the sandbox cgroup, so the firewall applies), and Main:
//
//  1. makes every mount private, so nothing below propagates to the host
//  2. optionally makes the whole host filesystem read-only (the workspace
//     stays writable)
//  3. makes /sys (including the cgroup hierarchy) read-only, so even a root
//     workload cannot move itself out of the firewalled cgroup
//  4. hides the host's /run behind an empty one: it holds the control sockets
//     of systemd, D-Bus, Docker and others, and a read-only mount does not stop
//     anyone from connecting to them
//  5. mounts a fresh /proc for the sandbox's PID namespace (host processes
//     are invisible), with the parts that change or expose the kernel
//     read-only or hidden
//  6. gives the sandbox a private /dev/shm and its own hostname
//  7. drops capabilities from the bounding set, clears supplementary
//     groups and switches to the target user
//  8. sets no_new_privs, so setuid binaries and file capabilities cannot
//     regain privileges
//  9. installs a seccomp filter
//  10. marks every inherited file descriptor above stderr close-on-exec, and
//     execs the workload
package harden

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Arg is the argv[1] that makes sbx act as the sandbox init.
const Arg = "__sbx-init"

// EnvConfig carries the JSON Config from the parent; it is removed from the
// environment before the workload starts.
const EnvConfig = "_SBX_INIT_CONFIG"

// Config is what the init needs to know.
type Config struct {
	Hostname string `json:"hostname"`
	UID      int    `json:"uid"` // -1 = stay root
	GID      int    `json:"gid"`
	Workdir  string `json:"workdir"`
	ReadOnly bool   `json:"read_only"`
	// KeepCaps lists the capabilities left in the bounding set. They only
	// matter for a root workload; a non-root workload ends up with none.
	KeepCaps []int `json:"keep_caps"`
	Seccomp  bool  `json:"seccomp"`
	// PrivateRun replaces /run with an empty tmpfs.
	PrivateRun bool `json:"private_run"`
	// Mask lists host files to hide (bind-mount /dev/null over), if present.
	Mask []string `json:"mask,omitempty"`
}

// ResolverSockets are local resolver sockets that would let a workload
// resolve names without DNS packets (systemd-resolved's varlink API used by
// nss-resolve, and nscd). They are masked when names are enforced by the DNS
// proxy, so lookups fall back to plain DNS.
var ResolverSockets = []string{
	"/run/systemd/resolve/io.systemd.Resolve",
	"/run/nscd/socket",
	"/var/run/nscd/socket",
	"/run/dbus/system_bus_socket", // org.freedesktop.resolve1, Avahi
	"/run/avahi-daemon/socket",
}

// ControlSockets give whoever can connect to them control over the host, or
// something close to it. Those below /run are covered by PrivateRun.
var ControlSockets = []string{
	"/var/snap/lxd/common/lxd/unix.socket",
	"/var/lib/lxd/unix.socket",
	"/var/lib/incus/unix.socket",
	"/var/lib/docker.sock",
	"/var/lib/kubelet/pod-resources/kubelet.sock",
}

// procReadOnly and procHidden are the parts of /proc that a PID namespace
// does not separate from the host.
var (
	procReadOnly = []string{"/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus", "/proc/fs"}
	procHidden   = []string{"/proc/kcore", "/proc/keys", "/proc/timer_list", "/proc/sched_debug", "/proc/kpagecount", "/proc/kpageflags", "/proc/kpagecgroup"}
)

// DefaultRootCaps is what a root workload keeps: enough for package managers
// and ordinary file ownership work, nothing that reaches the kernel or the
// host (no SYS_ADMIN, BPF, NET_ADMIN, SYS_PTRACE, SYS_MODULE, MKNOD...).
var DefaultRootCaps = []int{
	unix.CAP_CHOWN, unix.CAP_DAC_OVERRIDE, unix.CAP_FOWNER, unix.CAP_FSETID,
	unix.CAP_KILL, unix.CAP_SETGID, unix.CAP_SETUID, unix.CAP_SETPCAP,
	unix.CAP_NET_BIND_SERVICE, unix.CAP_NET_RAW, unix.CAP_SYS_CHROOT, unix.CAP_AUDIT_WRITE,
}

// Env encodes cfg for the child's environment.
func (c Config) Env() (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return EnvConfig + "=" + string(b), nil
}

// Main is the sandbox init. It only returns on failure; the caller exits
// with code 125 (an sbx error, as opposed to the workload's own code).
// The calling goroutine must be locked to the main OS thread, because
// several of the steps (bounding set, no_new_privs, seccomp) are per-thread
// and must be in effect on the thread that calls execve.
func Main(argv []string) error {
	if len(argv) == 0 {
		return errors.New("no command")
	}
	raw := os.Getenv(EnvConfig)
	if raw == "" {
		return errors.New(EnvConfig + " is not set")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	if err := os.Unsetenv(EnvConfig); err != nil {
		return err
	}
	if err := setupMounts(cfg); err != nil {
		return err
	}
	if cfg.Hostname != "" {
		if err := unix.Sethostname([]byte(cfg.Hostname)); err != nil {
			return fmt.Errorf("set hostname: %w", err)
		}
	}
	if err := dropBoundingSet(cfg.KeepCaps); err != nil {
		return err
	}
	if err := switchUser(cfg.UID, cfg.GID); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if cfg.Seccomp {
		if err := InstallSeccomp(); err != nil {
			return err
		}
	}

	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	// Descriptors sbx inherited (a shell's "exec 5<secrets") are not the
	// workload's business.
	if err := closeOnExecFrom(3); err != nil {
		return err
	}
	err = syscall.Exec(path, argv, os.Environ())
	return fmt.Errorf("exec %s: %w", path, err)
}

func setupMounts(cfg Config) error {
	// Private first: nothing done in this namespace may reach the host.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if cfg.ReadOnly {
		if err := setReadOnly("/", true); err != nil {
			return fmt.Errorf("read-only root: %w", err)
		}
		if cfg.Workdir != "" {
			if err := unix.MountSetattr(-1, cfg.Workdir, 0, &unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY}); err != nil {
				return fmt.Errorf("keep workspace writable: %w", err)
			}
		}
	}
	if err := setReadOnly("/sys", true); err != nil {
		return fmt.Errorf("read-only /sys: %w", err)
	}
	for _, p := range cfg.Mask {
		if err := hide(p); err != nil {
			return err
		}
	}
	if cfg.PrivateRun {
		if err := privateRun(cfg.Workdir); err != nil {
			return err
		}
	}

	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	for _, p := range procHidden {
		if err := hide(p); err != nil {
			return err
		}
	}
	for _, p := range procReadOnly {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := unix.Mount(p, p, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", p, err)
		}
		if err := setReadOnly(p, false); err != nil {
			return fmt.Errorf("read-only %s: %w", p, err)
		}
	}

	if err := privatePTYs(); err != nil {
		return err
	}
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() {
		if err := unix.Mount("tmpfs", "/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
			return fmt.Errorf("mount private /dev/shm: %w", err)
		}
	}
	return nil
}

// privatePTYs gives the sandbox its own pseudo-terminals. In the host's
// /dev/pts a root workload could read and type into everybody's terminals.
// The sandbox's own stdin and stdout stay as they are.
func privatePTYs() error {
	if fi, err := os.Stat("/dev/pts"); err != nil || !fi.IsDir() {
		return nil
	}
	const flags = unix.MS_NOSUID | unix.MS_NOEXEC
	err := unix.Mount("devpts", "/dev/pts", "devpts", flags, "newinstance,ptmxmode=0666,mode=0620,gid=5")
	if err != nil {
		return fmt.Errorf("mount private /dev/pts: %w", err)
	}
	if fi, err := os.Lstat("/dev/ptmx"); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return nil // already a link to pts/ptmx
	}
	if err := unix.Mount("/dev/pts/ptmx", "/dev/ptmx", "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("private /dev/ptmx: %w", err)
	}
	return nil
}

// hide covers a file with /dev/null, if it exists.
func hide(p string) error {
	fi, err := os.Lstat(p)
	if err != nil || fi.IsDir() {
		return nil
	}
	if err := unix.Mount("/dev/null", p, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("mask %s: %w", p, err)
	}
	return nil
}

// privateRun mounts an empty tmpfs over /run (and /var/run, where that is a
// directory of its own) and puts back the little that programs need from it.
func privateRun(workdir string) error {
	// Usually a symlink into /run/systemd/resolve.
	resolv, _ := filepath.EvalSymlinks("/etc/resolv.conf")
	for _, dir := range []string{"/run", "/var/run"} {
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
			continue
		}
		keep := map[string][]byte{}
		if below(resolv, dir) {
			if b, err := os.ReadFile(resolv); err == nil {
				keep[resolv] = b
			}
		}
		// Links out of /run, such as NixOS' /run/current-system.
		links := map[string]string{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("read %s: %w", dir, err)
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if to, err := os.Readlink(p); err == nil && filepath.IsAbs(to) && !below(to, dir) {
				links[p] = to
			}
		}
		work := -1
		if below(workdir, dir) {
			if work, err = unix.Open(workdir, unix.O_PATH|unix.O_CLOEXEC, 0); err != nil {
				return fmt.Errorf("open workspace: %w", err)
			}
		}

		if err := unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755,size=16m"); err != nil {
			return fmt.Errorf("mount private %s: %w", dir, err)
		}
		if err := os.Mkdir(filepath.Join(dir, "lock"), 0o755); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(dir, "lock"), 0o777|os.ModeSticky); err != nil {
			return err
		}
		for p, b := range keep {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				return err
			}
		}
		for p, to := range links {
			if err := os.Symlink(to, p); err != nil {
				return err
			}
		}
		if work >= 0 {
			if err := os.MkdirAll(workdir, 0o755); err != nil {
				return err
			}
			err := unix.Mount("/proc/self/fd/"+strconv.Itoa(work), workdir, "", unix.MS_BIND, "")
			unix.Close(work)
			if err != nil {
				return fmt.Errorf("keep workspace in %s: %w", dir, err)
			}
			if err := os.Chdir(workdir); err != nil {
				return err
			}
		}
	}
	return nil
}

func below(p, dir string) bool { return p != "" && strings.HasPrefix(p, dir+"/") }

// closeOnExecFrom marks every descriptor from first on close-on-exec. (They
// are not closed: the Go runtime still uses some of them.)
func closeOnExecFrom(first uint) error {
	err := unix.CloseRange(first, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC)
	if err == nil {
		return nil
	}
	// CLOSE_RANGE_CLOEXEC needs Linux 5.11.
	entries, rerr := os.ReadDir("/proc/self/fd")
	if rerr != nil {
		return fmt.Errorf("close inherited descriptors: %w", errors.Join(err, rerr))
	}
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd >= int(first) {
			unix.CloseOnExec(fd)
		}
	}
	return nil
}

// setReadOnly makes the mount at path (and, if recursive, everything below
// it) read-only. It needs mount_setattr (Linux 5.12+) for the recursive case
// and falls back to a bind remount otherwise.
func setReadOnly(path string, recursive bool) error {
	flags := 0
	if recursive {
		flags = unix.AT_RECURSIVE
	}
	err := unix.MountSetattr(-1, path, uint(flags), &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
	if err == nil || !errors.Is(err, unix.ENOSYS) || recursive {
		return err
	}
	return unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "")
}

func dropBoundingSet(keep []int) error {
	last := lastCap()
	kept := make(map[int]bool, len(keep))
	for _, c := range keep {
		kept[c] = true
	}
	for c := 0; c <= last; c++ {
		if kept[c] {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			if errors.Is(err, unix.EINVAL) {
				break // past the kernel's last capability
			}
			return fmt.Errorf("drop capability %d: %w", c, err)
		}
	}
	return nil
}

func lastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			return n
		}
	}
	return unix.CAP_LAST_CAP
}

// switchUser drops supplementary groups (sudo leaves root's group 0 there)
// and changes to uid/gid. uid < 0 keeps root.
func switchUser(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if uid < 0 {
		return nil
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	// A credential change clears the parent-death signal; restore it so the
	// workload still dies with sbx. (Go's own exec sets it after the
	// credential change in the same way.)
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("set parent-death signal: %w", err)
	}
	return nil
}
