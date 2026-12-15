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
//  4. mounts a fresh /proc for the sandbox's PID namespace (host processes
//     are invisible), with /proc/sys and /proc/sysrq-trigger read-only
//  5. gives the sandbox a private /dev/shm and its own hostname
//  6. drops capabilities from the bounding set, clears supplementary
//     groups and switches to the target user
//  7. sets no_new_privs, so setuid binaries and file capabilities cannot
//     regain privileges
//  8. installs a seccomp filter
//  9. execs the workload
package harden

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
}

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
		fi, err := os.Lstat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		if err := unix.Mount("/dev/null", p, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("mask %s: %w", p, err)
		}
	}

	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	for _, p := range []string{"/proc/sys", "/proc/sysrq-trigger"} {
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

	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() {
		if err := unix.Mount("tmpfs", "/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
			return fmt.Errorf("mount private /dev/shm: %w", err)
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
