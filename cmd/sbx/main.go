//go:build linux

// Command sbx runs a command in an ephemeral sandbox with an eBPF egress
// firewall.
//
//	sudo sbx run --allow 1.1.1.1:443 --allow-dns --ttl 5m -- curl https://1.1.1.1
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/firewall"
	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/harden"
	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/policy"
	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/sandbox"
)

func init() {
	// The sandbox init must run on the main OS thread: no_new_privs, the
	// capability bounding set and seccomp are per-thread, and the thread that
	// sets them is the one that execs the workload.
	if len(os.Args) > 1 && os.Args[1] == harden.Arg {
		runtime.LockOSThread()
	}
}

var version = "dev"

const usage = `sbx - ephemeral sandboxes with an eBPF egress firewall

Usage:
  sbx run [flags] -- <command> [args...]   run a command in a new sandbox
  sbx check                                check kernel and cgroup support
  sbx version

Run "sbx run -h" for run flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case harden.Arg:
		args := os.Args[2:]
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		err := harden.Main(args)
		fmt.Fprintf(os.Stderr, "sbx: sandbox init: %v\n", err)
		os.Exit(125)
	case "run":
		os.Exit(run(os.Args[2:]))
	case "check":
		os.Exit(check())
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type summary struct {
	Sandbox   string `json:"sandbox"`
	ExitCode  int    `json:"exit_code"`
	Reason    string `json:"reason"`
	Duration  string `json:"duration"`
	AuditOnly bool   `json:"audit_only,omitempty"`
	firewall.Stats
	sandbox.Usage
	// Denied lists the most frequent blocked (or, in audit mode, would-be
	// blocked) destinations: a ready-made starting point for --allow rules.
	Denied []deniedDest `json:"denied,omitempty"`
}

type deniedDest struct {
	Dst   string `json:"dst"`
	Proto string `json:"proto"`
	Count int    `json:"count"`
}

// deniedSet counts distinct denied destinations, bounded so a scanning
// workload cannot grow it without limit.
type deniedSet struct {
	mu sync.Mutex
	m  map[deniedDest]int
}

const maxDeniedTracked = 1024

func (d *deniedSet) add(e firewall.Event) {
	if e.Verdict == "allow" {
		return
	}
	k := deniedDest{Dst: e.Dst, Proto: e.Proto}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[deniedDest]int{}
	}
	if _, ok := d.m[k]; ok || len(d.m) < maxDeniedTracked {
		d.m[k]++
	}
}

func (d *deniedSet) top(n int) []deniedDest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]deniedDest, 0, len(d.m))
	for k, c := range d.m {
		k.Count = c
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Dst < out[j].Dst
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var allows multiFlag
	fs.Var(&allows, "allow", "allow egress to `ADDR[/BITS][:PORT]`, [IPV6[/BITS]]:PORT or HOST:PORT (repeatable)")
	var allowFiles multiFlag
	fs.Var(&allowFiles, "allow-file", "read --allow rules from `FILE`, one per line, # comments (repeatable)")
	auditOnly := fs.Bool("audit-only", false, "do not block anything; log and summarize what would be denied")
	auditLog := fs.String("audit-log", "", "also append egress events and the summary as JSON lines to `FILE`")
	readOnly := fs.Bool("read-only", false, "make the host filesystem read-only inside the sandbox (the workspace stays writable)")
	noSeccomp := fs.Bool("no-seccomp", false, "skip the seccomp filter (e.g. for workloads that need user namespaces)")
	noHarden := fs.Bool("unsafe-no-harden", false, "exec the workload directly, without the in-sandbox hardening (v0.1 behaviour)")
	allowDNS := fs.Bool("allow-dns", false, "allow port 53 to the nameservers in /etc/resolv.conf")
	allowICMP := fs.Bool("allow-icmp", false, "allow ICMP to hosts that are allowed on all ports")
	noLoopback := fs.Bool("no-loopback", false, "also block 127.0.0.0/8 and ::1")
	logAllowed := fs.Bool("log-allowed", false, "log allowed connections, not just denied ones")
	ttl := fs.Duration("ttl", 15*time.Minute, "kill the sandbox after this long")
	mem := fs.String("memory", "512M", "memory limit (cgroup memory.max), empty for none")
	pids := fs.Int("pids", 256, "max processes/threads, 0 for none")
	cpus := fs.Float64("cpus", 1, "CPU limit in cores, 0 for none")
	tmpfs := fs.String("workspace-size", "256m", "size of the tmpfs workspace")
	userSpec := fs.String("user", "nobody", "run as `USER[:GROUP]` or UID[:GID]; \"root\" to keep root")
	var envs multiFlag
	fs.Var(&envs, "env", "set `KEY=VALUE` in the sandbox (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	command := fs.Args()
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "sbx run: missing command (use -- <command> [args...])")
		return 2
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	fail := func(msg string, err error) int {
		log.Error(msg, "err", err)
		return 125
	}

	if os.Geteuid() != 0 {
		return fail("sbx must run as root", errors.New("needs CAP_SYS_ADMIN and CAP_BPF to manage cgroups and attach eBPF"))
	}

	var rules []policy.Rule
	for _, a := range allows {
		r, err := policy.Parse(a, policy.SystemResolver)
		if err != nil {
			return fail("invalid --allow", err)
		}
		rules = append(rules, r...)
	}
	for _, f := range allowFiles {
		r, err := policy.ParseFile(f, policy.SystemResolver)
		if err != nil {
			return fail("invalid --allow-file", err)
		}
		rules = append(rules, r...)
	}
	if *readOnly && *noHarden {
		return fail("invalid flags", errors.New("--read-only needs the sandbox hardening; drop --unsafe-no-harden"))
	}

	// Egress events and the summary go to stderr and, optionally, to a file.
	var auditOut io.Writer = os.Stderr
	if *auditLog != "" {
		f, err := os.OpenFile(*auditLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return fail("open --audit-log", err)
		}
		defer f.Close()
		auditOut = io.MultiWriter(os.Stderr, f)
	}
	elog := slog.New(slog.NewJSONHandler(auditOut, nil))
	if *allowDNS {
		f, err := os.Open("/etc/resolv.conf")
		if err != nil {
			return fail("read resolv.conf", err)
		}
		r, err := policy.ParseResolvConf(f)
		f.Close()
		if err != nil {
			return fail("parse resolv.conf", err)
		}
		rules = append(rules, r...)
	}

	uid, gid, err := lookupUser(*userSpec)
	if err != nil {
		return fail("invalid --user", err)
	}

	useSeccomp := !*noHarden && !*noSeccomp
	if useSeccomp && !harden.SeccompSupported {
		log.Warn("no seccomp filter for this architecture; the rest of the hardening still applies", "arch", runtime.GOARCH)
		useSeccomp = false
	}

	id := newID()
	start := time.Now()
	sb, err := sandbox.New(sandbox.Config{
		ID:        id,
		Command:   command,
		Env:       envs,
		MemoryMax: *mem,
		PidsMax:   *pids,
		CPUs:      *cpus,
		TmpfsSize: *tmpfs,
		UID:       uid,
		GID:       gid,
		Harden:    !*noHarden,
		ReadOnly:  *readOnly,
		Seccomp:   useSeccomp,
	})
	if sb != nil {
		defer func() {
			if err := sb.Cleanup(); err != nil {
				log.Warn("cleanup incomplete", "sandbox", id, "err", err)
			}
		}()
	}
	if err != nil {
		return fail("create sandbox", err)
	}

	fw, err := firewall.Load(firewall.Options{
		CgroupPath:    sb.CgroupPath,
		Rules:         rules,
		AllowICMP:     *allowICMP,
		AllowLoopback: !*noLoopback,
		LogAllowed:    *logAllowed,
		AuditOnly:     *auditOnly,
	})
	if err != nil {
		return fail("load firewall", err)
	}
	defer fw.Close()

	ruleStrs := make([]string, len(rules))
	for i, r := range rules {
		ruleStrs[i] = r.String()
	}
	log.Info("sandbox starting", "sandbox", id, "command", command, "allow", ruleStrs, "ttl", ttl.String(),
		"hardened", !*noHarden, "seccomp", useSeccomp, "read_only", *readOnly, "audit_only", *auditOnly)
	if *auditOnly {
		log.Warn("audit mode: egress is NOT enforced; denials are only reported", "sandbox", id)
	}

	var denied deniedSet
	go func() {
		_ = fw.Run(func(e firewall.Event) {
			denied.add(e)
			elog.Info("egress", "sandbox", id, "verdict", e.Verdict, "hook", e.Hook, "proto", e.Proto, "dst", e.Dst)
		})
	}()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	cmd, err := sb.Command()
	if err != nil {
		return fail("prepare command", err)
	}
	if err := cmd.Start(); err != nil {
		return fail("start command", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(*ttl)
	defer timer.Stop()

	reason := "exited"
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		reason = "ttl_expired"
		_ = sb.Kill()
		waitErr = <-done
	case s := <-sigs:
		reason = "signal_" + s.String()
		_ = sb.Kill()
		waitErr = <-done
	}

	code := exitCode(waitErr)
	switch reason {
	case "ttl_expired":
		code = 124 // same convention as timeout(1)
	case "exited":
	default:
		code = 130
	}

	stats, _ := fw.Stats()
	// Let the reader drain events the workload produced just before exiting.
	time.Sleep(50 * time.Millisecond)
	out, _ := json.Marshal(summary{
		Sandbox:   id,
		ExitCode:  code,
		Reason:    reason,
		Duration:  time.Since(start).Round(time.Millisecond).String(),
		AuditOnly: *auditOnly,
		Stats:     stats,
		Usage:     sb.Usage(),
		Denied:    denied.top(20),
	})
	fmt.Fprintln(auditOut, string(out))
	return code
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 125
}

func lookupUser(spec string) (int, int, error) {
	if spec == "" || spec == "root" {
		return -1, -1, nil
	}
	name, group, _ := strings.Cut(spec, ":")

	uid, err := strconv.Atoi(name)
	gid := uid
	if err != nil {
		u, err := user.Lookup(name)
		if err != nil {
			return 0, 0, err
		}
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	if group != "" {
		if g, err := strconv.Atoi(group); err == nil {
			gid = g
		} else {
			grp, err := user.LookupGroup(group)
			if err != nil {
				return 0, 0, err
			}
			gid, _ = strconv.Atoi(grp.Gid)
		}
	}
	return uid, gid, nil
}

func newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func check() int {
	ok := true
	report := func(name string, err error) {
		if err != nil {
			ok = false
			fmt.Printf("FAIL  %-22s %v\n", name, err)
			return
		}
		fmt.Printf("ok    %s\n", name)
	}

	if os.Geteuid() != 0 {
		report("root", errors.New("run as root"))
	} else {
		report("root", nil)
	}
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	report("cgroup v2", err)
	_, err = os.Stat("/sys/kernel/btf/vmlinux")
	report("kernel BTF", err)
	report("load eBPF programs", firewall.Probe())

	if !ok {
		return 1
	}
	return 0
}
