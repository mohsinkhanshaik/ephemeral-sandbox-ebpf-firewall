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
	"net/netip"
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

	"github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/internal/dnsproxy"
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
  sbx list [--json]                        list sandboxes on this host
  sbx kill ID...                           end running sandboxes
  sbx gc                                   clean up after an sbx that was killed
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
	case "list", "ls":
		os.Exit(list(os.Args[2:]))
	case "kill":
		os.Exit(kill(os.Args[2:]))
	case "gc":
		os.Exit(gc(os.Args[2:]))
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
	// EventsNotLogged counts egress and dns events left out of the log because
	// there were too many. The counters above include them.
	EventsNotLogged uint64 `json:"events_not_logged,omitempty"`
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
	d.addKey(deniedDest{Dst: e.Dst, Proto: e.Proto})
}

func (d *deniedSet) addKey(k deniedDest) {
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
	// The sandbox dies with the thread that starts it (PDEATHSIG), so that has
	// to be one that lives as long as sbx.
	runtime.LockOSThread()

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var allows multiFlag
	fs.Var(&allows, "allow", "allow egress to `ADDR[/BITS][:PORT]`, [IPV6[/BITS]]:PORT, HOST:PORT or *.DOMAIN:PORT (repeatable)")
	var allowFiles multiFlag
	fs.Var(&allowFiles, "allow-file", "read --allow rules from `FILE`, one per line, # comments (repeatable)")
	var allowNames multiFlag
	fs.Var(&allowNames, "allow-name", "allow `NAME[:PORT]` or *.DOMAIN[:PORT] by DNS: only allowed names resolve, and their answers are allowed (repeatable)")
	var dnsUpstreams multiFlag
	fs.Var(&dnsUpstreams, "dns-upstream", "resolver `ADDR[:PORT]` the DNS proxy forwards to (repeatable; default: /etc/resolv.conf)")
	dnsBlockPrivate := fs.Bool("dns-block-private", false, "with name rules: do not allow private addresses (10/8, 192.168/16, fc00::/7...) that a name resolves to")
	auditOnly := fs.Bool("audit-only", false, "do not block anything; log and summarize what would be denied")
	auditLog := fs.String("audit-log", "", "also append egress events and the summary as JSON lines to `FILE`")
	writePolicy := fs.String("write-policy", "", "with --audit-only: write the rules this run needed to `FILE`, for --allow-file")
	readOnly := fs.Bool("read-only", false, "make the host filesystem read-only inside the sandbox (the workspace stays writable)")
	noSeccomp := fs.Bool("no-seccomp", false, "skip the seccomp filter (e.g. for workloads that need user namespaces)")
	shareRun := fs.Bool("share-run", false, "keep the host's /run visible, with its control sockets (docker, systemd, D-Bus...)")
	var allowDevices multiFlag
	fs.Var(&allowDevices, "allow-device", "allow a device node, `PATH[:rw]` or a glob such as '/dev/dri/*' (repeatable)")
	allDevices := fs.Bool("all-devices", false, "do not restrict device nodes; as root this includes the host's disks")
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
	var names []policy.NameRule
	for _, a := range allows {
		if policy.IsNamePattern(a) {
			n, err := policy.ParseName(a)
			if err != nil {
				return fail("invalid --allow", err)
			}
			names = append(names, n)
			continue
		}
		r, err := policy.Parse(a, policy.SystemResolver)
		if err != nil {
			return fail("invalid --allow", err)
		}
		rules = append(rules, r...)
	}
	for _, a := range allowNames {
		n, err := policy.ParseName(a)
		if err != nil {
			return fail("invalid --allow-name", err)
		}
		names = append(names, n)
	}
	for _, f := range allowFiles {
		fh, err := os.Open(f)
		if err != nil {
			return fail("invalid --allow-file", err)
		}
		r, n, err := policy.ParsePolicy(fh, f, policy.SystemResolver)
		fh.Close()
		if err != nil {
			return fail("invalid --allow-file", err)
		}
		rules = append(rules, r...)
		names = append(names, n...)
	}
	if *writePolicy != "" && !*auditOnly {
		return fail("invalid flags", errors.New("--write-policy needs --audit-only"))
	}
	// A policy in terms of names needs to see the lookups.
	useProxy := len(names) > 0 || *writePolicy != ""
	if len(dnsUpstreams) > 0 && !useProxy {
		return fail("invalid flags", errors.New("--dns-upstream only applies with name rules (--allow-name or --allow '*.domain')"))
	}
	if *readOnly && *noHarden {
		return fail("invalid flags", errors.New("--read-only needs the sandbox hardening; drop --unsafe-no-harden"))
	}

	if *noHarden && (len(allowDevices) > 0 || *allDevices || *shareRun) {
		return fail("invalid flags", errors.New("--allow-device, --all-devices and --share-run relax the hardening that --unsafe-no-harden turns off"))
	}
	devices := append(firewall.DefaultDevices(), firewall.StdioDevices()...)
	for _, a := range allowDevices {
		d, err := firewall.ParseDevice(a)
		if err != nil {
			return fail("invalid --allow-device", err)
		}
		devices = append(devices, d...)
	}
	if *writePolicy != "" { // find out now, not after the run
		f, err := os.OpenFile(*writePolicy, os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return fail("open --write-policy", err)
		}
		f.Close()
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

	var mask []string
	if !*noHarden && !*shareRun {
		mask = append(mask, harden.ControlSockets...)
	}
	if useProxy {
		if *noHarden {
			log.Warn("--unsafe-no-harden: local resolver sockets (nscd, systemd-resolved varlink) stay reachable; " +
				"names resolved through them bypass the DNS proxy and their addresses stay blocked")
		} else {
			mask = append(mask, harden.ResolverSockets...)
		}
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
		Mask:      mask,

		PrivateRun: !*noHarden && !*shareRun,
		Seccomp:    useSeccomp,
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

	var denied deniedSet
	var lookups nameLog
	limit := newLogLimiter(1000, 100)

	// Name rules: the sandbox's DNS goes through a filtering proxy, which
	// needs its port before the firewall is loaded (the redirect target)
	// and the firewall before it serves (to open it for answers).
	var fw *firewall.Firewall
	var proxy *dnsproxy.Proxy
	if useProxy {
		ups, err := dnsUpstreamAddrs(dnsUpstreams)
		if err != nil {
			return fail("dns upstream", err)
		}
		proxy, err = dnsproxy.Listen(dnsproxy.Config{
			Names:     names,
			Upstreams: ups,
			AuditOnly: *auditOnly,

			BlockPrivate: *dnsBlockPrivate,
			Learn: func(a netip.Addr, port uint16) error {
				return fw.Allow(policy.Rule{Net: netip.PrefixFrom(a, a.BitLen()), Port: port})
			},
			OnQuery: func(q dnsproxy.Query) {
				if q.Verdict != "allow" {
					denied.addKey(deniedDest{Dst: q.Name, Proto: "dns"})
				}
				lookups.add(q)
				if q.Verdict == "allow" && !*logAllowed && len(q.Refused) == 0 {
					return
				}
				if !limit.allow(time.Now()) {
					return
				}
				attrs := []any{"sandbox", id, "verdict", q.Verdict, "name", q.Name, "type", q.Type,
					"proto", q.Proto, "rcode", q.Rcode}
				if len(q.Answers) > 0 {
					attrs = append(attrs, "answers", addrStrings(q.Answers))
				}
				if len(q.Refused) > 0 {
					// Loopback, metadata or private addresses: not opened.
					attrs = append(attrs, "refused", addrStrings(q.Refused))
				}
				if q.Err != "" {
					attrs = append(attrs, "err", q.Err)
				}
				elog.Info("dns", attrs...)
			},
		})
		if err != nil {
			return fail("start DNS proxy", err)
		}
	}

	fwOpts := firewall.Options{
		CgroupPath:    sb.CgroupPath,
		Rules:         rules,
		AllowICMP:     *allowICMP,
		AllowLoopback: !*noLoopback,
		LogAllowed:    *logAllowed,
		AuditOnly:     *auditOnly,
		GuardLocalDNS: !*noLoopback && !opensLoopback(rules),

		RestrictDevices: !*noHarden && !*allDevices,
		Devices:         devices,
	}
	if proxy != nil {
		fwOpts.DNSProxyPort = proxy.Port()
		fwOpts.DNSProxyIPv6 = proxy.HasIPv6()
	}
	fw, err = firewall.Load(fwOpts)
	if err != nil {
		if proxy != nil {
			proxy.Close()
		}
		return fail("load firewall", err)
	}
	defer fw.Close()
	if proxy != nil {
		proxy.Serve()
		defer proxy.Close()
	}

	ruleStrs := make([]string, len(rules))
	for i, r := range rules {
		ruleStrs[i] = r.String()
	}
	nameStrs := make([]string, len(names))
	for i, n := range names {
		nameStrs[i] = n.String()
	}
	log.Info("sandbox starting", "sandbox", id, "command", command, "allow", ruleStrs, "allow_names", nameStrs, "ttl", ttl.String(),
		"hardened", !*noHarden, "seccomp", useSeccomp, "read_only", *readOnly, "audit_only", *auditOnly)
	if *auditOnly {
		log.Warn("audit mode: egress is NOT enforced; denials are only reported", "sandbox", id)
	}

	go func() {
		_ = fw.Run(func(e firewall.Event) {
			denied.add(e)
			if !limit.allow(e.Time) {
				return
			}
			if e.Hook == "device" {
				elog.Info("device", "sandbox", id, "verdict", e.Verdict, "access", strings.TrimPrefix(e.Proto, "dev-"), "dev", e.Dst)
				return
			}
			elog.Info("egress", "sandbox", id, "verdict", e.Verdict, "hook", e.Hook, "proto", e.Proto, "dst", e.Dst)
		})
	}()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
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

		EventsNotLogged: limit.count(),
	})
	fmt.Fprintln(auditOut, string(out))
	if *writePolicy != "" {
		if err := os.WriteFile(*writePolicy, []byte(lookups.policyFile(command, denied.top(maxDeniedTracked))), 0o644); err != nil {
			return fail("write --write-policy", err)
		}
	}
	return code
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// opensLoopback reports whether the operator allowed a loopback address on
// every port, DNS included.
func opensLoopback(rules []policy.Rule) bool {
	for _, r := range rules {
		if r.Port == 0 && (r.Net.Overlaps(policy.Loopback().Net) || r.Net.Overlaps(policy.Loopback6().Net)) {
			return true
		}
	}
	return false
}

// dnsUpstreamAddrs parses --dns-upstream values, or reads the host's
// resolvers from /etc/resolv.conf when there are none.
func dnsUpstreamAddrs(flags []string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, s := range flags {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		a, err := netip.ParseAddr(strings.Trim(s, "[]"))
		if err != nil {
			return nil, fmt.Errorf("invalid --dns-upstream %q: want ADDR or ADDR:PORT", s)
		}
		out = append(out, netip.AddrPortFrom(a.Unmap(), 53))
	}
	if len(out) > 0 {
		return out, nil
	}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rules, err := policy.ParseResolvConf(f)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		out = append(out, netip.AddrPortFrom(r.Net.Addr(), 53))
	}
	if len(out) == 0 {
		return nil, errors.New("no nameservers in /etc/resolv.conf; use --dns-upstream")
	}
	return out, nil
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
