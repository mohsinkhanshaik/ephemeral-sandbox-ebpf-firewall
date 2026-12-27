# Ephemeral Sandbox & eBPF Firewall

[![ci](https://github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/mohsinkhanshaik/ephemeral-sandbox-ebpf-firewall/actions/workflows/ci.yml) ![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go) ![eBPF](https://img.shields.io/badge/eBPF-cilium%2Febpf-orange) ![License](https://img.shields.io/badge/license-MIT-blue)

`sbx` runs untrusted or AI-generated code in a **short-lived sandbox** whose network egress is enforced **in the kernel with eBPF**. Each sandbox gets its own cgroup v2, its own copy of the firewall programs and maps, a throwaway tmpfs workspace, resource limits and a hard TTL. Inside, the workload runs behind a seccomp filter, with no_new_privs, a reduced capability set, its own `/proc` and a read-only `/sys`, so it cannot climb out of the firewalled cgroup, even as root. When the sandbox ends, everything it created is gone.

```bash
sudo sbx run --allow-name api.openai.com:443 --ttl 5m --memory 1G -- python3 agent.py
```

## Why

Agents, CI jobs and code interpreters increasingly execute code nobody reviewed. The two things that go wrong most often are **data exfiltration** and **resource abuse**. iptables rules are host-wide and hard to scope per job. Full VMs are slow to start. `sbx` sits in between: per-workload, default-deny egress, applied from the process's very first syscall, set up in milliseconds.

## How it works

```mermaid
flowchart LR
    CLI["sbx run"] -->|1. mkdir cgroup, set limits| CG["cgroup v2<br/>/sys/fs/cgroup/sbx/&lt;id&gt;"]
    CLI -->|2. load + fill maps| BPF["eBPF programs<br/>+ LPM trie policy"]
    BPF -->|3. attach| CG
    CLI -->|4. clone3 CLONE_INTO_CGROUP<br/>new PID/IPC/UTS/mount ns| I["sbx init<br/>mounts, caps, NNP, seccomp"]
    I -->|5. execve| P["workload"]
    P -->|connect / sendmsg| H1["cgroup/connect4,6<br/>cgroup/sendmsg4,6"]
    P -->|every packet| H2["cgroup_skb/egress"]
    H1 -->|deny = EPERM| P
    H1 & H2 -->|ring buffer| LOG["JSON audit log"]
```

**Two enforcement layers**

| Layer | Hook | What it gives you |
|---|---|---|
| Socket | `cgroup/connect4`, `cgroup/sendmsg4`, `cgroup/connect6`, `cgroup/sendmsg6` | Denied connections fail immediately with `EPERM`, so the workload gets a clear error instead of a hanging SYN. |
| Packet | `cgroup_skb/egress` | A default-deny backstop for anything that bypasses socket hooks: raw IP sockets, ICMP/ICMPv6, odd protocols. Parses IPv4 and IPv6 plus the TCP/UDP headers itself. |
| Below IP | seccomp on `socket()` | The hooks above only see IP. Packet sockets (whole Ethernet frames), vsock and every family other than unix, IPv4, IPv6 and netlink do not exist in the sandbox. |
| Devices | `cgroup/dev` | Only the harmless device nodes (null, zero, full, random, urandom, tty, ptmx, ptys) can be opened. Without it, root in the sandbox could read or write the host's disks. |

**Policy lookup.** Allowed destinations live in two `BPF_MAP_TYPE_LPM_TRIE` maps (IPv4 and IPv6) keyed by `{port, prefix}`. Putting the port *before* the address lets one longest-prefix lookup match "this CIDR on this port". Port `0` means any port, so a check is at most two O(prefix-length) lookups, independent of the number of rules. IPv4-mapped IPv6 destinations (`::ffff:a.b.c.d`, used by dual-stack sockets) are checked against the IPv4 policy, so they can neither bypass it nor be blocked by it by mistake.

**In-sandbox hardening.** The first process in the sandbox is `sbx` itself (re-executed as `__sbx-init`), already inside the firewalled cgroup. Before it execs the workload it:

| Step | Why |
|---|---|
| makes all mounts private | nothing below reaches the host |
| remounts `/sys` read-only (and, with `--read-only`, the whole host filesystem; the workspace stays writable) | a root workload cannot write `cgroup.procs` to leave the firewalled cgroup |
| replaces `/run` with an empty one (keeping `resolv.conf`) | it holds the control sockets of Docker, systemd, D-Bus and others: whoever can connect to those controls the host, and a read-only mount does not prevent connecting |
| mounts a fresh `/proc` for the PID namespace, with `/proc/sys`, `/proc/sysrq-trigger`, `/proc/irq`, `/proc/bus` and `/proc/fs` read-only and `/proc/kcore`, `/proc/keys` and similar hidden | host processes are invisible |
| mounts a private `/dev/shm` and `/dev/pts` and sets a `sbx-<id>` hostname | no shared memory with the host, no access to other people's terminals |
| closes inherited file descriptors above stderr | a file the caller had open is not the workload's to read |
| drops the capability bounding set (root keeps only CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETUID/SETGID, SETPCAP, NET_BIND_SERVICE, NET_RAW, SYS_CHROOT, AUDIT_WRITE) and clears supplementary groups | no SYS_ADMIN, BPF, NET_ADMIN, PTRACE, MODULE...; `sudo sbx` no longer leaks group 0 |
| sets `no_new_privs` | setuid binaries and file capabilities cannot regain privileges |
| installs a seccomp filter (amd64, arm64) | `EPERM` for bpf, perf_event_open, the mount API, unshare/setns and namespace-creating clone, kernel modules, kexec, reboot, keyctl, userfaultfd, open_by_handle_at, fanotify, TIOCSTI (typing into the caller's terminal) and others; `ENOSYS` for clone3 and io_uring so libc falls back to filterable calls; wrong-arch and x32 syscalls kill the process |

`--unsafe-no-harden` skips all of this and execs the workload directly, as v0.1 did.

**Name rules and the filtering DNS proxy.** IP rules are exact, but most services are known by name, and their addresses change (CDNs, cloud load balancers). With `--allow-name api.github.com:443` or `--allow '*.githubusercontent.com:443'`, sbx starts a DNS proxy on loopback for the sandbox:

```mermaid
flowchart LR
    W["workload<br/>getaddrinfo()"] -->|"UDP/TCP :53 to any resolver"| C["cgroup/connect, sendmsg<br/>redirect to 127.0.0.1:proxy"]
    C --> P["sbx DNS proxy"]
    P -->|allowed name| U["upstream resolver"]
    U -->|"A / AAAA"| P
    P -->|"1. add answers to the allow trie (rule's port)"| M["LPM trie"]
    P -->|"2. answer"| R["cgroup/recvmsg<br/>source = original resolver"]
    R --> W
    P -->|"other names: NXDOMAIN,<br/>never forwarded"| W
```

- Every port-53 connect or send from the sandbox is redirected in the kernel, whatever resolver the workload chose (`dig @8.8.8.8` included). The original destination is kept per socket, and `cgroup/recvmsg4/6` make the reply appear to come from it, so stub resolvers that check the source (glibc does) accept it.
- Only names matching a rule are forwarded upstream. Everything else gets `NXDOMAIN` and **never leaves the host**, so DNS cannot be used as an exfiltration channel (`<secret>.attacker.com` lookups), which a plain `--allow-dns` cannot stop.
- The addresses in an allowed answer are added to the firewall, on the rule's port only, **before** the answer is returned, so the workload's next `connect()` succeeds. An address is never reachable before its name was resolved.
- `nscd`, D-Bus and systemd-resolved's varlink socket are not reachable inside the sandbox, so lookups cannot skip the proxy.
- An answer cannot point the sandbox at the host: loopback, link-local, multicast and cloud metadata addresses (`169.254.169.254`...) are never opened for a name, and are logged as `refused`. `--dns-block-private` extends that to private ranges. An IP rule can still allow them.
- Only the addresses of the name that was asked, and of the aliases it points to, count. Anything but a standard query (dynamic updates, for example) is refused.
- In `--audit-only` mode every name is forwarded and unmatched ones are logged with verdict `audit`, which shows which names a workload needs.

**DNS is closed by default, on loopback too.** Loopback is open unless `--no-loopback`, but port 53 there needs a rule of its own (`--allow-dns`, a name rule, or `--allow 127.0.0.53:53`). Otherwise the host's stub resolver would carry data out for a sandbox that has no network access at all.

**No race at startup.** The workload is spawned straight into its cgroup with `clone3(CLONE_INTO_CGROUP)` *after* the programs are attached, so there is no window where it runs unfiltered.

**Guaranteed teardown.** TTL expiry, Ctrl-C, a closed terminal, `sbx kill`, or the workload forking into the background all end the same way: `cgroup.kill` (or SIGKILL per PID on kernels < 5.14), wait until `cgroup.procs` is empty, `rmdir` the cgroup, detach the eBPF links, unmount and delete the workspace. If sbx itself is killed with SIGKILL, the kernel ends the workload with it and `sbx gc` removes the rest.

## Features

- Default-deny IPv4 **and IPv6** egress with CIDR, host, port and hostname (A + AAAA) rules (`--allow`)
- Policy files (`--allow-file`): one rule per line, `#` comments, every bad line reported
- **Name rules** (`--allow-name NAME[:PORT]`, or `--allow '*.DOMAIN:PORT'`, or in policy files): enforced by a filtering DNS proxy, so names that rotate addresses just work, and names outside the policy cannot be resolved or used to leak data. `--dns-upstream` picks the resolver it forwards to (default: `/etc/resolv.conf`).
- `--allow-dns` reads `/etc/resolv.conf` and opens only port 53 to those resolvers (v4 and v6)
- **Audit mode** (`--audit-only`): nothing is blocked, every would-be denial is logged with verdict `audit`. Use it to build a policy for an unknown workload, then switch to enforcing.
- **Policies written for you**: `--audit-only --write-policy FILE` runs the workload unblocked and writes an allow-file with what it needed, by name where it looked a name up
- `sbx list`, `sbx kill ID` and `sbx gc` to see, end and clean up sandboxes
- Log output is rate limited (1000 events, then 100/s); the summary counts everything and says how many were left out
- `--audit-log FILE`: egress events and the exit summary also go to a JSON-lines file
- Hardened by default (see above); `--read-only` for a read-only host filesystem, `--no-seccomp` for workloads that need user namespaces, `--allow-device '/dev/dri/*'` for a GPU, `--share-run` for a workload that is meant to talk to a host daemon
- Per-sandbox limits: `--memory`, `--cpus`, `--pids`, `--workspace-size`
- Runs as `nobody` by default (`--user`)
- Hard `--ttl` (exit code `124`, like `timeout(1)`)
- JSON audit log of every denied connection or packet, plus a summary at exit that lists the distinct denied destinations (top 20):

```json
{"level":"INFO","msg":"egress","sandbox":"9f2c1a7e","verdict":"deny","hook":"connect4","proto":"tcp","dst":"8.8.8.8:443"}
{"sandbox":"9f2c1a7e","exit_code":7,"reason":"exited","duration":"5.012s","conn_allowed":0,"conn_denied":1,"pkts_dropped":0,"cpu_usec":31211,"mem_peak_bytes":4562944,"denied":[{"dst":"8.8.8.8:443","proto":"tcp","count":1}]}
```

## Quick start

Requirements: Linux 5.15+ with cgroup v2 and BTF, root, Go 1.22+, clang, libbpf headers.

```bash
sudo apt-get install -y clang llvm libbpf-dev
make deps generate build
sudo ./bin/sbx check

# allowed
sudo ./bin/sbx run --allow 1.1.1.1:443 -- curl -sI https://1.1.1.1
# denied: curl: (7) Failed to connect ... Operation not permitted
sudo ./bin/sbx run --allow 1.1.1.1:443 -- curl -sI https://8.8.8.8
```

### Policy syntax

| `--allow` value | Meaning |
|---|---|
| `1.1.1.1` | one host, any port |
| `1.1.1.1:443` | one host, one port |
| `10.0.0.0/8:5432` | a prefix, one port |
| `api.example.com:443` | hostname (A and AAAA), resolved once at start |
| `*.example.com:443` | **name rule**: any name below example.com, through the DNS proxy (same as `--allow-name`) |
| `name:api.example.com:443` | **name rule** for one exact name (same as `--allow-name`) |
| `2001:db8::1` | one IPv6 host, any port |
| `2001:db8::/32` | an IPv6 prefix, any port |
| `[2001:db8::1]:443` | one IPv6 host, one port |
| `[2001:db8::/32]:443` | an IPv6 prefix, one port |

`:*` means "any port" in every form. IPv4-mapped addresses (`::ffff:10.0.0.1`) are stored as IPv4 rules.

A policy file holds the same values, one per line:

```
# allow.txt
api.github.com:443
*.githubusercontent.com:443   # name rule, through the DNS proxy
10.0.0.0/8:5432               # internal postgres
[2606:4700::/32]:443
```

`--allow-name` takes `NAME[:PORT]` or `*.DOMAIN[:PORT]`. A name in `--allow-name` is enforced by the DNS proxy; the same name in `--allow` is resolved once at start, as before.

```bash
# Discover what a workload talks to, without breaking it:
sudo ./bin/sbx run --audit-only --write-policy allow.txt -- ./build.sh
# ...review allow.txt, then enforce:
sudo ./bin/sbx run --allow-file allow.txt --read-only -- ./build.sh
```

## Project layout

```
bpf/firewall.bpf.c          eBPF programs (socket + packet hooks, LPM trie, ring buffer)
internal/policy             rule parsing and kernel key encoding (portable, unit tested)
internal/firewall           load / attach / events / stats via cilium/ebpf
internal/sandbox            cgroup v2, namespaces, tmpfs workspace, teardown
internal/harden             in-sandbox init: mounts, capabilities, no_new_privs, seccomp
internal/dnsproxy           filtering DNS proxy for name rules (portable, unit tested)
cmd/sbx                     CLI
scripts/e2e.sh              tests against the real kernel (run in CI)
scripts/e2e-containment.sh  escape attempts and lifecycle, likewise
```

## Testing

- `make test`: unit tests for rule parsing (IPv4, IPv6, name rules, policy files), byte-order encoding, the seccomp filter (a re-executed child installs it and checks that blocked syscalls fail), and the DNS proxy against a fake resolver (allowed names forwarded and learned once per address and port, denied names answered NXDOMAIN without reaching upstream, wildcards, AAAA, audit mode, SERVFAIL on upstream or firewall failure, malformed and pointer-loop queries, UDP and TCP).
- `go test -fuzz` targets for the DNS wire format and the policy parser, run briefly in CI.
- `make e2e`, second part: 36 checks that try to get out, as root where it matters. Raw Ethernet frames (watched from the other end of a veth pair), other socket families, host disks and devices, sockets in `/run`, inherited descriptors, terminal injection, DNS through loopback, names that resolve to the host or to the metadata service; plus audit-then-enforce, log flooding, and cleanup after SIGHUP, `sbx kill` and SIGKILL.
- `make e2e`, first part: 46 real-kernel checks in CI, using a local dummy interface, a dual-stack HTTP server and a small local resolver for most of them:
  - IPv4: allowed host reachable, other hosts blocked, port enforced, UDP enforced
  - IPv6: allow, deny, port enforced, prefix rules, IPv4-mapped destinations follow the IPv4 policy
  - policy files, audit mode, audit log and the denied summary
  - name rules: an allowed name resolves through glibc and connects; other names get NXDOMAIN and never reach the upstream resolver; the address stays blocked until resolved and opens only on the rule's port; wildcards; AAAA; a raw query to 9.9.9.9 is captured and answered "from" 9.9.9.9; DNS over TCP; `--no-loopback`; denied lookups in the log and summary
  - hardening: fresh `/proc`, no_new_privs, seccomp, hostname, no leaked groups, user namespaces blocked, root cannot leave the cgroup or bypass the firewall, cannot mount, has no CAP_SYS_ADMIN; private `/dev/shm`; `--read-only`
  - TTL kill, background processes reaped with no leftover cgroups, memory limit triggers OOM, and `--unsafe-no-harden` still behaves like v0.1

## Limitations

This is a lightweight sandbox, not a VM or a full container runtime. Be clear about what it does not do:

- `--user root` without `--read-only` can change the host's files, and with them the host. Use both, or better, neither.
- The network namespace is the host's. Loopback services are reachable (unless `--no-loopback`), and so are unix sockets in the abstract namespace and those outside `/run`, such as X11's in `/tmp`, subject to their own permissions.
- The filesystem is the host's (with a private tmpfs workspace and a non-root user). `--read-only` stops writes, but files the user can read on the host are still readable. Use a rootfs if you need to hide the host filesystem.
- Hostname rules in `--allow` are resolved once at start; use `--allow-name` for names whose addresses change.
- Addresses learned from name rules stay allowed until the sandbox ends (sandboxes are short-lived; DNS TTLs are not tracked). If an allowed name shares an IP with other sites (shared CDN or hosting IPs), those sites are reachable on that IP and port too.
- Name rules need the workload to resolve through DNS on port 53. DNS-over-HTTPS or DNS-over-TLS to an allowed endpoint bypasses name filtering, but its answers are not learned, so the addresses stay blocked.
- The seccomp filter blocks creating namespaces, so tools that need user namespaces (rootless containers, some browsers' own sandboxes) need `--no-seccomp`. The filter is built for amd64 and arm64; on other architectures the rest of the hardening still applies and seccomp is skipped with a warning.
- `--audit-only` turns the firewall into a monitor. Do not use it for untrusted code you would not let reach the network.

## Roadmap

- [x] seccomp-bpf profile and dropped capabilities
- [x] IPv6 CIDR rules
- [x] Audit (dry-run) mode and policy files
- [x] Device policy, private `/run`, no packet sockets
- [ ] Optional overlay rootfs with pivot_root
- [x] DNS-aware policy: allow by name, learn IPs from DNS answers
- [ ] Prometheus metrics for long-running sandbox pools

## License

MIT. The eBPF program is dual-licensed MIT/GPL-2.0 as the kernel requires.
