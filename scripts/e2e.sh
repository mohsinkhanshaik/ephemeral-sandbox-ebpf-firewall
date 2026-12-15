#!/usr/bin/env bash
# End-to-end checks against a real kernel. Run as root.
set -uo pipefail

BIN=${BIN:-./bin/sbx}
pass=0
fail=0

ok()  { echo "PASS  $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; fail=$((fail + 1)); }

echo "== prerequisites"
"$BIN" check || exit 1

echo "== allowed destination is reachable"
if "$BIN" run --allow 1.1.1.1:443 -- curl -sS --max-time 10 -o /dev/null https://1.1.1.1; then
  ok "allow 1.1.1.1:443"
else
  bad "allow 1.1.1.1:443"
fi

echo "== other destinations are blocked"
if "$BIN" run --allow 1.1.1.1:443 -- curl -sS --max-time 5 -o /dev/null https://8.8.8.8; then
  bad "8.8.8.8 should be denied"
else
  ok "deny 8.8.8.8:443"
fi

echo "== port is enforced, not just the host"
if "$BIN" run --allow 1.1.1.1:443 -- curl -sS --max-time 5 -o /dev/null http://1.1.1.1; then
  bad "1.1.1.1:80 should be denied"
else
  ok "deny 1.1.1.1:80"
fi

echo "== UDP is enforced (DNS to an unlisted resolver)"
if "$BIN" run -- bash -c 'exec 3<>/dev/udp/9.9.9.9/53 && echo x >&3'; then
  bad "UDP to 9.9.9.9:53 should be denied"
else
  ok "deny udp 9.9.9.9:53"
fi

echo "== TTL kills the sandbox"
"$BIN" run --ttl 2s -- sleep 30
rc=$?
[[ $rc -eq 124 ]] && ok "ttl exit code 124" || bad "ttl exit code was $rc"

echo "== background processes are reaped"
"$BIN" run --ttl 3s -- bash -c 'sleep 300 & sleep 300 & wait'
# Each sandbox is a child cgroup directory; the parent's own control files stay.
left=$(find /sys/fs/cgroup/sbx -mindepth 1 -maxdepth 1 -type d 2>/dev/null)
[[ -z "$left" ]] && ok "no leftover sandbox cgroups" || bad "leftover sandbox cgroups: $left"

echo "== memory limit is applied"
"$BIN" run --memory 64M -- python3 -c 'b = bytearray(256 * 1024 * 1024)'
rc=$?
[[ $rc -ne 0 ]] && ok "OOM inside 64M sandbox (rc=$rc)" || bad "allocating 256M under a 64M limit succeeded"

# ---------------------------------------------------------------------------
# Local IPv4 + IPv6 targets: addresses on a dummy interface and a dual-stack
# HTTP server, so these checks need no internet access.
# ---------------------------------------------------------------------------
work=$(mktemp -d)
srv=""
dnssrv=""
cleanup() {
  [[ -n "$srv" ]] && kill "$srv" 2>/dev/null
  [[ -n "$dnssrv" ]] && kill "$dnssrv" 2>/dev/null
  ip link del hsbx0 2>/dev/null
  rm -rf "$work" /etc/sbx-ro-test /dev/shm/sbx-shm-test
}
trap cleanup EXIT
v4=10.254.88.1
v6=fd00:88::1
port=18080
ip link add hsbx0 type dummy && ip link set hsbx0 up &&
  ip addr add $v4/24 dev hsbx0 && ip -6 addr add $v6/64 dev hsbx0 nodad
(cd "$work" && exec python3 -m http.server --bind :: $port >/dev/null 2>&1) &
srv=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://$v4:$port" && break; sleep 0.1; done
get() { "$BIN" run "$@" 2>/dev/null; }

echo "== IPv6 policy"
get --allow "[$v6]:$port" -- curl -sS --max-time 5 -o /dev/null -g "http://[$v6]:$port" &&
  ok "allow [$v6]:$port" || bad "allowed IPv6 destination unreachable"
get --allow "$v4:$port" -- curl -sS --max-time 5 -o /dev/null -g "http://[$v6]:$port" &&
  bad "IPv6 destination reachable without a rule" || ok "deny IPv6 without a rule"
get --allow "[$v6]:9" -- curl -sS --max-time 5 -o /dev/null -g "http://[$v6]:$port" &&
  bad "IPv6 port not enforced" || ok "deny IPv6 on another port"
get --allow "fd00:88::/64" -- curl -sS --max-time 5 -o /dev/null -g "http://[$v6]:$port" &&
  ok "allow IPv6 prefix, any port" || bad "IPv6 prefix rule did not allow"
get --allow "$v4:$port" -- python3 -c "import socket; socket.create_connection(('::ffff:$v4', $port), timeout=5)" &&
  ok "dual-stack socket to an allowed IPv4 host (::ffff:$v4)" || bad "IPv4-mapped connect was blocked"
get --allow "$v4:9" -- python3 -c "import socket; socket.create_connection(('::ffff:$v4', $port), timeout=5)" &&
  bad "IPv4-mapped connect bypassed the IPv4 policy" || ok "IPv4-mapped connect follows the IPv4 policy"

echo "== policy files, audit mode and audit log"
printf '# test policy\n[%s]:%s  # v6 server\n' "$v6" "$port" >"$work/allow.txt"
get --allow-file "$work/allow.txt" -- curl -sS --max-time 5 -o /dev/null -g "http://[$v6]:$port" &&
  ok "--allow-file" || bad "--allow-file rule did not allow"
get --audit-only --audit-log "$work/audit.jsonl" -- curl -sS --max-time 5 -o /dev/null "http://$v4:$port" &&
  ok "audit mode lets denied traffic through" || bad "audit mode blocked traffic"
grep -q '"verdict":"audit"' "$work/audit.jsonl" && grep -q "\"dst\":\"$v4:$port\"" "$work/audit.jsonl" &&
  grep -q '"audit_only":true' "$work/audit.jsonl" &&
  ok "audit log records the would-be denial and the summary" || bad "audit log incomplete: $(cat "$work/audit.jsonl")"
"$BIN" run -- curl -sS --max-time 5 -o /dev/null "http://$v4:$port" 2>"$work/sum.txt"
grep -q "\"denied\":\[{\"dst\":\"$v4:$port\",\"proto\":\"tcp\"" "$work/sum.txt" &&
  ok "summary lists denied destinations" || bad "summary has no denied list: $(tail -1 "$work/sum.txt")"

echo "== DNS name rules (filtering DNS proxy)"
# Upstream: a tiny resolver that answers *.sbx.test with the local addresses
# and logs every name it is asked, so we can prove denied names never reach it.
cat >"$work/dns.py" <<'PYEOF'
import socket, struct, sys, threading
host, port, logf = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    name = ".".join(labels).lower(); qtype = struct.unpack(">H", q[i + 1:i + 3])[0]; end = i + 5
    with open(logf, "a") as f: f.write(name + "\n")
    hdr = bytearray(q[:12]); hdr[2] = 0x81; hdr[3] = 0x80; hdr[4:6] = b"\0\1"; hdr[6:12] = b"\0" * 6
    if not name.endswith(".sbx.test"):
        hdr[3] = 0x83
        return bytes(hdr) + q[12:end]
    rr = b""
    if qtype == 1:
        rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(sys.argv[4])
    elif qtype == 28:
        rr = b"\xc0\x0c" + struct.pack(">HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, sys.argv[5])
    hdr[6:8] = struct.pack(">H", 1 if rr else 0)
    return bytes(hdr) + q[12:end] + rr
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, port))
    while True:
        q, a = s.recvfrom(4096); s.sendto(answer(q), a)
def tcp_conn(c):
    with c:
        n = struct.unpack(">H", c.recv(2))[0]; r = answer(c.recv(n)); c.sendall(struct.pack(">H", len(r)) + r)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((host, port)); t.listen()
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept(); threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()
PYEOF
# A raw DNS query to any resolver, over UDP or TCP; prints "rcode answers from".
cat >"$work/q.py" <<'PYEOF'
import socket, struct, sys
name, srv, proto = sys.argv[1], sys.argv[2], sys.argv[3]
q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
if proto == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(q, (srv, 53)); r, frm = s.recvfrom(4096)
else:
    s = socket.create_connection((srv, 53), timeout=5); s.sendall(struct.pack(">H", len(q)) + q)
    n = struct.unpack(">H", s.recv(2))[0]; r = s.recv(n); frm = s.getpeername()
print(r[3] & 15, struct.unpack(">H", r[6:8])[0], frm[0])
PYEOF
chmod 644 "$work/dns.py" "$work/q.py"; chmod 755 "$work"
python3 "$work/dns.py" $v4 5353 "$work/upstream.log" $v4 $v6 &
dnssrv=$!
sleep 0.5
up="--dns-upstream $v4:5353"
# Resolve a name through the system resolver (glibc), then connect to it.
rc='import socket,sys; f=socket.AF_INET6 if len(sys.argv)>3 else socket.AF_INET; a=socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), f, socket.SOCK_STREAM)[0][4]; socket.create_connection(a[:2], timeout=5)'
get $up --allow-name "api.sbx.test:$port" -- python3 -c "$rc" api.sbx.test $port &&
  ok "allowed name resolves through the proxy and connects" || bad "allowed name did not resolve/connect"
get $up --allow-name "api.sbx.test:$port" -- python3 -c "import socket; socket.getaddrinfo('c2VjcmV0.exfil.sbx.test', 80)" &&
  bad "a name outside the policy resolved" || ok "names outside the policy get NXDOMAIN"
if grep -q api.sbx.test "$work/upstream.log" && ! grep -q exfil "$work/upstream.log"; then
  ok "denied names never leave the host (no DNS exfiltration)"
else
  bad "upstream log: $(sort -u "$work/upstream.log" | tr '\n' ' ')"
fi
get $up --allow-name "api.sbx.test:$port" -- curl -sS --max-time 5 -o /dev/null "http://$v4:$port" &&
  bad "address reachable before its name was resolved" || ok "address stays blocked until its name is resolved"
get $up --allow-name "api.sbx.test:$port" -- python3 -c "
import socket,sys
a=socket.getaddrinfo('api.sbx.test', 9, socket.AF_INET, socket.SOCK_STREAM)[0][4]
try: socket.create_connection(a[:2], timeout=5)
except PermissionError: sys.exit(0)
except OSError: sys.exit(1)
sys.exit(1)" && ok "learned address only opens the rule's port" || bad "learned address open on other ports"
get $up --no-loopback --allow-name "api.sbx.test:$port" -- python3 -c "$rc" api.sbx.test $port &&
  ok "the proxy stays reachable with --no-loopback" || bad "--no-loopback broke the DNS proxy"
get $up --allow "*.sbx.test:$port" -- python3 -c "$rc" deep.api.sbx.test $port &&
  ok "wildcard --allow '*.sbx.test:$port'" || bad "wildcard name rule did not allow"
get $up --allow-name "v6.sbx.test:$port" -- python3 -c "$rc" v6.sbx.test $port 6 &&
  ok "AAAA answers open IPv6 destinations" || bad "IPv6 name rule did not connect"
out=$(get $up --allow-name "api.sbx.test:$port" -- python3 "$work/q.py" api.sbx.test 9.9.9.9 udp)
[[ "$out" == "0 1 9.9.9.9" ]] && ok "DNS to any resolver is captured; the reply appears to come from it ($out)" ||
  bad "redirected UDP query: '$out'"
out=$(get $up --allow-name "api.sbx.test:$port" -- python3 "$work/q.py" exfil.sbx.test 9.9.9.9 udp)
[[ "$out" == "3 0 9.9.9.9" ]] && ok "direct query for a denied name to 9.9.9.9 gets NXDOMAIN" || bad "direct denied query: '$out'"
out=$(get $up --allow-name "api.sbx.test:$port" -- python3 "$work/q.py" api.sbx.test 9.9.9.9 tcp)
[[ "$out" == 0\ 1\ * ]] && ok "DNS over TCP goes through the proxy too" || bad "TCP query: '$out'"
"$BIN" run $up --allow-name "api.sbx.test:$port" --audit-log "$work/dns-audit.jsonl" -- \
  python3 -c "import socket; socket.getaddrinfo('nope.sbx.test', 80)" 2>/dev/null
grep -q '"msg":"dns".*"verdict":"deny".*"name":"nope.sbx.test"' "$work/dns-audit.jsonl" &&
  grep -q '{"dst":"nope.sbx.test","proto":"dns"' "$work/dns-audit.jsonl" &&
  ok "denied lookups are logged and listed in the summary" || bad "DNS audit log: $(cat "$work/dns-audit.jsonl")"
get $up -- true && bad "--dns-upstream accepted without name rules" || ok "--dns-upstream needs name rules"

echo "== in-sandbox hardening"
n=$(get -- sh -c 'ls /proc | grep -c "^[0-9]"')
[[ "${n:-99}" -le 5 ]] && ok "fresh /proc: $n processes visible" || bad "/proc shows $n processes (host leaks in)"
get -- grep -q 'NoNewPrivs:[[:space:]]*1' /proc/self/status && ok "no_new_privs" || bad "no_new_privs not set"
get -- grep -q 'Seccomp:[[:space:]]*2' /proc/self/status && ok "seccomp filter active" || bad "no seccomp filter"
h=$(get -- hostname)
[[ "$h" == sbx-* ]] && ok "own hostname ($h)" || bad "hostname is '$h'"
g=$(get -- id -G)
[[ "$g" == "65534" ]] && ok "no supplementary groups (id -G = $g)" || bad "supplementary groups leaked: $g"
get -- unshare -U true && bad "unshare(CLONE_NEWUSER) allowed" || ok "user namespaces blocked"
get --user root -- sh -c 'echo $$ > /sys/fs/cgroup/cgroup.procs' &&
  bad "root moved itself out of the sandbox cgroup" || ok "root cannot leave the sandbox cgroup (read-only /sys)"
get --user root -- sh -c 'echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null; curl -sS --max-time 5 -o /dev/null http://'"$v4:$port" &&
  bad "root escaped the firewall" || ok "firewall still applies to root after an escape attempt"
get --user root -- mount -t tmpfs none /mnt && bad "root could mount" || ok "root cannot mount"
eff=$(get --user root -- sh -c "grep CapEff /proc/self/status | cut -f2")
if [[ -n "$eff" ]] && (( (0x$eff >> 21) & 1 )); then bad "root kept CAP_SYS_ADMIN ($eff)"; else ok "root has no CAP_SYS_ADMIN (CapEff=$eff)"; fi
get --user root -- touch /dev/shm/sbx-shm-test && [[ ! -e /dev/shm/sbx-shm-test ]] &&
  ok "private /dev/shm" || bad "/dev/shm is shared with the host"

echo "== read-only host filesystem"
get --user root --read-only -- touch /etc/sbx-ro-test
[[ ! -e /etc/sbx-ro-test ]] && ok "host filesystem read-only, even for root" || bad "--read-only: wrote /etc/sbx-ro-test"
get --read-only -- sh -c 'echo hi > "$HOME/ok" && cat "$HOME/ok"' | grep -q hi &&
  ok "workspace stays writable with --read-only" || bad "workspace not writable with --read-only"

echo "== escape hatch keeps v0.1 behaviour"
n=$(get --unsafe-no-harden -- sh -c 'ls /proc | grep -c "^[0-9]"')
[[ "${n:-0}" -gt 5 ]] && ok "--unsafe-no-harden execs directly (host /proc, $n processes)" || bad "--unsafe-no-harden still hardened"
get --unsafe-no-harden --allow "$v4:$port" -- curl -sS --max-time 5 -o /dev/null "http://$v4:$port" &&
  ok "firewall works without hardening" || bad "firewall broken without hardening"

left=$(find /sys/fs/cgroup/sbx -mindepth 1 -maxdepth 1 -type d 2>/dev/null)
[[ -z "$left" ]] && ok "no leftover sandbox cgroups after all runs" || bad "leftover sandbox cgroups: $left"

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
