#!/usr/bin/env bash
# Escape attempts and lifecycle checks against a real kernel. Run as root.
# Everything it touches on the host is its own: a veth pair, a dummy
# interface, a socket in /run and a resolver on 127.0.0.77.
set -uo pipefail

BIN=${BIN:-./bin/sbx}
pass=0
fail=0
ok()  { echo "PASS  $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; fail=$((fail + 1)); }
get() { "$BIN" run "$@" 2>/dev/null; }

work=$(mktemp -d)
chmod 755 "$work"
v4=10.254.89.1
port=18089
jobs_=()
cleanup() {
  kill "${jobs_[@]}" 2>/dev/null
  ip link del sbxe0 2>/dev/null
  ip link del sbxe2 2>/dev/null
  rm -f /run/sbx-e2e.sock
  rm -rf "$work"
}
trap cleanup EXIT

ip link add sbxe0 type veth peer name sbxe1 && ip link set sbxe0 up && ip link set sbxe1 up
ip link add sbxe2 type dummy && ip link set sbxe2 up && ip addr add $v4/24 dev sbxe2
(cd "$work" && exec python3 -m http.server --bind 0.0.0.0 $port >/dev/null 2>&1) &
jobs_+=($!)

# A resolver: loop.sbx.test is 127.0.0.1, meta.sbx.test the cloud metadata
# address, everything else below sbx.test the test server.
cat >"$work/dns.py" <<'EOF'
import socket, struct, sys, threading
special = {"loop.sbx.test": "127.0.0.1", "meta.sbx.test": "169.254.169.254"}
def serve(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, port))
    while True:
        q, a = s.recvfrom(4096)
        i, labels = 12, []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
        name, qtype, end = ".".join(labels).lower(), struct.unpack(">H", q[i + 1:i + 3])[0], i + 5
        rr = b""
        if qtype == 1 and name.endswith("sbx.test"):
            rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(special.get(name, sys.argv[1]))
        s.sendto(q[:2] + b"\x81\x80\0\1" + struct.pack(">H", 1 if rr else 0) + b"\0\0\0\0" + q[12:end] + rr, a)
threading.Thread(target=serve, args=("127.0.0.77", 53), daemon=True).start()
serve(sys.argv[1], 5389)
EOF
python3 "$work/dns.py" $v4 & jobs_+=($!)
cat >"$work/unix.py" <<'EOF'
import os, socket
s = socket.socket(socket.AF_UNIX); s.bind("/run/sbx-e2e.sock"); os.chmod("/run/sbx-e2e.sock", 0o666); s.listen(16)
while True: s.accept()
EOF
python3 "$work/unix.py" & jobs_+=($!)
for _ in $(seq 50); do curl -s -o /dev/null "http://$v4:$port" && [[ -S /run/sbx-e2e.sock ]] && break; sleep 0.1; done
up="--dns-upstream $v4:5389"

echo "== nothing gets past the firewall below IP"
cat >"$work/sniff.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(("sbxe1", 0)); s.settimeout(float(sys.argv[1]))
try:
    while b"SBX-ESCAPE" not in s.recv(4096): pass
    print("seen")
except socket.timeout: print("nothing")
EOF
cat >"$work/frame.py" <<'EOF'
import socket
frame = b"\xff" * 6 + b"\2" * 6 + b"\x08\0" + b"SBX-ESCAPE" + b"\0" * 60
for family, typ in ((socket.AF_PACKET, socket.SOCK_RAW), (socket.AF_INET, 10)): # 10: SOCK_PACKET, the old alias
    try:
        s = socket.socket(family, typ, socket.htons(3)); s.bind(("sbxe0", 0) if family == socket.AF_PACKET else ("sbxe0",))
        s.send(frame)
    except OSError as e: print(family, typ, e)
EOF
python3 "$work/sniff.py" 3 >"$work/sniff.host" & h=$!; sleep 0.4; python3 "$work/frame.py" >/dev/null; wait $h
python3 "$work/sniff.py" 3 >"$work/sniff.box" & h=$!; sleep 0.4
get --user root -- python3 "$work/frame.py" >/dev/null; get --user root --no-seccomp -- python3 "$work/frame.py" >/dev/null; wait $h
[[ $(cat "$work/sniff.host") == seen && $(cat "$work/sniff.box") == nothing ]] &&
  ok "root cannot send raw Ethernet frames, with or without seccomp" ||
  bad "raw frames: host '$(cat "$work/sniff.host")', sandbox '$(cat "$work/sniff.box")'"
out=$(get -- python3 -c '
import errno, socket
for f in (40, 38, 43, 31, 44, 17, 21, 30):
    try: socket.socket(f, socket.SOCK_STREAM if f != 38 else 5).close(); print("family", f)
    except OSError as e:
        if e.errno != errno.EAFNOSUPPORT: print("family", f, e)
for f, t in ((1, 1), (2, 1), (2, 2), (10, 1), (10, 2), (16, 3)): socket.socket(f, t).close()
print("done")')
[[ "$out" == done ]] && ok "only unix, IP and netlink sockets exist (no vsock, AF_ALG, ...)" || bad "socket families: $out"
get --user root -- python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)' &&
  ok "root can still open raw IP sockets (ping), which the firewall sees" || bad "raw IP sockets broken for root"

echo "== devices"
dev='import os,sys; os.close(os.open(sys.argv[1], os.O_WRONLY))'
python3 -c "$dev" /dev/kmsg || echo "note: the host cannot open /dev/kmsg either"
get --user root -- python3 -c "$dev" /dev/kmsg && bad "root opened a host device" || ok "root cannot open a host device node"
get --user root --allow-device /dev/kmsg -- python3 -c "$dev" /dev/kmsg && ok "--allow-device" || bad "--allow-device did not allow it"
disk=$(lsblk -dnro NAME,TYPE 2>/dev/null | awk '$2 == "disk" || $2 == "loop" { print "/dev/" $1; exit }')
if [[ -n "$disk" ]]; then
  "$BIN" run --user root --read-only -- head -c 1 "$disk" >/dev/null 2>"$work/disk.log" && bad "root read the host's disk $disk" ||
    { grep -q '"msg":"device".*"access":"r","dev":"b ' "$work/disk.log" && ok "root cannot read the host's disks, and the attempt is logged" || bad "disk: $(cat "$work/disk.log")"; }
fi
out=$(get --user root -- bash -c 'head -c 4 /dev/urandom | wc -c; echo x >/dev/null; head -c 2 /dev/zero | wc -c; echo via-stdout >/dev/stdout')
[[ "$out" == $'4\n2\nvia-stdout' ]] && ok "null, zero, urandom and /dev/stdout work" || bad "basic devices: $out"
out=$(get -- python3 -c '
import os, pty
print(len([p for p in os.listdir("/dev/pts") if p.isdigit()]))
m, s = pty.openpty(); os.write(s, b"hi"); print(os.read(m, 2).decode())')
[[ "$out" == $'0\nhi' ]] && ok "private pseudo-terminals, and they work" || bad "ptys: $out"

echo "== the host's control sockets"
conn='import socket; socket.socket(socket.AF_UNIX).connect("/run/sbx-e2e.sock")'
python3 -c "$conn" || bad "test socket is not up"
get --user root -- python3 -c "$conn" && bad "root reached a host socket in /run" || ok "root cannot reach sockets in the host's /run"
out=$(get --user root --read-only -- find /run -type s)
[[ -z "$out" ]] && ok "no sockets in /run (docker, systemd, D-Bus...)" || bad "sockets: $out"
get --share-run -- python3 -c "$conn" && ok "--share-run" || bad "--share-run does not share /run"
[[ "$(get -- cat /etc/resolv.conf)" == "$(cat /etc/resolv.conf)" ]] && ok "/etc/resolv.conf still resolves" || bad "/etc/resolv.conf broken"
out=$(TMPDIR=/run get --read-only -- sh -c 'echo hi > f && cat "$HOME/f"; pwd')
[[ "$out" == hi$'\n'/run/sbx-* ]] && ok "a workspace inside /run survives the private /run" || bad "workspace in /run: $out"

echo "== inherited descriptors and the terminal"
echo top-secret >"$work/secret"; chmod 600 "$work/secret"
out=$(exec 7<"$work/secret"; get -- sh -c 'cat <&7' ; get -- sh -c 'ls /proc/self/fd | wc -l')
[[ "$out" == 4 ]] && ok "open files of the caller do not leak in" || bad "descriptors leaked: $out"
out=$(get -- python3 -c '
import errno, fcntl
for req in (0x5412, 0x541C, 0x5412 | 1 << 32):
    import ctypes; l = ctypes.CDLL(None, use_errno=True)
    r = l.syscall(ctypes.c_long(16 if __import__("platform").machine() == "x86_64" else 29), ctypes.c_long(0), ctypes.c_ulong(req), b"x")
    print(r, ctypes.get_errno() == errno.EPERM)' | sort -u)
[[ "$out" == "-1 True" ]] && ok "TIOCSTI and TIOCLINUX are blocked" || bad "terminal injection: $out"

echo "== DNS stays closed unless asked for"
cat >"$work/ask.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"\x12\x34\1\0\0\1\0\0\0\0\0\0\6secret\3sbx\4test\0\0\1\0\1", ("127.0.0.77", 53)); s.recv(512)
EOF
python3 "$work/ask.py" || bad "test resolver is not up"
get -- python3 "$work/ask.py" && bad "the host's loopback resolver answered without a DNS rule" || ok "a resolver on loopback needs a rule"
get --allow 127.0.0.77:53 -- python3 "$work/ask.py" && ok "a rule for port 53 opens it" || bad "--allow 127.0.0.77:53 did not open it"
get --allow 127.0.0.77 -- python3 "$work/ask.py" && ok "so does a rule for every port" || bad "--allow 127.0.0.77 did not open it"
get -- curl -sS --max-time 5 -o /dev/null "http://127.0.0.1:$port" && ok "other loopback ports are unaffected" || bad "loopback broken"

echo "== answers cannot point the sandbox at the host"
fetch='import socket,sys; a=socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), socket.AF_INET, socket.SOCK_STREAM)[0][4]; socket.create_connection(a, timeout=3)'
get $up --allow "*.sbx.test" -- python3 -c "$fetch" web.sbx.test $port && ok "an ordinary answer opens its address" || bad "name rule broken"
get $up --no-loopback --allow "*.sbx.test" -- python3 -c "$fetch" loop.sbx.test $port && bad "a name opened 127.0.0.1" || ok "a name that resolves to 127.0.0.1 opens nothing"
"$BIN" run $up --allow "*.sbx.test" -- python3 -c "$fetch" meta.sbx.test 80 2>"$work/meta.log"
grep -q '"msg":"dns".*"refused":\["169.254.169.254"\]' "$work/meta.log" && grep -q '"verdict":"deny".*"dst":"169.254.169.254:80"' "$work/meta.log" &&
  ok "nor does one that resolves to the cloud metadata address" || bad "metadata: $(cat "$work/meta.log")"
get $up --dns-block-private --allow "*.sbx.test" -- python3 -c "$fetch" web.sbx.test $port && bad "--dns-block-private let 10/8 through" || ok "--dns-block-private"

echo "== audit a run, then enforce the policy it wrote"
both="import urllib.request as u; u.urlopen('http://api.sbx.test:$port', timeout=5); u.urlopen('http://$v4:$port', timeout=5)"
get --audit-only --write-policy "$work/policy.txt" $up -- python3 -c "import urllib.request as u; u.urlopen('http://api.sbx.test:$port', timeout=5)"
grep -qx "name:api.sbx.test:$port" "$work/policy.txt" && ok "--write-policy names the destination" || bad "policy: $(cat "$work/policy.txt")"
get --allow-file "$work/policy.txt" $up -- python3 -c "$both" && ok "the workload runs under that policy" || bad "the written policy is not enough"
get --allow-file "$work/policy.txt" $up -- python3 -c "$fetch" api.sbx.test 9 2>/dev/null && bad "policy too wide" || ok "and nothing else is open"
get --write-policy "$work/x" -- true && bad "--write-policy accepted without --audit-only" || ok "--write-policy needs --audit-only"

echo "== a noisy workload cannot flood the log"
"$BIN" run --audit-log "$work/flood.jsonl" -- python3 -c "
import socket
for i in range(20000):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect(('192.0.2.1', 9))
    except PermissionError: pass
    s.close()" 2>/dev/null
lines=$(wc -l <"$work/flood.jsonl"); last=$(tail -1 "$work/flood.jsonl")
[[ $lines -lt 4000 && "$last" == *'"conn_denied":20000'* && "$last" == *'"events_not_logged":'* ]] &&
  ok "20000 denials: $lines log lines, all counted in the summary" || bad "flood: $lines lines, $last"

echo "== lifecycle"
start_long() { # start_long LOG: sets sbx_pid and id
  "$BIN" run --ttl 60s -- sh -c 'sleep 50 & sleep 50' 2>"$1" & sbx_pid=$!
  id=""
  for _ in $(seq 50); do
    id=$(sed -n 's/.*"msg":"sandbox starting","sandbox":"\([0-9a-f]*\)".*/\1/p' "$1")
    [[ -n "$id" && -n "$(cat "/sys/fs/cgroup/sbx/$id/cgroup.procs" 2>/dev/null)" ]] && return
    sleep 0.1
  done
}
remains() { ls -d "/sys/fs/cgroup/sbx/$id" "/run/sbx/$id.json" 2>/dev/null; grep -o "/[^ ]*sbx-$id-[^ ]*" /proc/mounts; ls -d "${TMPDIR:-/tmp}/sbx-$id-"* 2>/dev/null; }
start_long "$work/hup.log"; kill -HUP $sbx_pid; wait $sbx_pid; rc=$?
[[ $rc -eq 130 && -z "$(remains)" ]] && ok "SIGHUP (closed terminal) cleans up" || bad "SIGHUP: rc=$rc, left: $(remains)"
start_long "$work/kill.log"
"$BIN" list | grep -q "^$id  *running" && ok "sbx list shows a running sandbox" || bad "sbx list: $("$BIN" list)"
"$BIN" kill "$id"; wait $sbx_pid; rc=$?
[[ $rc -eq 130 && -z "$(remains)" ]] && ok "sbx kill ends it" || bad "sbx kill: rc=$rc, left: $(remains)"
"$BIN" kill 00000000 2>/dev/null && bad "sbx kill of an unknown ID succeeded" || ok "sbx kill reports an unknown ID"
start_long "$work/dead.log"; dead=$id; kill -KILL $sbx_pid; wait $sbx_pid 2>/dev/null
start_long "$work/alive.log"; alive=$id
for _ in $(seq 30); do [[ -z "$(cat "/sys/fs/cgroup/sbx/$dead/cgroup.procs")" ]] && break; sleep 0.1; done
[[ -z "$(cat "/sys/fs/cgroup/sbx/$dead/cgroup.procs")" ]] && ok "the workload dies with a killed sbx" || bad "workload survived sbx"
"$BIN" list --json | python3 -c "
import json,sys
s={x['id']: x['running'] for x in json.load(sys.stdin)}
sys.exit(0 if s.get('$dead') is False and s.get('$alive') is True else 1)" && ok "sbx list tells dead from running" || bad "list: $("$BIN" list)"
"$BIN" gc | grep -q "removed $dead"; rc=$?
id=$dead; left=$(remains); id=$alive
[[ $rc -eq 0 && -z "$left" && -n "$(cat "/sys/fs/cgroup/sbx/$alive/cgroup.procs")" ]] &&
  ok "sbx gc removes the dead one and leaves the running one alone" || bad "gc: rc=$rc left: $left"
"$BIN" kill "$alive"; wait $sbx_pid
s=$(date +%s%N)
get --dns-upstream 192.0.2.1 --allow-name x.sbx.test -- python3 -c '
import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"\0\1\1\0\0\1\0\0\0\0\0\0\1x\3sbx\4test\0\0\1\0\1", ("9.9.9.9", 53))'
ms=$((($(date +%s%N) - s) / 1000000))
[[ $ms -lt 2000 ]] && ok "exit does not wait for a dead resolver (${ms} ms)" || bad "exit took ${ms} ms"

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
