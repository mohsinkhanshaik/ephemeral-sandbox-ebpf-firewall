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
cleanup() {
  [[ -n "$srv" ]] && kill "$srv" 2>/dev/null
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
