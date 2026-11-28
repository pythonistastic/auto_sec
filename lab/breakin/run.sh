#!/usr/bin/env bash
# lab/breakin/run.sh - LAB ONLY. Measures, on a throwaway GitHub runner, whether
# exec_watch_lab.py sees what a break-in through a web app does:
#   0  facts about the machine (kernel, AppArmor, audit, journald)
#   1  two web apps with a hole on purpose (webapp.py), as systemd services:
#      one as root, one as www-data, on 127.0.0.1 only
#   2  45 seconds of doing nothing: what does this machine start by itself?
#   3  the break-in: 200 requests to each app that run commands, then the
#      harder cases (a program run from /tmp, from /dev/shm and from memory,
#      a script, a download tool, nested shells, a burst of 300 very short
#      programs, and commands in an SSH login session)
#   3b the same watcher as a locked-down systemd service, in a mount
#      namespace of its own: does it still see everything?
#   3c load: 20000 short programs, four at a time
#   4  what the watcher costs: 4000 short programs with and without it
#   5  the answers (check.py)
# GITHUB-HOSTED RUNNERS ONLY, as root. Results: /tmp/lab-breakin/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this installs a web app with a hole on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=/tmp/lab-breakin
OUT=$W/out
rm -rf "$W"
mkdir -p "$OUT"
say() { printf '\n== %s\n' "$*"; }
PY=(/usr/bin/python3 -I)
WATCH=$HERE/exec_watch_lab.py
WPID=""
watch_start() { # name
  rm -f "$W/ready"
  "${PY[@]}" "$WATCH" --out "$OUT/$1.jsonl" --ready "$W/ready" 2>"$OUT/$1.err" &
  WPID=$!
  for _ in $(seq 50); do [ -e "$W/ready" ] && return 0; sleep 0.1; done
  echo "the watcher did not start: $(cat "$OUT/$1.err")"
  return 1
}
watch_stop() { [ -n "$WPID" ] && kill -TERM "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null; WPID=""; }
hit() { curl -s -m 40 -G --data-urlencode "c=$2" "http://127.0.0.1:$1/run" >/dev/null; }

say "0. the machine"
# shellcheck disable=SC1091
. /etc/os-release
echo "os: $PRETTY_NAME; kernel $(uname -r); $(systemctl --version | head -n 1); $(python3 --version)"
echo "lsm: $(cat /sys/kernel/security/lsm 2>/dev/null)"
echo "apparmor: $(aa-status --enabled 2>/dev/null && echo enabled || echo 'not enabled'); $(apparmor_parser --version 2>/dev/null | head -n 1)"
echo "auditd package: $(dpkg-query -W -f='${db:Status-Abbrev} ${Version}' auditd 2>/dev/null || echo 'not installed'); auditctl: $(command -v auditctl || echo none)"
echo "journald audit socket: $(systemctl is-active systemd-journald-audit.socket 2>/dev/null) / $(systemctl is-enabled systemd-journald-audit.socket 2>/dev/null)"
echo "kernel config: $(grep -E '^CONFIG_(PROC_EVENTS|FANOTIFY|FANOTIFY_ACCESS_PERMISSIONS|AUDIT)=' "/boot/config-$(uname -r)" 2>/dev/null | paste -sd' ' -)"
echo "cpus: $(nproc); cgroup: $(stat -fc %T /sys/fs/cgroup); file systems: $(findmnt -rno FSTYPE | sort | uniq -c | sort -rn | awk '{ printf "%s x%s ", $2, $1 }')"

say "1. two web apps with a hole (127.0.0.1 only)"
install -m 0755 "$HERE/webapp.py" /usr/local/lib/lab-webapp.py
for spec in root:18081 www-data:18082; do
  u=${spec%%:*}
  port=${spec##*:}
  n=lab-webapp-${u%%-*}
  printf '[Unit]\nDescription=LAB web app with a hole (%s)\n[Service]\nUser=%s\nExecStart=/usr/bin/python3 -I /usr/local/lib/lab-webapp.py %s\n' \
    "$u" "$u" "$port" >"/etc/systemd/system/$n.service"
done
systemctl daemon-reload
systemctl start lab-webapp-root.service lab-webapp-www.service
for port in 18081 18082; do
  for _ in $(seq 50); do curl -s -m 2 "http://127.0.0.1:$port/" >/dev/null && break; sleep 0.2; done
done
echo "apps: $(systemctl is-active lab-webapp-root.service) $(systemctl is-active lab-webapp-www.service)"

say "2. 45 seconds of doing nothing"
"${PY[@]}" "$WATCH" --out "$OUT/idle.jsonl" --seconds 45 2>"$OUT/idle.err"
echo "rc=$? $(cat "$OUT/idle.err")"

say "3. the break-in"
watch_start scenario || exit 1
N=200
t0=$(date +%s)
for _ in $(seq "$N"); do
  hit 18081 'id; uname -a; cat /etc/hostname'
  hit 18082 'id; uname -a; cat /etc/hostname'
done
echo "$N requests to each app in $(( $(date +%s) - t0 )) s"
# the harder cases, through the app that runs as root
hit 18081 'cp /usr/bin/id /tmp/lab-id && /tmp/lab-id'
hit 18081 'cp /usr/bin/id /dev/shm/lab-id && /dev/shm/lab-id'
hit 18081 'printf "#!/bin/sh\nuname\n" > /tmp/lab-s.sh; chmod +x /tmp/lab-s.sh; /tmp/lab-s.sh'
hit 18081 'python3 -c "import os; fd = os.memfd_create(\"lab\"); os.write(fd, open(\"/usr/bin/id\", \"rb\").read()); os.execv(\"/proc/self/fd/%d\" % fd, [\"labmem\"])"'
hit 18081 'curl -s -m 2 http://127.0.0.1:9/x; wget -q -T 2 -t 1 -O /dev/null http://127.0.0.1:9/x'
hit 18081 'bash -c "sleep 1; id"'
hit 18082 'sh -c "sh -c \"sh -c id\""'
# shellcheck disable=SC2016  # the app's own shell expands this, not this script
hit 18082 'i=0; while [ $i -lt 300 ]; do /bin/true; i=$((i + 1)); done'
# commands in an SSH login session
if [ -x /usr/sbin/sshd ]; then
  systemctl start ssh.socket >/dev/null 2>&1 || true
  systemctl start ssh.service >/dev/null 2>&1 || true
  ssh-keygen -q -t ed25519 -N '' -f "$W/key"
  install -d -m 700 /root/.ssh
  cat "$W/key.pub" >>/root/.ssh/authorized_keys
  ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
    -i "$W/key" root@127.0.0.1 'id; uname -a; cat /etc/passwd >/dev/null; whoami' >/dev/null 2>"$OUT/ssh.err" \
    && echo "ssh session: ran" || echo "ssh session: FAILED ($(head -c 200 "$OUT/ssh.err"))"
else
  echo "ssh session: no sshd on this runner"
fi
sleep 1
watch_stop
cat "$OUT/scenario.err"

say "3b. the same watcher as a locked-down systemd service (a mount namespace of its own)"
# The service cannot see /home, /root or the real /tmp, and the whole system
# is read-only for it. Does it still see every program, wherever it is run from?
install -m 0755 "$WATCH" /usr/local/lib/lab-exec-watch.py
mkdir -p /run/lab-breakin
cat >/etc/systemd/system/lab-exec-watch.service <<'EOF'
[Unit]
Description=LAB exec watcher (locked down)
[Service]
ExecStart=/usr/bin/python3 -I /usr/local/lib/lab-exec-watch.py --out /run/lab-breakin/svc.jsonl --ready /run/lab-breakin/ready --host-mounts
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
MemoryMax=200M
ReadWritePaths=/run/lab-breakin
EOF
systemctl daemon-reload
systemctl start lab-exec-watch.service
for _ in $(seq 50); do [ -e /run/lab-breakin/ready ] && break; sleep 0.1; done
echo "service: $(systemctl is-active lab-exec-watch.service) $([ -e /run/lab-breakin/ready ] && echo ready || echo 'NOT READY')"
M=50
for _ in $(seq "$M"); do
  hit 18081 'id; uname -a; cat /etc/hostname'
  hit 18082 'id; uname -a; cat /etc/hostname'
done
hit 18081 'cp /usr/bin/id /tmp/lab-id2 && /tmp/lab-id2'
hit 18081 'cp /usr/bin/id /dev/shm/lab-id2 && /dev/shm/lab-id2'
hit 18081 'cp /usr/bin/id /root/lab-id2 && /root/lab-id2'
hit 18081 'cp /usr/bin/id /var/tmp/lab-id2 && /var/tmp/lab-id2'
hit 18081 'python3 -c "import os; fd = os.memfd_create(\"lab\"); os.write(fd, open(\"/usr/bin/id\", \"rb\").read()); os.execv(\"/proc/self/fd/%d\" % fd, [\"labmem\"])"'
sleep 1
echo "the service's memory and CPU: $(systemctl show -p MemoryCurrent -p CPUUsageNSec lab-exec-watch.service | paste -sd' ' -)"
systemctl stop lab-exec-watch.service
cp /run/lab-breakin/svc.jsonl "$OUT/svc.jsonl" 2>/dev/null || echo "no svc.jsonl"
journalctl -u lab-exec-watch.service --no-pager -o cat -n 5 | cut -c1-600

say "3c. load: 4 x 5000 short programs at the same time"
watch_start load || exit 1
t0=$(date +%s%N)
# Wait for the four loops only: a bare `wait` also waits for the watcher,
# which never ends by itself (round 2 hung here until the job's time limit).
loops=()
for _ in 1 2 3 4; do
  ( i=0; while [ "$i" -lt 5000 ]; do /bin/true; i=$((i + 1)); done ) &
  loops+=("$!")
done
wait "${loops[@]}"
t1=$(date +%s%N)
sleep 1
ticks=$(awk '{ print $14 + $15 }' "/proc/$WPID/stat" 2>/dev/null)
rss=$(awk '/^VmRSS:/ { print $2 " kB" }' "/proc/$WPID/status" 2>/dev/null)
watch_stop
echo "20000 programs in $(( (t1 - t0) / 1000000 )) ms; the watcher used ${ticks:-?} CPU ticks (of $(getconf CLK_TCK) per second) and ${rss:-?} of memory"
cat "$OUT/load.err"

say "4. what the watcher costs"
bench() { local a b i; a=$(date +%s%N); i=0; while [ "$i" -lt 4000 ]; do /bin/true; i=$((i + 1)); done; b=$(date +%s%N); echo $(( (b - a) / 1000000 )); }
without=$(bench)
watch_start bench || exit 1
with=$(bench)
cpu0=$(awk '{ print $14 + $15 }' "/proc/$WPID/stat" 2>/dev/null)
watch_stop
echo "4000 short programs: $without ms without the watcher, $with ms with it; the watcher's own CPU ticks: ${cpu0:-?} (of $(getconf CLK_TCK) per second)"

say "5. the answers"
"${PY[@]}" "$HERE/check.py" "$OUT" "$N" "$M"
rc=$?
systemctl stop lab-webapp-root.service lab-webapp-www.service 2>/dev/null
exit "$rc"
