#!/usr/bin/env bash
# lab/breakin/assume.sh - LAB ONLY, round 4. Checks, on a throwaway GitHub
# runner, the assumptions the real build rests on:
#   A  the watcher works as a service with the build's protections, with a
#      capability bounding set on top, and with a stricter set still
#   B  inside that sandbox it can read what it needs: the host's files
#      through /proc/1/root, /proc/net/tcp, other processes' fd links,
#      /run/systemd/sessions
#   C  a unit's own commands (ExecStartPre, ExecStart) are children of
#      process 1; what they start is not
#   D  the LEADER of an SSH session (systemd-logind) is the sshd process
#      whose "Accepted" line is in the journal; the session's programs are
#      in session-N.scope from the first one; su and sudo stay in it
#   E  a listening TCP socket's inode in /proc/net/tcp is found among the
#      fd links of the process that listens (and of nginx's workers)
#   F  names of transient units; the path of a program run inside a
#      PrivateTmp service; a program run from a file system mounted after
#      the watcher started; cron's jobs
# GITHUB-HOSTED RUNNERS ONLY, as root. Results: /tmp/lab-assume/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this installs a web app with a hole on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=/tmp/lab-assume
OUT=$W/out
R=/run/lab-assume
rm -rf "$W" "$R"
mkdir -p "$OUT" "$R"
say() { printf '\n== %s\n' "$*"; }
hit() { curl -s -m 40 -G --data-urlencode "c=$2" "http://127.0.0.1:$1/run" >/dev/null; }
PROT='NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
MemoryMax=200M
ReadWritePaths=/run/lab-assume'
CAPS='CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE'
STRICT='RestrictAddressFamilies=AF_NETLINK AF_UNIX
IPAddressDeny=any
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
RestrictRealtime=true
RestrictNamespaces=true
SystemCallArchitectures=native'
MDWE='MemoryDenyWriteExecute=true'

watch_unit() { # name, extra lines
  printf '[Unit]\nDescription=LAB exec watcher (%s)\n[Service]\nExecStart=/usr/bin/python3 -I /usr/local/lib/lab-exec-watch.py --out %s/%s.jsonl --ready %s/%s.ready --host-mounts\n%s\n%s\n' \
    "$1" "$R" "$1" "$R" "$1" "$PROT" "$2" >"/etc/systemd/system/$1.service"
}
watch_start() { # name
  systemctl daemon-reload
  rm -f "$R/$1.ready"
  systemctl start "$1.service"
  for _ in $(seq 50); do [ -e "$R/$1.ready" ] && break; sleep 0.1; done
  echo "$1: $(systemctl is-active "$1.service") $([ -e "$R/$1.ready" ] && echo ready || echo 'NOT READY')"
  if [ ! -e "$R/$1.ready" ]; then
    journalctl -u "$1.service" --no-pager -o cat -n 12 | cut -c1-400
    return 1
  fi
}
watch_stop() { # name
  echo "$1 memory and CPU: $(systemctl show -p MemoryCurrent -p CPUUsageNSec "$1.service" | paste -sd' ' -)"
  systemctl stop "$1.service"
  cp "$R/$1.jsonl" "$OUT/$1.jsonl" 2>/dev/null || echo "no $1.jsonl"
  journalctl -u "$1.service" --no-pager -o cat -n 4 | cut -c1-500
}
probe() { # name, extra lines, pids...
  local name=$1 extra=$2
  shift 2
  printf '[Unit]\nDescription=LAB sandbox read probe (%s)\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -I /usr/local/lib/lab-probe.py %s/%s.json %s\n%s\n%s\n' \
    "$name" "$R" "$name" "$*" "$PROT" "$extra" >"/etc/systemd/system/$name.service"
  systemctl daemon-reload
  systemctl start "$name.service" || journalctl -u "$name.service" --no-pager -o cat -n 8 | cut -c1-400
  cp "$R/$name.json" "$OUT/$name.json" 2>/dev/null || echo "no $name.json"
}

say "0. the machine"
# shellcheck disable=SC1091
. /etc/os-release
echo "os: $PRETTY_NAME; kernel $(uname -r); $(systemctl --version | head -n 1); $(python3 --version); $(ssh -V 2>&1)"
echo "nginx: $(command -v nginx || echo none); cron: $(systemctl is-active cron 2>/dev/null); docker: $(systemctl is-active docker 2>/dev/null)"

install -m 0755 "$HERE/webapp.py" /usr/local/lib/lab-webapp.py
install -m 0755 "$HERE/exec_watch_lab.py" /usr/local/lib/lab-exec-watch.py
install -m 0755 "$HERE/assume_probe.py" /usr/local/lib/lab-probe.py
printf '[Unit]\nDescription=LAB web app with a hole (root)\n[Service]\nExecStart=/usr/bin/python3 -I /usr/local/lib/lab-webapp.py 18081\n' \
  >/etc/systemd/system/lab-webapp-root.service
systemctl daemon-reload
systemctl start lab-webapp-root.service
for _ in $(seq 50); do curl -s -m 2 "http://127.0.0.1:18081/" >/dev/null && break; sleep 0.2; done
APP=$(systemctl show -p MainPID --value lab-webapp-root.service)
echo "web app: $(systemctl is-active lab-webapp-root.service), pid $APP"
install -d -m 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f "$W/key"
cat "$W/key.pub" >>/root/.ssh/authorized_keys

say "A. the watcher under three sets of protections"
watch_unit lab-w-plain ""
watch_unit lab-w-caps "$CAPS"
watch_unit lab-w-strict "$CAPS
$STRICT"
watch_unit lab-w-mdwe "$CAPS
$STRICT
$MDWE"
for v in lab-w-plain lab-w-caps lab-w-strict lab-w-mdwe; do
  if watch_start "$v"; then
    for _ in $(seq 20); do hit 18081 'id; uname -a; cat /etc/hostname'; done
    hit 18081 'cp /usr/bin/id /root/lab-a && /root/lab-a'
    hit 18081 'cp /usr/bin/id /tmp/lab-a && /tmp/lab-a'
    hit 18081 'python3 -c "import os; fd = os.memfd_create(\"lab\"); os.write(fd, open(\"/usr/bin/id\", \"rb\").read()); os.execv(\"/proc/self/fd/%d\" % fd, [\"labmem\"])"'
    sleep 1
    watch_stop "$v"
  fi
done

say "B. what the sandbox can read"
NGX=""
if command -v nginx >/dev/null 2>&1; then
  systemctl start nginx 2>/dev/null || true
  sleep 1
  NGX=$(pgrep -x nginx | head -n 4 | paste -sd' ' -)
  echo "nginx: $(systemctl is-active nginx 2>/dev/null), pids: ${NGX:-none}"
fi
# shellcheck disable=SC2086  # a list of pids, split on purpose
probe lab-probe-caps "$CAPS" $APP $NGX
# shellcheck disable=SC2086
probe lab-probe-strict "$CAPS
$STRICT" $APP $NGX
cat "$OUT/lab-probe-caps.json" 2>/dev/null
echo "--- strict:"
cat "$OUT/lab-probe-strict.json" 2>/dev/null

say "C to F. one watcher (the plain protections), many small cases"
watch_start lab-w-plain || exit 1
# C: a unit's own commands, and what they start
cat >/etc/systemd/system/lab-pre.service <<'EOF'
[Unit]
Description=LAB a unit with a start script
[Service]
Type=oneshot
ExecStartPre=/bin/sh -c 'id >/dev/null'
ExecStart=/usr/bin/python3 -I -c 'import subprocess; subprocess.run(["uname"], stdout=subprocess.DEVNULL)'
EOF
# F: a service with a /tmp of its own
cat >/etc/systemd/system/lab-ptmp.service <<'EOF'
[Unit]
Description=LAB a service with PrivateTmp
[Service]
Type=oneshot
PrivateTmp=true
ExecStart=/bin/sh -c 'cp /usr/bin/id /tmp/lab-p && /tmp/lab-p >/dev/null'
EOF
systemctl daemon-reload
systemctl start lab-pre.service
systemctl start lab-ptmp.service
# F: transient units
systemd-run --wait --quiet /usr/bin/id >/dev/null 2>&1
systemd-run --wait --quiet --unit lab-named /usr/bin/uname >/dev/null 2>&1
systemd-run --scope --quiet /usr/bin/hostname >/dev/null 2>&1
# F: a file system mounted after the watcher started
mkdir -p /mnt/lab-new
mount -t tmpfs tmpfs /mnt/lab-new
cp /usr/bin/id /mnt/lab-new/lab-n
hit 18081 '/mnt/lab-new/lab-n'
# D: an SSH session
systemctl start ssh.socket >/dev/null 2>&1 || true
systemctl start ssh.service >/dev/null 2>&1 || true
cat >"$W/sess.sh" <<'EOF'
echo "SESSION=${XDG_SESSION_ID:-none}"
echo "CGROUP=$(cat /proc/self/cgroup | paste -sd' ' -)"
grep -E '^(LEADER|USER|REMOTE_HOST|SERVICE|TTY|SCOPE|CLASS|TYPE)=' "/run/systemd/sessions/${XDG_SESSION_ID:-none}" 2>&1
id >/dev/null; whoami >/dev/null; uname -a >/dev/null
su -s /bin/sh -c 'hostname >/dev/null' nobody
sudo -n /usr/bin/uptime >/dev/null
echo "SHELL_PID=$$ SHELL_PPID=$PPID"
EOF
chmod 755 "$W" "$W/sess.sh"
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
  -i "$W/key" root@127.0.0.1 "sh $W/sess.sh" >"$OUT/ssh-session.txt" 2>"$OUT/ssh.err" \
  && echo "ssh session: ran" || echo "ssh session: FAILED ($(head -c 200 "$OUT/ssh.err"))"
cat "$OUT/ssh-session.txt"
sleep 1
journalctl --since "-10min" -o json --no-pager 2>/dev/null | python3 -c '
import json, sys
for ln in sys.stdin:
    try:
        r = json.loads(ln)
    except ValueError:
        continue
    m = r.get("MESSAGE")
    if isinstance(m, str) and m.startswith("Accepted "):
        print(json.dumps({"pid": r.get("_PID"), "exe": r.get("_EXE"), "ident": r.get("SYSLOG_IDENTIFIER"),
                          "unit": r.get("_SYSTEMD_UNIT"), "msg": m[:40]}))
' >"$OUT/accepted.jsonl"
echo "Accepted lines in the journal:"
cat "$OUT/accepted.jsonl"
# F: cron
if [ "$(systemctl is-active cron 2>/dev/null)" = active ]; then
  echo '* * * * * root /usr/bin/whoami >/dev/null 2>&1' >/etc/cron.d/lab-assume
  chmod 644 /etc/cron.d/lab-assume
  echo "cron: waiting 75 s for one job"
  sleep 75
  rm -f /etc/cron.d/lab-assume
else
  echo "cron: not active on this runner"
fi
watch_stop lab-w-plain
cp "$R/lab-w-plain.jsonl" "$OUT/cases.jsonl" 2>/dev/null

say "the answers"
python3 -I "$HERE/assume_check.py" "$OUT"
rc=$?
systemctl stop lab-webapp-root.service nginx 2>/dev/null
umount /mnt/lab-new 2>/dev/null
exit "$rc"
