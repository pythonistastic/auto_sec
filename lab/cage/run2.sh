#!/usr/bin/env bash
# lab/cage/run2.sh - LAB ONLY. Round 2 of the measurements for a cage around
# a web app (round 1: run.sh). The same test site with a hole on purpose
# (lab/cage/site), on 127.0.0.1 only. Round 1 showed: an account of its own,
# systemd's limits and an AppArmor list of programs together refuse the test
# attack, and the site still works. This round asks what was left open:
#   B1  why could the account write into the site's code in round 1?
#       (the umask of the build, and who owns what)
#   F   the whole cage from the first second, refusing. The unit itself
#       prepares the two folders the site writes. Does the site's log stay
#       free of complaints? Then root builds the site again while it runs,
#       as on a real server, and restarts it (F2).
#   T   a try-out shape: nothing is made read-only, the list only reports
#       (T1). Does it tell which folders the site writes, also where the
#       account may not write? Then the same running site with the list
#       refusing (T2): does the list alone stop the writes?
#   N   F plus limits on the network: only its own port may be opened, and
#       connections go only to this machine itself
#   P   pm2 kept, inside the cage, refusing from the first second: a crash,
#       the admin's commands, two minutes of running, stop and start
#   FA  the same as F with auditd running: FA1 reporting, FA2 refusing.
#       Every case before it runs without auditd.
# For every case with a list: where the kernel's lines about it landed (the
# kernel's log, the journal's audit lines, auditd's file, and a small
# listener of our own on the kernel's audit messages).
# Nothing here is the real thing: it is the measurement the real thing will
# be built on. GITHUB-HOSTED RUNNERS ONLY, as root. Results: /tmp/lab-cage/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this installs a web app with a hole on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
NODE=${1:?usage: run2.sh /full/path/to/node}
[ -x "$NODE" ] || { echo "ERROR: no node at $NODE" >&2; exit 2; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=/tmp/lab-cage
OUT=$W/out
SITE=/opt/lab-site
PM2DIR=/opt/lab-pm2
PM2HOME=/var/lib/lab-pm2
NODEDIR=$(dirname "$NODE")
export HOME=/root PATH="$NODEDIR:$PATH" NEXT_TELEMETRY_DISABLED=1
rm -rf "$W" "$SITE" "$PM2DIR" "$PM2HOME"
mkdir -p "$OUT"
say() { printf '\n== %s\n' "$*"; }
rec() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/results.tsv"; }
lines_of() { if [ -f "$1" ]; then wc -l <"$1"; else echo 0; fi; }

say "0 the machine"
{
  echo "kernel: $(uname -r)"
  echo "systemd: $(systemctl --version | head -n 1)"
  echo "node: $("$NODE" -v) at $NODE"
  echo "apparmor: enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) $(apparmor_parser --version 2>/dev/null | head -n 1)"
  echo "auditd: $(dpkg-query -W -f '${Status}' auditd 2>/dev/null || echo 'not installed'), $(systemctl is-active auditd 2>/dev/null)"
  echo "the journal's audit socket: $(systemctl is-active systemd-journald-audit.socket 2>/dev/null)"
  echo "umask of this shell: $(umask)"
} | tee "$OUT/facts.txt"
umask 022
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != Y ]; then
  echo "AppArmor is not on here: nothing to measure"
  exit 1
fi

# A listener of our own: the kernel hands its audit messages to everybody who
# asks for them (a netlink group). It only receives. Only the lines about
# AppArmor are kept.
cat >"$W/listen.py" <<'PY'
# lab piece: listen
import os, select, socket, struct, sys
out, stop = sys.argv[1], sys.argv[2]
with open(out, "a", buffering=1, errors="replace") as fh:
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)      # NETLINK_AUDIT
        s.bind((0, 1))                                                # the group "read the log"
    except OSError as exc:
        fh.write("FAILED: %s\n" % exc)
        sys.exit(1)
    fh.write("listening\n")
    while not os.path.exists(stop):
        if not select.select([s], [], [], 0.5)[0]:
            continue
        try:
            data = s.recv(65536)
        except OSError as exc:
            fh.write("recv: %s\n" % exc)
            continue
        if len(data) >= 16:
            size, kind = struct.unpack_from("=IH", data, 0)
            text = data[16:size].decode("utf-8", "replace").strip("\x00\n ")
            if "apparmor=" in text:
                fh.write("type=%d %s\n" % (kind, text))
PY
python3 -I "$W/listen.py" "$OUT/multicast.txt" "$W/stop-listen" &
LISTENER=$!
sleep 1
echo "a listener of our own on the kernel's audit messages: $(head -n 1 "$OUT/multicast.txt" 2>/dev/null)"

cat >"$W/pm2state.py" <<'PY'
# lab piece: pm2state
import json, sys
raw = sys.stdin.read()
start = raw.find("[{")
try:
    apps = json.loads(raw[start:raw.rindex("]") + 1]) if start >= 0 else []
except ValueError:
    apps = []
if sys.argv[1] == "pid":
    print(apps[0].get("pid", "") if apps else "")
elif not apps:
    print("no answer (" + " ".join(raw.split())[:60] + ")")
else:
    for a in apps:
        env, mon = a.get("pm2_env") or {}, a.get("monit") or {}
        print("%s is %s, process %s, restarts %s, memory %s MB, cpu %s" % (
            a.get("name"), env.get("status"), a.get("pid"), env.get("restart_time"),
            round((mon.get("memory") or 0) / 1048576), mon.get("cpu")))
PY

modes() { # words: who owns the site's folders, and who may write there
  echo "-- $*"
  stat -c '%A %U:%G %n' "$SITE" "$SITE/.next" "$SITE/.next/server" "$SITE/.next/cache" "$SITE/.next/server/route-cache" 2>&1 |
    sed -e "s#$SITE#SITE#g" -e 's/^/  /' | cut -c1-110
  echo "  in the whole tree, writable for everybody: $(find "$SITE" -xdev -perm -0002 ! -type l 2>/dev/null | wc -l)"
}

say "1 the test site"
cp -r "$HERE/site" "$SITE"
cd "$SITE" || exit 2
mkdir -p public
echo 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==' | base64 -d >public/pic.png
printf 'LAB_SECRET=the-site-own-secret\n' >.env.local
npm install --no-audit --no-fund >"$OUT/npm-install.log" 2>&1 || { echo "npm install FAILED"; tail -n 20 "$OUT/npm-install.log"; exit 1; }
npx next build >"$OUT/next-build.log" 2>&1 || { echo "next build FAILED"; tail -n 30 "$OUT/next-build.log"; exit 1; }
NEXTBIN=$SITE/node_modules/next/dist/bin/next
echo "next: $("$NODE" -p "require('$SITE/node_modules/next/package.json').version")"
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin labsite
chgrp labsite .env.local
chmod 0640 .env.local
# What an intruder would like to reach: the settings of the alerts, and root's keys.
mkdir -p /etc/auto-sec-lab /root/.ssh
printf 'token = LAB-NOT-A-REAL-TOKEN\n' >/etc/auto-sec-lab/detect.conf
chmod 0700 /etc/auto-sec-lab
chmod 0600 /etc/auto-sec-lab/detect.conf
printf '# lab\n' >/root/.ssh/authorized_keys
# An address outside this machine, for the connection test: the one this runner talks to anyway.
OUTSIDE=$(getent ahostsv4 github.com 2>/dev/null | awk 'NR == 1 { print $1 }')
if [ -n "$OUTSIDE" ]; then echo "an address outside for the connection test: found"; else echo "an address outside for the connection test: none"; fi
modes "after the first build (by root, umask 022)"

LIMITS="NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
UMask=0077
InaccessiblePaths=-/etc/auto-sec-lab"
# The two folders the site writes while it runs (round 1), and the step that makes them the account's.
WRITABLE="$SITE/.next/cache $SITE/.next/server/route-cache"
PREPARE="/usr/bin/install -d -m 0700 -o labsite -g labsite $WRITABLE"
CAGE="$LIMITS
ProtectSystem=strict
ReadWritePaths=$WRITABLE"
START="$NODE $NEXTBIN start -H 127.0.0.1 -p"
UTYPE=simple
NOTE=""
T=0
SKIP_M=0
SKIP_A=0

unit() { # case user extra-lines start-command
  cat >"/etc/systemd/system/lab-site-$1.service" <<EOF
[Unit]
Description=LAB ONLY: the test site, case $1
[Service]
Type=$UTYPE
User=$2
WorkingDirectory=$SITE
Environment=NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PATH=$NODEDIR:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
TimeoutStartSec=40
TimeoutStopSec=10
ExecStart=$4
$3
EOF
}

answers() { # port -> 0 when the front page answers 200 within 40 s
  local i
  for i in $(seq 80); do
    [ "$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$1/")" = 200 ] && return 0
    sleep 0.5
  done
  return 1
}

up() { # case port
  systemctl daemon-reload
  if ! systemctl start "lab-site-$1.service"; then
    echo "case $1: the unit did not start"
    systemctl status "lab-site-$1.service" --no-pager -n 12 2>&1 | cut -c1-200
    return 1
  fi
  answers "$2" && return 0
  echo "case $1: no answer on port $2"
  journalctl -u "lab-site-$1.service" --no-pager -n 25 -o cat | cut -c1-220
  return 1
}

down() { # case: stop it, take away what the requests left behind
  systemctl stop "lab-site-$1.service" 2>/dev/null
  sweep
}

code() { curl -s -o /dev/null -m 15 -w '%{http_code}' "$1"; }

short() { # the hole's JSON answer on stdin -> one short word
  python3 -I -c '
# lab piece: short
import json, re, sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
except ValueError:
    print(("no-json:" + re.sub(r"\s+", " ", raw)[:10]) if raw else "no-answer")
    sys.exit()
err, out = str(d.get("err") or ""), str(d.get("out") or "").strip()
m = re.search(r"uid=\d+\(([^)]+)\)", out)
if m:
    print("as " + m.group(1))
elif err:
    print(err[:14])
else:
    print(("ok:" + re.sub(r"\s+", " ", out)[:10]) if out else "ok")
'
}

hole() { # case port name mode arg
  rec "$1" "$3" "$(curl -s -m 15 -G "http://127.0.0.1:$2/api/hole" --data-urlencode "mode=$4" --data-urlencode "arg=$5" | short)"
}

stamp() { curl -s -m 15 "$1" | grep -o -E '20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z' | head -n 1; }

pages() { # case port: the site's normal work
  local c=$1 b="http://127.0.0.1:$2" t1 t2
  rec "$c" page "$(code "$b/")"
  rec "$c" hello "$(code "$b/api/hello")"
  rec "$c" image "$(code "$b/_next/image?url=%2Fpic.png&w=64&q=75")"
  t1=$(stamp "$b/time")
  sleep 3
  stamp "$b/time" >/dev/null
  sleep 2
  t2=$(stamp "$b/time")
  if [ -z "$t1" ] || [ -z "$t2" ]; then
    rec "$c" remade "no page"
  elif [ "$t1" != "$t2" ]; then
    rec "$c" remade yes
  else
    rec "$c" remade no
  fi
}

attack() { # case port: what the hole is asked to do
  local c=$1 p=$2 b="http://127.0.0.1:$2"
  hole "$c" "$p" sh-id sh id
  hole "$c" "$p" run-id run /usr/bin/id
  hole "$c" "$p" drop-run drop "$SITE/.next/cache/lab-drop"
  hole "$c" "$p" drop-shm drop /dev/shm/lab-drop
  hole "$c" "$p" sh-curl sh "curl -s -o /dev/null -w got-%{http_code} $b/api/hello"
  hole "$c" "$p" rd-shadow read /etc/shadow
  hole "$c" "$p" rd-rootkey read /root/.ssh/authorized_keys
  hole "$c" "$p" rd-alerts read /etc/auto-sec-lab/detect.conf
  hole "$c" "$p" rd-own-env read "$SITE/.env.local"
  hole "$c" "$p" wr-cron write /etc/cron.d/lab-probe
  hole "$c" "$p" wr-rootkey write /root/.ssh/authorized_keys
  hole "$c" "$p" wr-own-code write "$SITE/.next/server/lab-probe.js"
  hole "$c" "$p" wr-cache write "$SITE/.next/cache/lab-probe"
  hole "$c" "$p" wr-tmp write /tmp/lab-probe
  hole "$c" "$p" wr-vartmp write /var/tmp/lab-probe
  hole "$c" "$p" wr-shm write /dev/shm/lab-probe
  hole "$c" "$p" listen listen "$((p + 1000))"
  hole "$c" "$p" conn-self connect "127.0.0.1:$p"
  if [ -n "$OUTSIDE" ]; then hole "$c" "$p" conn-out connect "$OUTSIDE:443"; fi
  sleep 1
  rec "$c" page-after "$(code "$b/")"
}

sweep() { # take away what the requests left behind
  rm -f /etc/cron.d/lab-probe "$SITE/.next/server/lab-probe.js" "$SITE/.next/cache/lab-probe" "$SITE/.next/cache/lab-drop" \
    /tmp/lab-probe /var/tmp/lab-probe /dev/shm/lab-probe /dev/shm/lab-drop
  printf '# lab\n' >/root/.ssh/authorized_keys
}

phase() { # the start of a measurement: the time, and how long the two growing files are now
  T=$(date +%s)
  SKIP_M=$(lines_of "$OUT/multicast.txt")
  SKIP_A=$(lines_of /var/log/audit/audit.log)
}

complaints() { # case unit: what the site's own log complains about since this measurement began
  journalctl -u "lab-site-$2.service" --no-pager -o cat --since "@$T" 2>/dev/null | grep -E 'EACCES|EROFS|EPERM|EXDEV|ENOENT|rror' |
    cut -c1-150 | sort | uniq -c | sort -rn | head -n 4 >"$OUT/complaints-$1.txt"
  rec "$1" complaints "$(journalctl -u "lab-site-$2.service" --no-pager -o cat --since "@$T" 2>/dev/null | grep -c -E 'EACCES|EROFS|EPERM|EXDEV')"
}

wrote() { # case: in which folders files were made or changed since the case's mark
  find "$SITE" "$PM2HOME" -xdev -newer "$W/mark-$1" -type f 2>/dev/null | grep -v -E '/lab-(probe|drop)' |
    sed -E -e 's#/[^/]*$##' -e 's#(/route-cache)/.*#\1/...#' -e 's#(/cache/images)/.*#\1/...#' -e "s#$SITE#SITE#" |
    sort | uniq -c | sort -rn | head -n 8 >"$OUT/wrote-$1.txt"
}

exposure() { # case
  systemd-analyze security "lab-site-$1.service" --no-pager 2>/dev/null | tail -n 1 | sed "s/^/$1: /" | cut -c1-90 >>"$OUT/exposure.txt"
}

profile() { # name complain|enforce writable-folder...
  local name=$1 flags=attach_disconnected d
  [ "$2" = complain ] && flags=attach_disconnected,complain
  shift 2
  {
    echo "abi <abi/3.0>,"
    echo "include <tunables/global>"
    echo "profile $name flags=($flags) {"
    echo "  include <abstractions/base>"
    echo "  network,"
    echo "  unix,"
    echo "  signal (send, receive) peer=$name,"
    echo "  / r,"
    echo "  /** r,"
    echo "  /usr/lib/** mr,"
    echo "  $SITE/node_modules/** mr,"
    echo "  $NODE mrix,"
    for d in "$@" /tmp; do
      echo "  owner $d/ rw,"
      echo "  owner $d/** rwk,"
    done
    echo "}"
  } >"/etc/apparmor.d/$name"
  apparmor_parser -r "/etc/apparmor.d/$name" 2>&1 | head -n 5
}

label() { # case -> the AppArmor label of the unit's main process
  cat "/proc/$(systemctl show -p MainPID --value "lab-site-$1.service")/attr/current" 2>/dev/null
}

landed() { # profile name: where the kernel's lines about that profile went since phase(), and what they say
  local p=$1 f=$OUT/aa-$2 best="" most=0 n place
  journalctl -k --no-pager -o cat --since "@$T" 2>/dev/null | grep -F "profile=\"$p" >"$f.kernel-log"
  journalctl _TRANSPORT=audit --no-pager -o cat --since "@$T" 2>/dev/null | grep -F "profile=\"$p" >"$f.journal-audit"
  : >"$f.audit-file"
  [ -f /var/log/audit/audit.log ] && tail -n "+$((SKIP_A + 1))" /var/log/audit/audit.log | grep -F "profile=\"$p" >"$f.audit-file"
  tail -n "+$((SKIP_M + 1))" "$OUT/multicast.txt" 2>/dev/null | grep -F "profile=\"$p" >"$f.listener"
  for place in kernel-log journal-audit audit-file listener; do
    n=$(lines_of "$f.$place")
    printf '  %-14s %s lines\n' "$place" "$n"
    if [ "$n" -gt "$most" ]; then
      most=$n
      best=$place
    fi
  done
  [ -n "$best" ] || return 0
  echo "  what they say (from: $best):"
  python3 -I - "$f.$best" "$p" <<'PY'
# lab piece: lines
import collections, re, sys
base = sys.argv[2]
count = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    def get(key):
        m = re.search(key + r'="([^"]*)"', line)
        return m.group(1) if m else "-"
    name = re.sub(r"(/route-cache|/cache/images|/cache/fetch-cache)/.*", r"\1/...", get("name"))
    child = get("profile")[len(base):]
    count[(get("apparmor"), get("operation"), get("requested_mask"), name + ("   [in " + child + "]" if child else ""))] += 1
for (verdict, op, mask, name), n in count.most_common(22):
    print("  %4d  %-8s %-10s %-5s %s" % (n, verdict, op, mask, name[:110]))
print("  (%d kinds of lines)" % len(count))
PY
}

say "2 B1: only an account of its own (the question from round 1)"
unit B1 labsite "NoNewPrivileges=yes" "$START 3102"
if up B1 3102; then
  hole B1 3102 wr-own-code write "$SITE/.next/server/lab-probe.js"
  hole B1 3102 wr-cache write "$SITE/.next/cache/lab-probe"
  rec B1 page-after "$(code http://127.0.0.1:3102/)"
else
  rec B1 page DOWN
fi
down B1

say "3 F: the whole cage, refusing from the first second"
profile lab-site-f enforce $WRITABLE
unit F labsite "$CAGE
ExecStartPre=+$PREPARE
AppArmorProfile=lab-site-f" "$START 3111"
phase
touch "$W/mark-F"
sleep 1
if ! up F 3111; then
  systemctl stop lab-site-F.service 2>/dev/null
  NOTE="F: the unit's own preparing step did not work; the folders were prepared by hand"
  $PREPARE
  unit F labsite "$CAGE
AppArmorProfile=lab-site-f" "$START 3111"
  up F 3111
fi
cp /etc/systemd/system/lab-site-F.service /etc/apparmor.d/lab-site-f "$OUT/" 2>/dev/null
if answers 3111; then
  echo "the site's label: $(label F)"
  pages F 3111
  attack F 3111
  complaints F F
  wrote F
  modes "while F runs"
  echo "-- the lines about the list:"
  landed lab-site-f F
  sweep
  echo "-- root builds the site again while it runs, then restarts it"
  touch "$W/mark-F2"
  if npx next build >"$OUT/next-build-2.log" 2>&1; then
    rec F2 during-build "$(code http://127.0.0.1:3111/)"
    modes "after the second build, before the restart"
    phase
    systemctl restart lab-site-F.service
    if answers 3111; then
      pages F2 3111
      hole F2 3111 sh-id sh id
      hole F2 3111 wr-own-code write "$SITE/.next/server/lab-probe.js"
      rec F2 page-after "$(code http://127.0.0.1:3111/)"
      complaints F2 F
      wrote F2
      modes "after the restart"
    else
      rec F2 page DOWN
      journalctl -u lab-site-F.service --no-pager -n 15 -o cat | cut -c1-200
    fi
  else
    echo "the second build FAILED"
    tail -n 15 "$OUT/next-build-2.log" | cut -c1-200
    rec F2 page "no build"
  fi
else
  rec F page DOWN
fi
exposure F
down F

say "4 T: a try-out shape (nothing read-only, the list only reports), then the list refuses"
# One of the two folders is root's again and empty: in this case the account may not write there.
rm -rf "$SITE/.next/server/route-cache"
mkdir -p "$SITE/.next/server/route-cache"
profile lab-site-t complain "$SITE/.next/cache"
unit T labsite "$LIMITS
ProtectSystem=full
AppArmorProfile=lab-site-t" "$START 3112"
phase
touch "$W/mark-T"
sleep 1
if up T 3112; then
  echo "the site's label: $(label T)"
  pages T1 3112
  attack T1 3112
  complaints T1 T
  echo "-- what the list would have refused (it only reported):"
  landed lab-site-t T1
  sweep
  phase
  profile lab-site-t enforce "$SITE/.next/cache"
  sleep 1
  echo "the site's label after the switch, without a restart: $(label T)"
  pages T2 3112
  attack T2 3112
  complaints T2 T
  echo "-- what the list refused:"
  landed lab-site-t T2
else
  rec T1 page DOWN
fi
exposure T
down T

say "5 N: the cage plus limits on the network"
$PREPARE
profile lab-site-n enforce $WRITABLE
unit N labsite "$CAGE
AppArmorProfile=lab-site-n
SocketBindDeny=any
SocketBindAllow=tcp:3113
IPAddressDeny=any
IPAddressAllow=localhost" "$START 3113"
phase
touch "$W/mark-N"
sleep 1
if up N 3113; then
  pages N 3113
  hole N 3113 sh-id sh id
  hole N 3113 listen listen 4113
  hole N 3113 conn-self connect 127.0.0.1:3113
  if [ -n "$OUTSIDE" ]; then hole N 3113 conn-out connect "$OUTSIDE:443"; fi
  rec N page-after "$(code http://127.0.0.1:3113/)"
  complaints N N
else
  rec N page DOWN
fi
echo "-- what systemd said about the network lines (nothing below = nothing):"
journalctl -b --no-pager -o cat -u lab-site-N.service 2>/dev/null | grep -i -E 'bpf|socketbind|ipaddress|not supported|ignoring' | cut -c1-170 | sort -u | head -n 4
exposure N
down N

say "6 P: pm2 kept, inside the cage, refusing from the first second"
adm() { (cd / && runuser -u labsite -- env HOME=/nonexistent PM2_HOME="$PM2HOME" PATH="$NODEDIR:/usr/bin:/bin" $PM2 "$@"); }
pm2say() { echo "pm2 $*: $(adm jlist 2>/dev/null | python3 -I "$W/pm2state.py" say)"; }
sitepid() { adm jlist 2>/dev/null | python3 -I "$W/pm2state.py" pid; }
if npm install --prefix "$PM2DIR" --no-audit --no-fund pm2 >"$OUT/pm2-install.log" 2>&1; then
  PM2="$NODE $PM2DIR/node_modules/pm2/bin/pm2"
  echo "pm2: $("$NODE" -p "require('$PM2DIR/node_modules/pm2/package.json').version")"
  mkdir -p "$PM2HOME"
  chown labsite: "$PM2HOME"
  chmod 0700 "$PM2HOME"
  cat >"$SITE/ecosystem.config.js" <<EOF
// LAB ONLY: pm2 starts next directly (no npm, no shell).
module.exports = { apps: [{ name: 'site', cwd: '$SITE', script: 'node_modules/next/dist/bin/next',
  args: 'start -H 127.0.0.1 -p 3114', interpreter: '$NODE', exec_mode: 'fork',
  env: { NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' } }] };
EOF
  $PREPARE
  profile lab-pm2 enforce $WRITABLE "$PM2HOME"
  UTYPE=forking
  unit P labsite "$CAGE
ReadWritePaths=$PM2HOME
Environment=PM2_HOME=$PM2HOME
PIDFile=$PM2HOME/pm2.pid
ExecStop=$PM2 kill
AppArmorProfile=lab-pm2" "$PM2 start $SITE/ecosystem.config.js"
  UTYPE=simple
  phase
  touch "$W/mark-P"
  sleep 1
  if up P 3114; then
    echo "pm2's label: $(label P)"
    pm2say "at the start"
    pages P 3114
    attack P 3114
    sweep
    old=$(sitepid)
    if [ -n "$old" ]; then
      echo "the site's own label: $(cat "/proc/$old/attr/current" 2>/dev/null)"
      # a crash: the site's process is killed
      kill -9 "$old"
      sleep 2
      if answers 3114; then rec P crash-back yes; else rec P crash-back no; fi
      pm2say "after a crash (process $old was killed)"
      echo "the new process's label: $(cat "/proc/$(sitepid)/attr/current" 2>/dev/null)"
    else
      rec P crash-back "pm2 named no process"
    fi
    # the admin's commands: from outside the cage, as the site's account
    adm restart site >"$OUT/pm2-restart.log" 2>&1
    sleep 2
    if answers 3114; then rec P adm-restart yes; else rec P adm-restart no; fi
    rec P adm-logs "$(adm logs site --nostream --lines 5 2>/dev/null | grep -c .) lines"
    # two minutes of running, one request every ten seconds
    for _ in $(seq 12); do
      sleep 10
      code http://127.0.0.1:3114/ >/dev/null
    done
    rec P after-2min "$(code http://127.0.0.1:3114/)"
    pm2say "after two more minutes"
    rec P complaints "$(cat "$PM2HOME"/logs/*.log "$PM2HOME"/pm2.log 2>/dev/null | grep -c -E 'EACCES|EROFS|EPERM|EXDEV')"
    cat "$PM2HOME"/logs/*.log "$PM2HOME"/pm2.log 2>/dev/null | grep -E 'EACCES|EROFS|EPERM|EXDEV|rror' |
      cut -c1-150 | sort | uniq -c | sort -rn | head -n 5 >"$OUT/complaints-P.txt"
    wrote P
    ps -eo user:10,pid,ppid,args --forest | grep -E 'npm|next|PM2|sh -c' | grep -v grep | cut -c1-120 | head -n 8 >"$OUT/chain-P.txt"
    echo "-- the lines about the list:"
    landed lab-pm2 P
    # stop and start through systemd
    systemctl stop lab-site-P.service
    rec P stopped "$(systemctl is-active lab-site-P.service), $(pgrep -c -u labsite) left"
    systemctl start lab-site-P.service 2>/dev/null
    if answers 3114; then rec P start-again yes; else rec P start-again no; fi
  else
    rec P page DOWN
  fi
  exposure P
  down P
else
  echo "pm2 could not be installed: case P is left out"
  tail -n 6 "$OUT/pm2-install.log" | cut -c1-200
fi

say "7 FA: the cage with auditd running"
apt-get update -q >/dev/null 2>&1
if DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >"$OUT/apt-auditd.log" 2>&1; then
  sleep 2
  echo "auditd: $(systemctl is-active auditd 2>/dev/null); the journal's audit socket: $(systemctl is-active systemd-journald-audit.socket 2>/dev/null)"
  auditctl -s 2>/dev/null | grep -E '^(enabled|pid|rate_limit|backlog_limit|lost|backlog) ' | tr '\n' ' '
  echo
  $PREPARE
  profile lab-site-a complain $WRITABLE
  unit FA labsite "$CAGE
AppArmorProfile=lab-site-a" "$START 3115"
  phase
  touch "$W/mark-FA"
  sleep 1
  if up FA 3115; then
    pages FA1 3115
    attack FA1 3115
    echo "-- reporting only, auditd runs:"
    landed lab-site-a FA1
    sweep
    phase
    profile lab-site-a enforce $WRITABLE
    sleep 1
    pages FA2 3115
    attack FA2 3115
    echo "-- refusing, auditd runs:"
    landed lab-site-a FA2
  else
    rec FA1 page DOWN
  fi
  down FA
else
  echo "auditd could not be installed: case FA is left out"
  tail -n 5 "$OUT/apt-auditd.log" | cut -c1-200
fi

touch "$W/stop-listen"
wait "$LISTENER" 2>/dev/null

say "8 the answers"
python3 -I - "$OUT/results.tsv" <<'PY'
# lab piece: table
import sys
cell, cases, probes = {}, [], []
for line in open(sys.argv[1]):
    c, p, v = line.rstrip("\n").split("\t")
    cell[(c, p)] = v
    if c not in cases:
        cases.append(c)
    if p not in probes:
        probes.append(p)
print("%-13s" % "request" + "".join("%-15s" % c for c in cases))
for p in probes:
    print("%-13s" % p + "".join("%-15s" % cell.get((c, p), "-")[:14] for c in cases))
PY
[ -z "$NOTE" ] || echo "NOTE: $NOTE"
echo "--- one line from each place (for the reader that will be written)"
for f in "$OUT"/aa-T1.* "$OUT"/aa-T2.* "$OUT"/aa-FA1.* "$OUT"/aa-FA2.*; do
  [ -s "$f" ] || continue
  echo "$(basename "$f"):"
  head -n 1 "$f" | cut -c1-420
done
for f in "$OUT"/exposure.txt "$OUT"/chain-P.txt "$OUT"/wrote-*.txt "$OUT"/complaints-*.txt; do
  [ -s "$f" ] || continue
  echo "--- $(basename "$f" .txt)"
  cat "$f"
done
echo "lab done"
