#!/usr/bin/env bash
# lab/cage/run.sh - LAB ONLY. Measures, on a throwaway GitHub runner, what a
# cage around a web app refuses and whether the app still works in it.
#
# The app is a small Next.js site with a hole on purpose (lab/cage/site): one
# address runs a command, starts a program, or reads or writes a file for
# whoever asks. It listens on 127.0.0.1 only. The same site is started in
# several ways, and the same requests are sent each time:
#   A   like a server today: root, "npm start" (which goes through a shell)
#   B1  an account of its own, next started directly, nothing else
#   B2  B1 plus the limits systemd has (read-only system, no home folders, ...)
#   C   B2 plus systemd's own list of what may be started
#   D1  B2 plus an AppArmor list that only reports what it would refuse
#   D2  the same running site after the list was switched to "refuse"
#   E1  pm2 as root starting "npm start" (the usual pm2 setup)
#   E2  pm2 kept: pm2 as the site's account inside the cage, list reports only
#   E3  the same running pm2 after the list was switched to "refuse"
# Nothing here is the real thing: it is the measurement the real thing will
# be built on. GITHUB-HOSTED RUNNERS ONLY, as root. Results: /tmp/lab-cage/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this installs a web app with a hole on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
NODE=${1:?usage: run.sh /full/path/to/node}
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

say "0 the machine"
{
  echo "kernel: $(uname -r)"
  echo "systemd: $(systemctl --version | head -n 1)"
  echo "node: $("$NODE" -v) at $NODE"
  echo "apparmor: enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) $(apparmor_parser --version 2>/dev/null | head -n 1)"
  echo "auditd: $(systemctl is-active auditd 2>/dev/null)"
} | tee "$OUT/facts.txt"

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
mkdir -p "$SITE/.next/cache"
chown -R labsite: "$SITE/.next/cache"
chgrp labsite .env.local
chmod 0640 .env.local
# What an intruder would like to reach: the settings of the alerts, and root's keys.
mkdir -p /etc/auto-sec-lab /root/.ssh
printf 'token = LAB-NOT-A-REAL-TOKEN\n' >/etc/auto-sec-lab/detect.conf
chmod 0700 /etc/auto-sec-lab
chmod 0600 /etc/auto-sec-lab/detect.conf
printf '# lab\n' >/root/.ssh/authorized_keys

SANDBOX="NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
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
InaccessiblePaths=-/etc/auto-sec-lab
ReadWritePaths=$SITE/.next/cache"
START="$NODE $NEXTBIN start -H 127.0.0.1 -p"
UTYPE=simple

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

code() { curl -s -o /dev/null -m 15 -w '%{http_code}' "$1"; }

short() { # the hole's JSON answer on stdin -> one short word
  python3 -I -c '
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

probes() { # case port
  local c=$1 p=$2 b="http://127.0.0.1:$2"
  rec "$c" page "$(code "$b/")"
  rec "$c" hello "$(code "$b/api/hello")"
  code "$b/time" >/dev/null
  sleep 2
  rec "$c" isr "$(code "$b/time")"
  rec "$c" image "$(code "$b/_next/image?url=%2Fpic.png&w=64&q=75")"
  hole "$c" "$p" sh-id sh id
  hole "$c" "$p" run-id run /usr/bin/id
  hole "$c" "$p" drop-run drop "$SITE/.next/cache/lab-drop"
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
  sleep 1
  rec "$c" page-after "$(code "$b/")"
  ps -eo user:10,pid,ppid,args --forest | grep -E 'npm|next|PM2|sh -c' | grep -v grep | cut -c1-120 | head -n 8 >"$OUT/chain-$c.txt"
}

sweep() { # take away what the requests left behind
  rm -f /etc/cron.d/lab-probe "$SITE/.next/server/lab-probe.js" "$SITE/.next/cache/lab-probe" "$SITE/.next/cache/lab-drop" /tmp/lab-probe
  printf '# lab\n' >/root/.ssh/authorized_keys
}

after() { # case: what the site wrote, what it complained about; then stop it
  local c=$1
  find "$SITE" /root/.npm /root/.pm2 "$PM2HOME" -newer "$W/mark-$c" -type f 2>/dev/null | grep -v -E '/lab-(probe|drop)' |
    sed -E 's#/[^/]*$##' | sort | uniq -c | sort -rn | head -n 8 >"$OUT/wrote-$c.txt"
  journalctl -u "lab-site-$c.service" --no-pager -o cat 2>/dev/null | grep -E 'EACCES|EROFS|EPERM|ENOENT|rror' |
    cut -c1-150 | sort | uniq -c | sort -rn | head -n 5 >"$OUT/complaints-$c.txt"
  systemd-analyze security "lab-site-$c.service" --no-pager 2>/dev/null | tail -n 1 | sed "s/^/$c: /" | cut -c1-90 >>"$OUT/exposure.txt"
  systemctl stop "lab-site-$c.service" 2>/dev/null
  sweep
}

case_run() { # case port
  touch "$W/mark-$1"
  sleep 1
  if up "$1" "$2"; then probes "$1" "$2"; else rec "$1" page DOWN; fi
  after "$1"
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

aa_lines() { # profile since-epoch file: the kernel's lines about that profile, counted
  journalctl -k --no-pager -o cat --since "@$2" 2>/dev/null | grep -F "profile=\"$1\"" >"$3"
  python3 -I - "$3" <<'PY'
import collections, re, sys
count = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    def get(key):
        m = re.search(key + r'="([^"]*)"', line)
        return m.group(1) if m else "-"
    count[(get("apparmor"), get("operation"), get("requested_mask"), get("name"))] += 1
for (verdict, op, mask, name), n in count.most_common(16):
    print("  %4d  %-8s %-12s %-4s %s" % (n, verdict, op, mask, name[:90]))
print("  (%d kinds of lines)" % len(count))
PY
}

say "2 the site as root, under its own account, and with systemd's limits"
unit A root "" "$NODEDIR/npm start -- -H 127.0.0.1 -p 3101"
case_run A 3101
unit B1 labsite "NoNewPrivileges=yes" "$START 3102"
case_run B1 3102
unit B2 labsite "$SANDBOX" "$START 3103"
case_run B2 3103
unit C labsite "$SANDBOX
NoExecPaths=/
ExecPaths=$NODE /usr/lib -/usr/lib64 $SITE/node_modules" "$START 3104"
case_run C 3104

say "3 a list of programs (AppArmor): first it only reports, then it refuses"
NOTE=""
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
  profile lab-site complain "$SITE/.next/cache"
  unit D1 labsite "$SANDBOX
AppArmorProfile=lab-site" "$START 3105"
  T=$(date +%s)
  touch "$W/mark-D1"
  sleep 1
  if ! up D1 3105; then
    systemctl stop lab-site-D1.service 2>/dev/null
    unit D1 labsite "$(printf '%s\n' "$SANDBOX" | grep -v '^NoNewPrivileges=')
AppArmorProfile=lab-site" "$START 3105"
    up D1 3105 && NOTE="D1 started only WITHOUT NoNewPrivileges=yes"
  fi
  if answers 3105; then
    echo "the site's label: $(label D1)"
    probes D1 3105
    echo "-- what the list would have refused (it only reported):"
    aa_lines lab-site "$T" "$OUT/aa-D1.txt"
    sweep
    T=$(date +%s)
    profile lab-site enforce "$SITE/.next/cache"
    sleep 1
    echo "the site's label after the switch, without a restart: $(label D1)"
    probes D2 3105
    echo "-- what the list refused:"
    aa_lines lab-site "$T" "$OUT/aa-D2.txt"
  else
    rec D1 page DOWN
  fi
  after D1
else
  echo "AppArmor is not on here: cases D and E2 are left out"
fi
[ -z "$NOTE" ] || echo "NOTE: $NOTE"

say "4 pm2"
if npm install --prefix "$PM2DIR" --no-audit --no-fund pm2 >"$OUT/pm2-install.log" 2>&1; then
  PM2="$NODE $PM2DIR/node_modules/pm2/bin/pm2"
  echo "pm2: $("$NODE" -p "require('$PM2DIR/node_modules/pm2/package.json').version")"
  # E1: the usual setup: pm2 as root, starting "npm start"
  touch "$W/mark-E1"
  sleep 1
  (cd "$SITE" && PM2_HOME=/root/.pm2 $PM2 start npm --name site -- start -- -H 127.0.0.1 -p 3106) >"$OUT/pm2-E1.log" 2>&1
  if answers 3106; then probes E1 3106; else rec E1 page DOWN; tail -n 8 "$OUT/pm2-E1.log" | cut -c1-200; fi
  PM2_HOME=/root/.pm2 $PM2 kill >/dev/null 2>&1
  after E1
  # E2: pm2 kept. It runs as the site's account inside the cage and starts next directly.
  if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then
    mkdir -p "$PM2HOME"
    chown labsite: "$PM2HOME"
    chmod 0700 "$PM2HOME"
    cat >"$SITE/ecosystem.config.js" <<EOF
// LAB ONLY: pm2 starts next directly (no npm, no shell).
module.exports = { apps: [{ name: 'site', cwd: '$SITE', script: 'node_modules/next/dist/bin/next',
  args: 'start -H 127.0.0.1 -p 3107', interpreter: '$NODE', exec_mode: 'fork',
  env: { NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' } }] };
EOF
    profile lab-pm2 complain "$SITE/.next/cache" "$PM2HOME"
    UTYPE=forking
    unit E2 labsite "$SANDBOX
ReadWritePaths=$PM2HOME
Environment=PM2_HOME=$PM2HOME
PIDFile=$PM2HOME/pm2.pid
ExecStop=$PM2 kill
AppArmorProfile=lab-pm2" "$PM2 start $SITE/ecosystem.config.js"
    UTYPE=simple
    T=$(date +%s)
    touch "$W/mark-E2"
    sleep 1
    if up E2 3107; then
      echo "pm2's label: $(label E2)"
      probes E2 3107
      echo "-- what the list would have refused for pm2 (it only reported):"
      aa_lines lab-pm2 "$T" "$OUT/aa-E2.txt"
      sweep
      T=$(date +%s)
      profile lab-pm2 enforce "$SITE/.next/cache" "$PM2HOME"
      sleep 1
      probes E3 3107
      echo "-- what the list refused for pm2:"
      aa_lines lab-pm2 "$T" "$OUT/aa-E3.txt"
    else
      rec E2 page DOWN
    fi
    after E2
  fi
else
  echo "pm2 could not be installed: cases E are left out"
  tail -n 6 "$OUT/pm2-install.log" | cut -c1-200
fi

say "5 the answers"
python3 -I - "$OUT/results.tsv" <<'PY'
import sys
cell, cases, probes = {}, [], []
for line in open(sys.argv[1]):
    c, p, v = line.rstrip("\n").split("\t")
    cell[(c, p)] = v
    if c not in cases:
        cases.append(c)
    if p not in probes:
        probes.append(p)
print("%-12s" % "request" + "".join("%-15s" % c for c in cases))
for p in probes:
    print("%-12s" % p + "".join("%-15s" % cell.get((c, p), "-")[:14] for c in cases))
PY
for f in "$OUT"/exposure.txt "$OUT"/chain-A.txt "$OUT"/chain-E1.txt "$OUT"/chain-E2.txt "$OUT"/wrote-*.txt "$OUT"/complaints-*.txt; do
  [ -s "$f" ] || continue
  echo "--- $(basename "$f" .txt)"
  cat "$f"
done
echo "lab done"
