#!/usr/bin/env bash
# lab/cage/run3.sh - LAB ONLY. Round 3 of the measurements for a cage around
# a web app: a short one, about what round 2 (run2.sh) left open. The same
# test site with a hole on purpose (lab/cage/site), on 127.0.0.1 only.
#   M   who may write what in the site's folder after "npm install" and
#       after the build: in round 2 the build's folders were writable for
#       everybody although the umask was 022
#   F3  the whole cage again with three changes: a folder that is missing
#       does not stop the start (round 2: after root built the site again,
#       one of the two writable folders was gone and the unit could not
#       start), the site may make hard links in its two folders, and a stop
#       is not counted as a failure. First start with one folder missing,
#       then root builds again and restarts (F3b), then a stop.
#   Tn  the try-out shape (nothing read-only, the list only reports) on a
#       tree that nobody but root may write: does the list still tell where
#       the site wants to write?
#   P2  pm2 in the cage with two more lines in the list: "df" is refused
#       without a line in the log, and "ps" may be started
# And one line about what this systemd was built with (the port limit of
# round 2 did nothing).
# Nothing here is the real thing. GITHUB-HOSTED RUNNERS ONLY, as root.
# Results: /tmp/lab-cage/out.
set -u
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "ERROR: GitHub-hosted runners only: this installs a web app with a hole on the machine it runs on" >&2
  exit 2
fi
[ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
NODE=${1:?usage: run3.sh /full/path/to/node}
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
umask 022

say "0 the machine"
{
  echo "kernel: $(uname -r)"
  echo "systemd: $(systemctl --version | head -n 1)"
  echo "systemd was built with: $(systemctl --version | sed -n 2p | tr ' ' '\n' | grep -i -E 'bpf|apparmor|seccomp|audit' | tr '\n' ' ')"
  echo "node: $("$NODE" -v) at $NODE"
  echo "apparmor: enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) $(apparmor_parser --version 2>/dev/null | head -n 1)"
} | tee "$OUT/facts.txt"
if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" != Y ]; then
  echo "AppArmor is not on here: nothing to measure"
  exit 1
fi

# A listener of our own on the kernel's audit messages (round 2: it gets every line, with and without auditd).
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

ww() { # words: how much of the site's folder everybody may write, by top folder
  echo "-- writable for everybody, $*: $(find "$SITE" -xdev -perm -0002 ! -type l 2>/dev/null | wc -l) in all"
  find "$SITE" -xdev -perm -0002 ! -type l 2>/dev/null | sed -E -e "s#^$SITE/?##" -e 's#^([^/]+).*#\1#' -e 's#^$#(the folder itself)#' |
    sort | uniq -c | sort -rn | head -n 6 | sed 's/^/  /'
  stat -c '  %A %U:%G %n' "$SITE" "$SITE/node_modules" "$SITE/node_modules/next" "$SITE/node_modules/next/package.json" \
    "$SITE/.next" "$SITE/.next/server" "$SITE/.next/cache" "$SITE/.next/server/route-cache" 2>/dev/null | sed "s#$SITE#SITE#"
}

say "1 M: who may write what after npm and after the build"
cp -r "$HERE/site" "$SITE"
cd "$SITE" || exit 2
mkdir -p public
echo 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==' | base64 -d >public/pic.png
printf 'LAB_SECRET=the-site-own-secret\n' >.env.local
echo "umask: this shell $(umask); node itself $("$NODE" -e 'console.log(process.umask().toString(8))'); a script that npm runs $(npm run -s lab-umask 2>&1 | tail -n 1)"
"$NODE" -e 'const fs = require("fs"); fs.mkdirSync("zz-node-dir"); fs.writeFileSync("zz-node-file", "x");'
echo "a folder and a file made by node itself: $(stat -c '%A' zz-node-dir zz-node-file 2>&1 | tr '\n' ' ')"
rm -rf zz-node-dir zz-node-file
npm install --no-audit --no-fund >"$OUT/npm-install.log" 2>&1 || { echo "npm install FAILED"; tail -n 20 "$OUT/npm-install.log"; exit 1; }
ww "after npm install"
npx next build >"$OUT/next-build.log" 2>&1 || { echo "next build FAILED"; tail -n 30 "$OUT/next-build.log"; exit 1; }
ww "after the build"
NEXTBIN=$SITE/node_modules/next/dist/bin/next
echo "next: $("$NODE" -p "require('$SITE/node_modules/next/package.json').version")"
echo "-- where next's own code speaks of the umask or sets file modes for everybody (first lines):"
grep -r -n -o -E '.{0,60}(process\.umask|mode: ?0o?[0-7]{3,4}|mode: ?(511|438)|chmod[A-Za-z]*\().{0,60}' "$SITE/node_modules/next/dist/bin" "$SITE/node_modules/next/dist/cli" \
  "$SITE/node_modules/next/dist/build/index.js" "$SITE/node_modules/next/dist/lib" "$SITE/node_modules/next/dist/server/lib" 2>/dev/null |
  sed "s#$SITE/node_modules/next/dist/##" | cut -c1-200 | head -n 8
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin labsite
chgrp labsite .env.local
chmod 0640 .env.local
mkdir -p /etc/auto-sec-lab /root/.ssh
printf 'token = LAB-NOT-A-REAL-TOKEN\n' >/etc/auto-sec-lab/detect.conf
chmod 0700 /etc/auto-sec-lab
chmod 0600 /etc/auto-sec-lab/detect.conf
printf '# lab\n' >/root/.ssh/authorized_keys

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
SuccessExitStatus=143
InaccessiblePaths=-/etc/auto-sec-lab"
# The two folders the site writes while it runs. A "-" in front: a folder that is missing does not stop the start.
WRITABLE="$SITE/.next/cache $SITE/.next/server/route-cache"
PREPARE="/usr/bin/install -d -m 0700 -o labsite -g labsite $WRITABLE"
CAGE="$LIMITS
ProtectSystem=strict
ReadWritePaths=-$SITE/.next/cache -$SITE/.next/server/route-cache
ExecStartPre=+$PREPARE"
START="$NODE $NEXTBIN start -H 127.0.0.1 -p"
UTYPE=simple
EXTRA_RULES=""
T=0
SKIP_M=0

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

attack() { # case port: a short form of what the hole is asked to do
  local c=$1 p=$2
  hole "$c" "$p" sh-id sh id
  hole "$c" "$p" run-id run /usr/bin/id
  hole "$c" "$p" drop-run drop "$SITE/.next/cache/lab-drop"
  hole "$c" "$p" wr-own-code write "$SITE/.next/server/lab-probe.js"
  hole "$c" "$p" wr-cache write "$SITE/.next/cache/lab-probe"
  hole "$c" "$p" wr-shm write /dev/shm/lab-probe
  sleep 1
  rec "$c" page-after "$(code "http://127.0.0.1:$p/")"
}

sweep() { # take away what the requests left behind
  rm -f "$SITE/.next/server/lab-probe.js" "$SITE/.next/cache/lab-probe" "$SITE/.next/cache/lab-drop" /dev/shm/lab-probe
}

phase() { # the start of a measurement: the time, and how long the listener's file is now
  T=$(date +%s)
  SKIP_M=$(lines_of "$OUT/multicast.txt")
}

complaints() { # case unit: what the site's own log complains about since this measurement began
  journalctl -u "lab-site-$2.service" --no-pager -o cat --since "@$T" 2>/dev/null | grep -E 'EACCES|EROFS|EPERM|EXDEV|ENOENT|rror' |
    cut -c1-150 | sort | uniq -c | sort -rn | head -n 4 >"$OUT/complaints-$1.txt"
  rec "$1" complaints "$(journalctl -u "lab-site-$2.service" --no-pager -o cat --since "@$T" 2>/dev/null | grep -c -E 'EACCES|EROFS|EPERM|EXDEV')"
}

profile() { # name complain|enforce writable-folder... (more lines for the list: EXTRA_RULES)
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
    [ -z "$EXTRA_RULES" ] || printf '%s\n' "$EXTRA_RULES"
    for d in "$@" /tmp; do
      echo "  owner $d/ rw,"
      echo "  owner $d/** rwkl,"
    done
    echo "}"
  } >"/etc/apparmor.d/$name"
  apparmor_parser -r "/etc/apparmor.d/$name" 2>&1 | head -n 5
}

label() { # case -> the AppArmor label of the unit's main process
  cat "/proc/$(systemctl show -p MainPID --value "lab-site-$1.service")/attr/current" 2>/dev/null
}

landed() { # profile name: what the kernel said about that profile since phase() (from our listener)
  local f=$OUT/aa-$2.txt
  tail -n "+$((SKIP_M + 1))" "$OUT/multicast.txt" 2>/dev/null | grep -F "profile=\"$1" >"$f"
  echo "  $(lines_of "$f") lines at the listener"
  python3 -I - "$f" "$1" <<'PY'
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
    info = get("info")
    count[(get("apparmor"), get("operation"), get("requested_mask"),
           name + ("   [in " + child + "]" if child else "") + ("   (" + info + ")" if info != "-" else ""))] += 1
for (verdict, op, mask, name), n in count.most_common(20):
    print("  %4d  %-8s %-10s %-5s %s" % (n, verdict, op, mask, name[:110]))
print("  (%d kinds of lines)" % len(count))
PY
}

say "2 F3: the whole cage; one of its two folders is missing at the first start"
echo "before the first start: $(stat -c '%A %U' "$SITE/.next/server/route-cache" 2>&1 | sed "s#$SITE#SITE#" | cut -c1-90)"
profile lab-site-f enforce $WRITABLE
unit F3 labsite "$CAGE
AppArmorProfile=lab-site-f" "$START 3121"
cp /etc/systemd/system/lab-site-F3.service /etc/apparmor.d/lab-site-f "$OUT/" 2>/dev/null
phase
if up F3 3121; then
  rec F3 start yes
  echo "the site's label: $(label F3)"
  pages F3 3121
  attack F3 3121
  complaints F3 F3
  echo "-- the lines about the list:"
  landed lab-site-f F3
  sweep
  echo "-- root builds the site again while it runs, then restarts it"
  if npx next build >"$OUT/next-build-2.log" 2>&1; then
    rec F3b during-build "$(code http://127.0.0.1:3121/)"
    echo "after the second build: route-cache $(stat -c '%A %U' "$SITE/.next/server/route-cache" 2>&1 | sed "s#$SITE#SITE#" | cut -c1-80); cache $(stat -c '%A %U' "$SITE/.next/cache" 2>&1 | cut -c1-40)"
    phase
    systemctl restart lab-site-F3.service
    if answers 3121; then
      rec F3b start yes
      pages F3b 3121
      attack F3b 3121
      complaints F3b F3
      echo "after the restart: route-cache $(stat -c '%A %U' "$SITE/.next/server/route-cache" 2>&1 | cut -c1-40); cache $(stat -c '%A %U' "$SITE/.next/cache" 2>&1 | cut -c1-40)"
      echo "-- the lines about the list after the restart:"
      landed lab-site-f F3b
    else
      rec F3b start no
      journalctl -u lab-site-F3.service --no-pager -n 12 -o cat | cut -c1-200
    fi
  else
    echo "the second build FAILED"
    tail -n 15 "$OUT/next-build-2.log" | cut -c1-200
    rec F3b start "no build"
  fi
  systemctl stop lab-site-F3.service
  rec F3b after-stop "$(systemctl is-active lab-site-F3.service) $(systemctl show -p Result --value lab-site-F3.service)"
else
  rec F3 start no
fi
down F3

say "3 Tn: the try-out shape on a tree that only root may write"
chmod -R o-w "$SITE"
rm -rf "$SITE/.next/server/route-cache"
mkdir -p "$SITE/.next/server/route-cache"
/usr/bin/install -d -m 0700 -o labsite -g labsite "$SITE/.next/cache"
echo "before: route-cache $(stat -c '%A %U' "$SITE/.next/server/route-cache" 2>&1 | cut -c1-40); writable for everybody in the tree: $(find "$SITE" -xdev -perm -0002 ! -type l 2>/dev/null | wc -l)"
profile lab-site-t complain "$SITE/.next/cache"
unit Tn labsite "$LIMITS
ProtectSystem=full
AppArmorProfile=lab-site-t" "$START 3122"
phase
if up Tn 3122; then
  rec Tn start yes
  pages Tn 3122
  attack Tn 3122
  complaints Tn Tn
  echo "after: route-cache $(stat -c '%A %U' "$SITE/.next/server/route-cache" 2>&1 | cut -c1-40), files in it: $(find "$SITE/.next/server/route-cache" -type f 2>/dev/null | wc -l)"
  echo "-- what the list would have refused (it only reported):"
  landed lab-site-t Tn
else
  rec Tn start no
fi
down Tn

say "4 P2: pm2 in the cage; the list refuses df without a line and lets ps start"
adm() { (cd / && runuser -u labsite -- env HOME=/nonexistent PM2_HOME="$PM2HOME" PATH="$NODEDIR:/usr/bin:/bin" $PM2 "$@"); }
pm2say() { echo "pm2 $*: $(adm jlist 2>/dev/null | python3 -I "$W/pm2state.py" say)"; }
if npm install --prefix "$PM2DIR" --no-audit --no-fund pm2 >"$OUT/pm2-install.log" 2>&1; then
  PM2="$NODE $PM2DIR/node_modules/pm2/bin/pm2"
  mkdir -p "$PM2HOME"
  chown labsite: "$PM2HOME"
  chmod 0700 "$PM2HOME"
  cat >"$SITE/ecosystem.config.js" <<EOF
// LAB ONLY: pm2 starts next directly (no npm, no shell).
module.exports = { apps: [{ name: 'site', cwd: '$SITE', script: 'node_modules/next/dist/bin/next',
  args: 'start -H 127.0.0.1 -p 3124', interpreter: '$NODE', exec_mode: 'fork',
  env: { NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' } }] };
EOF
  EXTRA_RULES="  deny /usr/bin/df x,
  /usr/bin/ps mrix,"
  profile lab-pm2 enforce $WRITABLE "$PM2HOME"
  EXTRA_RULES=""
  UTYPE=forking
  unit P2 labsite "$CAGE
ReadWritePaths=$PM2HOME
Environment=PM2_HOME=$PM2HOME
PIDFile=$PM2HOME/pm2.pid
ExecStop=$PM2 kill
AppArmorProfile=lab-pm2" "$PM2 start $SITE/ecosystem.config.js"
  UTYPE=simple
  phase
  if up P2 3124; then
    rec P2 start yes
    pages P2 3124
    attack P2 3124
    sweep
    adm restart site >"$OUT/pm2-restart.log" 2>&1
    sleep 2
    if answers 3124; then rec P2 adm-restart yes; else rec P2 adm-restart no; fi
    for _ in 1 2 3 4; do
      sleep 10
      code http://127.0.0.1:3124/ >/dev/null
    done
    pm2say "after a restart by the admin and 40 seconds"
    cat "$PM2HOME"/logs/*.log "$PM2HOME"/pm2.log 2>/dev/null | grep -E 'EACCES|EROFS|EPERM|EXDEV|rror|unavailable' |
      sed -E 's/^[0-9T:-]+: //' | cut -c1-150 | sort | uniq -c | sort -rn | head -n 5 >"$OUT/complaints-P2.txt"
    rec P2 complaints "$(cat "$PM2HOME"/logs/*.log "$PM2HOME"/pm2.log 2>/dev/null | grep -c -E 'EACCES|EROFS|EPERM|EXDEV|unavailable')"
    echo "-- the lines about the list:"
    landed lab-pm2 P2
    systemctl stop lab-site-P2.service
    rec P2 after-stop "$(systemctl is-active lab-site-P2.service) $(systemctl show -p Result --value lab-site-P2.service), $(pgrep -c -u labsite) left"
  else
    rec P2 start no
  fi
  down P2
else
  echo "pm2 could not be installed: case P2 is left out"
  tail -n 6 "$OUT/pm2-install.log" | cut -c1-200
fi

touch "$W/stop-listen"
wait "$LISTENER" 2>/dev/null

say "5 the answers"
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
print("%-13s" % "request" + "".join("%-22s" % c for c in cases))
for p in probes:
    print("%-13s" % p + "".join("%-22s" % cell.get((c, p), "-")[:21] for c in cases))
PY
for f in "$OUT"/complaints-*.txt; do
  [ -s "$f" ] || continue
  echo "--- $(basename "$f" .txt)"
  cat "$f"
done
echo "lab done"
