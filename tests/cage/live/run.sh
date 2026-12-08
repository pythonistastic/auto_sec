#!/usr/bin/env bash
# cage-live: role 12 (the cage for a web app) for real, on a GitHub runner,
# as root@127.0.0.1 over SSH with autosec_ci: true, site.yml --tags cage.
# The web app is tests/cage/site: a small Next.js site with a hole on
# purpose (127.0.0.1 only, GitHub runners only), installed and built by
# root under /srv. node is a copy of the runner's node in a folder of
# root's, as on a server.
#   p  the plan and --check: every change is listed, and nothing changes;
#      the totals count the boot link as "set to start at boot", not as a
#      service (re)started; the plan says when the folder of systemd's
#      setting for refused calls is new (only where the runner lacks it)
#   r  mode report: the app runs as its own account, under its list in
#      try-out; its pages work, also the one that remakes itself and the
#      image optimizer; it reads its settings file, which only root could
#      read before; the hole still runs a command, but as the account,
#      and cannot read /etc/shadow or change the app's code; systemd's
#      setting for refused calls is there: a start and a page make few
#      seccomp records, and a call that systemd refuses (a set-user-ID
#      file) answers EPERM and leaves a record that names the app's list;
#      a second run changes nothing; a run with --tags cage,report writes
#      the report (in the checkout's reports/, removed again), which says
#      that shop runs in its cage in try-out mode and starts at boot
#   f  mode refuse: the plan names what changes and that the app is not
#      restarted; the list refuses from the moment it is loaded (the same
#      process); a command line, a program and a program the app brings
#      along are refused; the app still writes its own two folders; after
#      a restart its code is read-only for it; a second run changes nothing
#   b  root builds the app again while it runs, as the README says: first
#      it removes the app's two writable folders, then it builds (what the
#      build made there is root's), then it restarts the app: it starts,
#      the folders are back and the app's, and what root wrote into them
#      is the app's (no link followed)
#   g  what role 12 refuses: a folder above a writable folder that others
#      can change (R12-5), a secrets file that is a link (R12-8), a unit
#      file that is not auto_sec's (R12-4), the helper on a link, and an app
#      whose port is taken (M12-2: stopped again); what the plan only notes:
#      a settings file the app's account cannot read, files that are not
#      root's; then that second app on a free port
#   l  cage_log_refused_calls: false: the plan removes auto_sec's setting
#      and the run does; a file of that name that is not auto_sec's is
#      only noted, and left alone
#   m  the messages (0.10), in two halves. After r: role 08 with the
#      break-in alerts and a fake Telegram on this runner
#      (tests/detection/fake_telegram.py through the CI-only switch
#      autosec_ci_detect_api, with test_mode: short waits); in try-out the
#      hole starts a command: ONE message "auto_sec cage alert" that names
#      the app, says "would have refused" and the program with a count; the
#      call systemd refuses is named as refused; 30 commands in a row are
#      not 30 messages; `auto-sec-breakin cage` and status. After f: in
#      refuse mode the hole's command is told as refused, and a healthy
#      restart of the app sends no message (node's clone3 is only counted).
#      The plan of role 12 notes, before, that nothing tells what a cage
#      reports, and no longer once the break-in alerts are on.
#   z  the way back (-e cage_remove), last: an app that runs is refused
#      (R12-10); twin stopped and taken out by name: its link, unit file
#      and list go and its list is unloaded, while shop runs on untouched
#      and the helper and the setting stay for it (a note says why); all
#      with cage_enabled: true is refused (R12-9); cage_enabled: false
#      alone changes nothing and notes the cage that stays; then shop,
#      stopped, with a set-user-ID file of its account planted in its
#      folder (and a folder and a file everybody may write, a link, and
#      access lists where the runner has setfacl): everything goes, the
#      folders and the settings file are root's again (the planted file
#      is no longer set-user-ID, only root may write the planted folder
#      and file, their access lists are gone, the link stays and the
#      result names it, the file it names is untouched), the code
#      is unchanged, the account stays, systemd forgets the unit; a second
#      removal changes nothing; and an ordinary run puts the app back into
#      its cage with the same account. --check changes nothing.
set -u -o pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
NAME=cage-live
WORK=${RUNNER_TEMP:-/tmp}/cage-live
# shellcheck source-path=SCRIPTDIR/../..
# shellcheck source=full-live/lib.sh
. "$ROOT/tests/full-live/lib.sh"
command -v curl >/dev/null 2>&1 || die "missing tool: curl"
command -v node >/dev/null 2>&1 || die "missing tool: node (actions/setup-node)"
NODE_SRC=$(readlink -f "$(command -v node)")
NODEDIR=$(dirname "$NODE_SRC")

HOST=caged
BASE=/srv/ci-cage
SITE=$BASE/shop
TWIN=$BASE/twin
NODE=/usr/local/lib/ci-cage/node
PORT=3311
TWIN_PORT=3312
ACCT=site-shop
UNIT=auto-sec-cage-shop.service
UNIT_FILE=/etc/systemd/system/$UNIT
PROFILE=auto-sec-cage-shop
PROFILE_FILE=/etc/apparmor.d/$PROFILE
LINK=/etc/systemd/system/multi-user.target.wants/$UNIT
HELPER=/usr/local/sbin/auto-sec-cage-prepare
REFUSED=/etc/systemd/system.conf.d/90-auto-sec-refused-calls.conf   # systemd's setting for refused calls
LOGCALLS=                        # cage_log_refused_calls in the vars: empty = not named (the default, true)
CAGE_ON=true                     # cage_enabled in the vars (part z: false)
TWIN_UNIT=auto-sec-cage-twin.service
TWIN_FILE=/etc/systemd/system/$TWIN_UNIT
TWIN_PROFILE=auto-sec-cage-twin
TWIN_PROFILE_FILE=/etc/apparmor.d/$TWIN_PROFILE
TWIN_LINK=/etc/systemd/system/multi-user.target.wants/$TWIN_UNIT
TWIN_ACCT=site-twin
ARMED=/etc/ci-cage-test-hole     # the hole of the test site answers only while this file is there
ENVF=$SITE/.env.local            # the test site's settings file: a test word, no real secret
SECRETS='[.env.local]'           # the field secrets of the first app
BUILD_ENV=(env "PATH=$NODEDIR:/usr/sbin:/usr/bin:/sbin:/bin" HOME=/root NEXT_TELEMETRY_DISABLED=1)
SINK=$LOGS/sink                  # part m: the fake Telegram's messages, kept with the logs
SINK_PID=""
DETECT_VARS=""                   # part m: role 08's values, once the break-in alerts are on (kept for every later run)
BBIN=/usr/local/sbin/auto-sec-breakin
CAGE_NOTE="nothing tells you what a cage reports or refuses"
# The CI-only switch autosec_ci_detect_api (part m: the fake Telegram) works
# only with this in the environment of ansible-playbook (role 08, vars.yml).
export AUTOSEC_CI_DETECT=fake-telegram

# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() { [ -z "$SINK_PID" ] || kill "$SINK_PID" 2>/dev/null; }
trap cleanup EXIT

dplay() { play "$@" --tags cage; }
code() { curl -s -o /dev/null -m 15 -w '%{http_code}' "$1"; }
short() { # the hole's JSON answer on stdin -> one short word
  python3 -I -c '
import json, re, sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
except ValueError:
    print("no-json" if raw else "no-answer")
    sys.exit()
err, out = str(d.get("err") or ""), str(d.get("out") or "").strip()
m = re.search(r"uid=\d+\(([^)]+)\)", out)
if m:
    print("as " + m.group(1))
elif err:
    print(err)
elif out:
    print("ok:" + out[:20])
else:
    print("empty")'
}
hole() { # mode arg
  curl -s -m 15 -G "http://127.0.0.1:$PORT/api/hole" --data-urlencode "mode=$1" --data-urlencode "arg=$2" | short
}
stamp() { curl -s -m 15 "$1" | grep -o -E '20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z' | head -n 1; }
answers() { # port: the front page answers within 40 s
  local _
  for _ in $(seq 40); do
    [ "$(code "http://127.0.0.1:$1/")" = 200 ] && return 0
    sleep 1
  done
  return 1
}
main_pid() { sudo -n systemctl show -p MainPID --value "$1"; }
label() { sudo -n cat "/proc/$(main_pid "$1")/attr/current" 2>/dev/null || echo none; }
owner_of() { sudo -n stat -c '%U %a' -- "$1" 2>/dev/null || echo absent; }
rights_of() { sudo -n stat -c '%U %G %a' -- "$1" 2>/dev/null || echo absent; }
setting() { # the word the app read from its settings file
  curl -s -m 15 "http://127.0.0.1:$PORT/api/setting" | python3 -I -c '
import json, sys
try:
    print(json.load(sys.stdin).get("word") or "none")
except ValueError:
    print("no-json")'
}
pages() { # case: the app's normal work
  local c=$1 b="http://127.0.0.1:$PORT" t1 t2
  expect "$c" "the front page" "$(code "$b/")" 200
  expect "$c" "a page made on every request" "$(code "$b/api/hello")" 200
  expect "$c" "the image optimizer (it writes its cache)" "$(code "$b/_next/image?url=%2Fpic.png&w=64&q=75")" 200
  t1=$(stamp "$b/time")
  sleep 3
  stamp "$b/time" >/dev/null
  sleep 2
  t2=$(stamp "$b/time")
  if [ -n "$t1" ] && [ -n "$t2" ] && [ "$t1" != "$t2" ]; then
    pass "$c" "the page that remakes itself was remade"
  else
    fail "$c" "the page that remakes itself was remade (got '$t1', then '$t2')"
  fi
}
# since-epoch: the kernel's seccomp records (audit type SECCOMP = 1326) whose
# subj= is the app's list, one per line: "<time>:<serial> syscall=<n> code=<c>".
# With auditd they are in its log, without it in the kernel's log.
seccomp_records() {
  {
    sudo -n cat /var/log/audit/audit.log 2>/dev/null
    sudo -n journalctl -k --since "@$1" -o cat --no-pager 2>/dev/null
  } | grep -E 'type=(SECCOMP|1326) ' | grep -E "subj=$PROFILE( |\(|\$)" \
    | sed -n -E 's/.*audit\(([0-9]+)\.[0-9]+:([0-9]+)\).* syscall=([0-9]+) .*code=(0x[0-9a-f]+).*/\1:\2 syscall=\3 code=\4/p' \
    | awk -F: -v t="$1" '$1 >= t' | sort -u
}
complaints() { # since-epoch: lines of the app's log that look like an error
  sudo -n journalctl -u "$UNIT" --since "@$1" -o cat --no-pager 2>/dev/null | grep -c -i -E 'error|failed|EACCES|EROFS|EPERM' || true
}
write_vars() { # mode [a file with more entries for cage_sites]
  local logcalls=
  [ -z "$LOGCALLS" ] || logcalls="cage_log_refused_calls: $LOGCALLS"
  cat >"$WORK/vars.yml" <<EOF
      autosec_server: existing
      autosec_ci: true
      deploy_user_account: keep
      unattended_upgrades_enabled: keep
      fail2ban_hardening_enabled: keep
      firewall_state: keep
      cve_watch_enabled: false
      ssh_admin_user: root
      ssh_admin_public_keys:
        - "$ADMIN_PUB"
      ssh_permit_root_login: keep
      ssh_password_authentication: keep
      office_static_ip: ""
      paranoia_level: standard
      $logcalls
      cage_enabled: $CAGE_ON
      cage_sites:
        - name: shop
          dir: $SITE
          node: $NODE
          start: [node_modules/next/dist/bin/next, start, -H, 127.0.0.1, -p, "$PORT"]
          writable: [.next/cache, .next/server/route-cache]
          secrets: $SECRETS
          mode: $1
EOF
  if [ -n "${2:-}" ]; then cat "$2" >>"$WORK/vars.yml"; fi
  if [ -n "$DETECT_VARS" ]; then cat "$DETECT_VARS" >>"$WORK/vars.yml"; fi
  write_inv "$HOST" "$WORK/vars.yml"
}
twin_entry() { # port
  cat >"$WORK/twin.yml" <<EOF
        - name: twin
          dir: $TWIN
          node: $NODE
          start: [server.js, "$1"]
EOF
}
nothing_there() { # case
  expect "$1" "no account for the app yet" "$(getent passwd "$ACCT" >/dev/null && echo there || echo none)" none
  expect "$1" "no file of the cage yet" "$(sudo -n ls "$UNIT_FILE" "$PROFILE_FILE" "$HELPER" "$LINK" "$REFUSED" 2>/dev/null | wc -l | tr -d ' ')" 0
  expect "$1" "the settings file is still for root only" "$(rights_of "$ENVF")" "root root 600"
}
build() { # log-name
  (cd "$SITE" && sudo -n "${BUILD_ENV[@]}" "$NODE" node_modules/next/dist/bin/next build) >"$LOGS/$1.log" 2>&1
}
# part m (the messages): helpers taken from tests/detection/live/breakin.sh
breakin() { sudo -n /usr/bin/python3 -I "$BBIN" "$@"; }
jpick() { # key...: a value of the JSON on stdin ("" when it is not there)
  python3 -c 'import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
for k in sys.argv[1:]:
    d = d.get(k, "") if isinstance(d, dict) else ""
print(d)' "$@" 2>/dev/null
}
bget() { breakin status --json 2>/dev/null | jpick "$@"; }     # a value of `auto-sec-breakin status --json`
int_of() { local v=${1%.*}; if [[ $v =~ ^[0-9]+$ ]]; then echo "$v"; else echo 0; fi; }
msg_count() { if [ -f "$SINK/messages" ]; then wc -l <"$SINK/messages" | tr -d ' '; else echo 0; fi; }
new_msgs() { # base: the messages after number <base>, one per line (" | " for a line break)
  tail -n "+$(( $1 + 1 ))" "$SINK/messages" 2>/dev/null | python3 -c 'import json, sys
for ln in sys.stdin:
    if ln.strip():
        print(json.loads(ln)["text"].replace("\n", " | "))'
}
cage_msgs() { new_msgs "$1" | grep -E '^auto_sec cage alert: ' | grep -F 'the web app shop' || true; }   # base
expect_msg() { # case what base regex [fixed-string] [seconds]: a new message matches, within 45 s (or seconds)
  local i=0 got limit=${6:-45}
  while :; do
    got=$(new_msgs "$3" | grep -E -- "$4" | { if [ -n "${5:-}" ]; then grep -F -- "$5"; else cat; fi; } | head -n 1)
    if [ -n "$got" ]; then
      pass "$1" "$2 [after $i s]"
      return 0
    fi
    [ "$i" -lt "$limit" ] || break
    sleep 1
    i=$((i + 1))
  done
  fail "$1" "$2 (in $limit s no new message matches /$4/${5:+ with \"$5\"}; new: $(new_msgs "$3" | head -n 4 | cut -c1-400 | paste -sd'#' -))"
  return 1
}
dash_times() { # base: the sum of the counts of "start a program: /usr/bin/dash" in the cage messages since then
  cage_msgs "$1" | grep -o -E 'start a program: /usr/bin/dash \([0-9]+ times?\)' | grep -o -E '[0-9]+' \
    | awk '{ n += $1 } END { print n + 0 }'
}
mplay() { play "$@" --tags detection; }
# part z (the way back): what the cage has on the server, to compare before
# and after a run that must change nothing
cage_state() {
  local f
  for f in "$UNIT_FILE" "$TWIN_FILE" "$PROFILE_FILE" "$TWIN_PROFILE_FILE" "$LINK" "$TWIN_LINK" "$HELPER" "$REFUSED" "$ENVF"; do
    printf '%s %s %s\n' "$f" "$(sudo -n stat -c '%F %U %G %a %N' -- "$f" 2>/dev/null || echo absent)" "$(sudo -n sha256sum -- "$f" 2>/dev/null | cut -c1-16)"
  done
  sudo -n grep -E '^auto-sec-cage-' /sys/kernel/security/apparmor/profiles 2>/dev/null | sort
  getent passwd "$ACCT" "$TWIN_ACCT" | cut -d: -f1,3
  sudo -n find "$SITE/.next/cache" "$SITE/.next/server/route-cache" -printf '%u %g %m %p\n' 2>/dev/null | sort | sha256sum | cut -c1-16
  systemctl show -p Id,ActiveState,MainPID -- "$UNIT" "$TWIN_UNIT" | paste -sd' ' -
}
same_state() { # case what before-file
  local now
  now=$(cage_state)
  if [ "$now" = "$(cat "$3")" ]; then pass "$1" "$2"; else fail "$1" "$2: $(diff "$3" <(printf '%s\n' "$now") | grep '^[<>]' | head -n 4 | cut -c1-200 | paste -sd'#' -)"; fi
}
code_sum() { # one checksum over the app's code outside its writable folders and its settings file: names, owners, modes, contents
  {
    sudo -n find "$SITE" -xdev \( -path "$SITE/.next/cache" -o -path "$SITE/.next/server/route-cache" -o -path "$ENVF" \) -prune \
      -o -printf '%y %u %g %m %p\n' 2>/dev/null | sort
    sudo -n find "$SITE" -xdev \( -path "$SITE/.next/cache" -o -path "$SITE/.next/server/route-cache" -o -path "$ENVF" \) -prune \
      -o -type f -print0 2>/dev/null | sudo -n xargs -0 -r sha256sum | sort -k2
  } | sha256sum | cut -c1-16
}
loaded_lists() { sudo -n grep -c -E "^$1 " /sys/kernel/security/apparmor/profiles 2>/dev/null || true; }   # list: 1 while loaded

# --- setup ---------------------------------------------------------------------------
echo "== setup"
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] || die "AppArmor is not on on this runner"
ssh_setup
sudo_ready
sudo -n install -d -m 0755 -o root -g root /usr/local/lib/ci-cage "$BASE" "$TWIN" || die "cannot create $BASE"
sudo -n install -m 0755 -o root -g root "$NODE_SRC" "$NODE" || die "cannot copy node"
sudo -n cp -r "$ROOT/tests/cage/site" "$SITE" || die "cannot copy the test site"
sudo -n install -d -m 0755 "$SITE/public"
python3 -I -c '
import struct, sys, zlib
def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
rows = b"".join(b"\x00" + b"\x20\x80\xc0" * 64 for _ in range(64))
sys.stdout.buffer.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
                        + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))' | sudo -n tee "$SITE/public/pic.png" >/dev/null
printf '%s\n' "// TEST ONLY: a second, tiny web app for tests/cage/live/run.sh." \
  "const http = require('node:http');" \
  "http.createServer((req, res) => { res.end('twin\\n'); }).listen(Number(process.argv[2]), '127.0.0.1');" \
  | sudo -n tee "$TWIN/server.js" >/dev/null
sudo -n chown -R root:root "$BASE"
sudo -n chmod -R go-w "$BASE"
echo "CAGE_TEST_WORD=apple" | sudo -n tee "$ENVF" >/dev/null
sudo -n chmod 0600 "$ENVF"
(cd "$SITE" && sudo -n "${BUILD_ENV[@]}" npm install --no-audit --no-fund) >"$LOGS/npm-install.log" 2>&1 || { tail -n 20 "$LOGS/npm-install.log"; die "npm install failed"; }
build build || { tail -n 30 "$LOGS/build.log"; die "next build failed"; }
sudo -n touch "$ARMED"
sudo -n systemctl daemon-reload
info setup "node $("$NODE" --version), next $(sudo -n "$NODE" -p "require('$SITE/node_modules/next/package.json').version" 2>/dev/null), systemd $(systemctl --version | awk 'NR == 1 { print $2 }')"
info setup "what everybody may write in the app's folder: $(sudo -n find "$SITE" -xdev ! -type l -perm -0002 2>/dev/null | wc -l | tr -d ' ') (0 on a server; role 12's plan notes any)"
# Is the folder of systemd's setting for refused calls there before the first run?
if sudo -n test -e "${REFUSED%/*}" || sudo -n test -L "${REFUSED%/*}"; then RDIR_NEW=no; else RDIR_NEW=yes; fi
info setup "${REFUSED%/*} is missing before the first run: $RDIR_NEW"

# --- p: the plan and --check -----------------------------------------------------------
echo "== p: the plan and --check"
write_vars report
rc=0
dplay p-plan -e autosec_plan_only=true || rc=$?
expect p "plan only: ansible-playbook rc" "$rc" 0
for s in "user: create system user $ACCT (no login shell) for the web app shop" \
  "write: $HELPER (root runs it before a caged app starts" \
  "write: $REFUSED: systemd writes every system call it refuses for a service into the audit log (the call is still refused" \
  "daemon-reload: systemd (it reads the changed setting in $REFUSED)" \
  "write: $PROFILE_FILE: the short list of the web app shop (try-out: it only reports, nothing is refused)" \
  "reload: AppArmor: the list $PROFILE is loaded" \
  "write: $UNIT_FILE: the web app shop as $ACCT" \
  "write: $SITE/.next/cache and what is in it: given to $ACCT (chown -R)" \
  "write: $ENVF: $ACCT may read it, and nobody else but root (group $ACCT, mode 0640; it stays root's file)" \
  "now: group root, mode 600" \
  "enable: $UNIT: the web app shop starts at boot" \
  "start: $UNIT: the web app shop (start)"; do
  log_has p p-plan "$s" "the plan lists '${s:0:60}...'"
done
log_lacks p p-plan "cannot be read by the app's account" "no note about a settings file: the one there is in secrets"
log_lacks p p-plan "of the app are not root's" "no note about files that are not root's: there are none"
log_has p p-plan "$CAGE_NOTE" "the plan notes that nothing tells what the cage reports (no break-in alerts yet)"
# The totals: the boot link starts nothing, so it is not a service (re)started.
log_has p p-plan "services (re)started, 0 firewall rules, 1 account(s), 1 set to start at boot" "the totals count the boot link on its own"
info p "the totals: $(grep -o 'server: [^"]*' "$LOGS/p-plan.log" | tail -n 1)"
# The folder of systemd's setting: the runner's image may have it or not.
if [ "$RDIR_NEW" = yes ]; then
  log_has p p-plan "12 cage: the folder ${REFUSED%/*} is new (root's, mode 0755)" "the folder for systemd's setting is missing here: the plan says it is new"
else
  log_lacks p p-plan "is new (root's, mode 0755)" "the folder for systemd's setting is there already: the plan does not call it new"
fi
nothing_there p
rc=0
dplay p-check --check || rc=$?
expect p "--check: ansible-playbook rc" "$rc" 0
nothing_there p

# --- r: mode report --------------------------------------------------------------------
echo "== r: mode report (try-out)"
t0=$(date +%s)
rc=0
dplay r-run || rc=$?
expect r "the run: ansible-playbook rc" "$rc" 0
expect r "the unit is active" "$(sudo -n systemctl is-active "$UNIT")" active
expect r "it starts at boot (the link)" "$(sudo -n readlink "$LINK" 2>/dev/null)" "$UNIT_FILE"
expect r "the app runs as its own account" "$(ps -o user= -p "$(main_pid "$UNIT")" 2>/dev/null | tr -d ' ')" "$ACCT"
expect r "the account has no login shell" "$(getent passwd "$ACCT" | cut -d: -f7)" /usr/sbin/nologin
expect r "the list is loaded in try-out" "$(label "$UNIT")" "$PROFILE (complain)"
expect r "the helper is root's" "$(owner_of "$HELPER")" "root 755"
expect r "the app's cache folder is its own" "$(owner_of "$SITE/.next/cache")" "$ACCT 700"
expect r "the folder a build removes was made" "$(owner_of "$SITE/.next/server/route-cache")" "$ACCT 700"
expect r "the settings file: root's, and the app's group may read it" "$(rights_of "$ENVF")" "root $ACCT 640"
if answers "$PORT"; then pass r "the app answers"; else fail r "the app answers on port $PORT"; sudo -n journalctl -u "$UNIT" -n 20 --no-pager -o cat | cut -c1-200; fi
case $(sudo -n head -n 1 "$REFUSED" 2>/dev/null) in
  "# Written by auto_sec (role 12)."*) pass r "systemd's setting for refused calls is there, auto_sec's" ;;
  *) fail r "systemd's setting for refused calls is there, auto_sec's ($REFUSED)" ;;
esac
[ "$RDIR_NEW" = no ] || expect r "the folder the plan called new is root's, mode 0755" "$(owner_of "${REFUSED%/*}")" "root 755"
# A start and the front page only: very few records (node made 1 on 24.04
# in the lab, clone3 answered ENOSYS, and 0 on 22.04).
sleep 1
recs=$(seccomp_records "$t0")
n=$(printf '%s' "$recs" | grep -c . || true)
info r "seccomp records of the app's list after its start and one page: $n ($(printf '%s\n' "$recs" | cut -d' ' -f2- | sort | uniq -c | head -n 5 | tr -s ' ' | paste -sd';' -))"
if [ "$n" -le 5 ]; then pass r "no flood of records: $n (5 at most)"; else fail r "no flood of records: $n (5 at most)"; fi
pages r
expect r "the app read its settings file" "$(setting)" apple
expect r "try-out: the hole still runs a command, as the account" "$(hole sh id)" "as $ACCT"
expect r "it cannot read /etc/shadow" "$(hole read /etc/shadow)" EACCES
expect r "it cannot change the app's code (root's files)" "$(hole write "$SITE/.next/server/ci-probe.js")" EACCES
expect r "it cannot change its settings file (root's file)" "$(hole write "$ENVF")" EACCES
# A call that systemd refuses (RestrictSUIDSGID=, a seccomp limit): the app
# gets EPERM, and the kernel writes a SECCOMP record (code 0x50000: answered
# with an error) whose subj= is the app's list. On x86_64 the call is chmod
# (90), fchmod (91), fchmodat (268) or fchmodat2 (452).
t1=$(date +%s)
expect r "a call that systemd refuses (a set-user-ID file): EPERM" "$(hole suid "$SITE/.next/cache/ci-suid")" EPERM
expect r "the file did not become set-user-ID" "$(owner_of "$SITE/.next/cache/ci-suid")" "$ACCT 600"
sleep 2
recs=$(seccomp_records "$t1")
info r "seccomp records of the app's list since the call: $(printf '%s\n' "$recs" | cut -d' ' -f2- | head -n 5 | paste -sd';' -)"
if printf '%s\n' "$recs" | grep -q -E ' syscall=(90|91|268|452) code=0x50000$'; then
  pass r "the refused call left a SECCOMP record that names $PROFILE (code=0x50000)"
else
  fail r "the refused call left a SECCOMP record that names $PROFILE (code=0x50000)"
  { sudo -n tail -n 400 /var/log/audit/audit.log 2>/dev/null; sudo -n journalctl -k --since "@$t1" -o cat --no-pager 2>/dev/null; } \
    | grep -E 'type=(SECCOMP|1326) ' | tail -n 3 | cut -c1-300 | sed 's/^/      | /'
fi
sudo -n rm -f "$SITE/.next/cache/ci-suid"
expect r "no complaint in the app's log" "$(complaints "$t0")" 0
rc=0
dplay r-again || rc=$?
expect r "a second run: ansible-playbook rc" "$rc" 0
log_has r r-again "12 cage:      no change" "a second run plans no change"
expect r "a second run changes nothing" "$(changed_tasks r-again | tr '\n' ';')" ""
# The report (role 10, last in the run) says what role 12 read at its end.
# It lands in the checkout (reports/, git-ignored): kept with the logs, then
# removed, so that no later step finds it there.
REPORT=$ROOT/reports/security-report-$HOST.md
rm -f "$REPORT"
rc=0
play r-report --tags cage,report || rc=$?
expect r "with the report: ansible-playbook rc" "$rc" 0
cp "$REPORT" "$LOGS/r-report.md" 2>/dev/null || true
if grep -Fxq -- "- Web apps in a cage (role 12, read during this run):" "$REPORT" 2>/dev/null \
  && grep -Fxq -- "  - shop: runs in its cage in try-out mode: nothing is refused, the list only reports. Starts at boot." "$REPORT"; then
  pass r "the report says that shop runs in its cage in try-out mode and starts at boot"
else
  fail r "the report says that shop runs in its cage in try-out mode and starts at boot (got: $(grep -A 2 -E '^- (Web apps in a cage|Cage for a web app)' "$REPORT" 2>/dev/null | cut -c1-200 | paste -sd'#' -))"
fi
expect r "the report run changes nothing on the server" "$(changed_tasks r-report | grep -v -E 'Report: (folder|write it) on this computer' | tr '\n' ';')" ""
rm -f "$REPORT"
rmdir "$ROOT/reports" 2>/dev/null || true

# --- m: the messages, in try-out ------------------------------------------------------
echo "== m: the messages (try-out)"
# The fake Telegram. Its token is read from its own file: no token is written here.
token=$(sed -n 's/^TEST_TOKEN = "\(.*\)"$/\1/p' "$ROOT/tests/detection/fake_telegram.py")
[ -n "$token" ] || die "no TEST_TOKEN in tests/detection/fake_telegram.py"
mkdir -p "$SINK"
python3 "$ROOT/tests/detection/fake_telegram.py" --dir "$SINK" --port 0 >/dev/null 2>&1 &
SINK_PID=$!
for _ in $(seq 30); do [ -s "$SINK/port" ] && break; sleep 0.5; done
[ -s "$SINK/port" ] || die "the fake Telegram did not start"
# The unit this job runs in (GitHub's agent) starts shells and curl all day:
# it goes on the ignore list, as in breakin.sh. The daily message: 12 hours
# from now, so it never falls into the test.
myunit=$(tr '/' '\n' </proc/self/cgroup | grep -m 1 -E '^[A-Za-z0-9@._:-]{1,120}\.service$' || true)
DETECT_VARS=$WORK/detect.yml
cat >"$DETECT_VARS" <<EOF
      autosec_ci_detect_api: "http://127.0.0.1:$(cat "$SINK/port")"
      telegram_bot_token: "$token"
      telegram_chat_id: "-100123"
      detection_enabled: true
      detection_heartbeat_time: "$(date -d '+12 hours' +%H:%M)"
      detection_breakin: true
      detection_breakin_ignore_units: [${myunit:+"$myunit"}]
EOF
write_vars report
rc=0
mplay m-detect || rc=$?
expect m "role 08 with the break-in alerts: ansible-playbook rc" "$rc" 0
on=""
for _ in $(seq 60); do on=$(bget cage); [ "$on" = on ] && break; sleep 1; done
expect m "the watcher reads the kernel's audit messages (status: cage on)" "$on" on
sleep 3
base=$(msg_count)
expect m "try-out: the hole still runs a command" "$(hole sh id)" "as $ACCT"
expect m "try-out: the call systemd refuses" "$(hole suid "$SITE/.next/cache/ci-suid")" EPERM
sudo -n rm -f "$SITE/.next/cache/ci-suid"
expect_msg m "one cage message names the app, says 'would have refused' and the program, with a count" "$base" \
  '^auto_sec cage alert: .*The cage of the web app shop would have refused \(try-out mode: nothing was stopped\): \| (- [^|]*\| )*- start a program: /usr/bin/dash \([0-9]+ times?\)' "" 60
expect_msg m "the call systemd refused is named as refused" "$base" \
  '^auto_sec cage alert: .*The cage of the web app shop refused: \| (- [^|]*\| )*- system call (chmod|fchmod|fchmodat|fchmodat2) \(' "" 90
expect m "the first command was told once, not once per record" "$(cage_msgs "$base" | grep -c -F 'would have refused' || true)" 1
info m "the messages: $(cage_msgs "$base" | cut -c1-500 | paste -sd'#' -)"
# 30 commands in a row: what follows a message is collected (the next one
# comes 30 s later in test mode), so not 30 messages
sleep 35
base=$(msg_count)
for _ in $(seq 30); do hole sh id >/dev/null; done
sleep 50
n=$(cage_msgs "$base" | grep -c . || true)
if [ "$n" -ge 1 ] && [ "$n" -le 2 ]; then pass m "30 commands: $n message(s), not 30"; else fail m "30 commands: 1 or 2 messages (got $n)"; fi
t=$(dash_times "$base")
if [ "$t" -ge 30 ]; then pass m "... and they count the 30 starts of dash ($t)"; else fail m "... and they count the 30 starts of dash (got $t)"; fi
case $(breakin cage 2>/dev/null) in
  *"the web app shop: "*"let through"*"start a program: /usr/bin/dash"*) pass m "auto-sec-breakin cage lists what was counted" ;;
  *) fail m "auto-sec-breakin cage lists what was counted (got '$(breakin cage 2>&1 | head -n 4 | paste -sd'#' -)')" ;;
esac
expect m "status: the cage line says on" "$(breakin status 2>/dev/null | grep -c -E '^cages: +.*: on: ')" 1

# --- f: mode refuse --------------------------------------------------------------------
echo "== f: mode refuse"
write_vars refuse
pid0=$(main_pid "$UNIT")
rc=0
dplay f-plan -e autosec_plan_only=true || rc=$?
expect f "plan only: ansible-playbook rc" "$rc" 0
for s in "replace: $PROFILE_FILE: the short list of the web app shop (it refuses)" \
  "reload: AppArmor: the list $PROFILE is loaded (it refuses; for an app that runs: from this moment)" \
  "replace: $UNIT_FILE: the web app shop as $ACCT" \
  "daemon-reload: systemd (the loaded unit $UNIT changes)" \
  "the app runs: the new unit file counts from its next restart (sudo systemctl restart $UNIT); auto_sec does not restart it"; do
  log_has f f-plan "$s" "the plan says '${s:0:60}...'"
done
log_lacks f f-plan "start: $UNIT" "the plan starts nothing"
log_lacks f f-plan "$CAGE_NOTE" "with the break-in alerts on (part m) the plan has no note that nothing tells"
expect f "plan only changed nothing: the list is still in try-out" "$(label "$UNIT")" "$PROFILE (complain)"
t0=$(date +%s)
rc=0
dplay f-run || rc=$?
expect f "the run: ansible-playbook rc" "$rc" 0
expect f "the app was not restarted" "$(main_pid "$UNIT")" "$pid0"
expect f "the list refuses, for the process that ran before" "$(label "$UNIT")" "$PROFILE (enforce)"
expect f "a command line is refused (no shell)" "$(hole sh id)" EACCES
expect f "a program is refused" "$(hole run /usr/bin/id)" EACCES
expect f "a program the app brings along is refused" "$(hole drop "$SITE/.next/cache/ci-drop")" EACCES
expect f "a write outside its folders is refused" "$(hole write /dev/shm/ci-probe)" EACCES
expect f "the app still writes its own folder" "$(hole write "$SITE/.next/cache/ci-probe")" "ok:written"
pages f
sudo -n systemctl restart "$UNIT"
if answers "$PORT"; then pass f "the app answers after a restart"; else fail f "the app answers after a restart"; sudo -n journalctl -u "$UNIT" -n 20 --no-pager -o cat | cut -c1-200; fi
expect f "after the restart the list refuses" "$(label "$UNIT")" "$PROFILE (enforce)"
expect f "after the restart the app's code is read-only for it" "$(hole write "$SITE/.next/server/ci-probe.js")" EROFS
expect f "after the restart the app read its settings file" "$(setting)" apple
case $(hole write "$ENVF") in
  EROFS | EACCES) pass f "it cannot change its settings file" ;;
  *) fail f "it cannot change its settings file (got '$(hole write "$ENVF")')" ;;
esac
expect f "the settings file is as root wrote it" "$(sudo -n cat "$ENVF")" "CAGE_TEST_WORD=apple"
expect f "a command line is refused" "$(hole sh id)" EACCES
pages f
expect f "no complaint in the app's log but the refused requests" "$(sudo -n journalctl -u "$UNIT" --since "@$t0" -o cat --no-pager 2>/dev/null | grep -c -i 'prerender cache' || true)" 0
rc=0
dplay f-again || rc=$?
expect f "a second run: ansible-playbook rc" "$rc" 0
log_has f f-again "12 cage:      no change" "a second run plans no change"
expect f "a second run changes nothing" "$(changed_tasks f-again | tr '\n' ';')" ""

# --- m: the messages, in refuse mode ----------------------------------------------------
echo "== m: the messages (refuse)"
# Part f's refused commands have been told by now (a kind it has not told
# yet goes out within 15 s, a known one within 60 s in test mode).
expect_msg m "refuse: the refused command line is told as refused" "$base" \
  '^auto_sec cage alert: .*The cage of the web app shop refused: \| (- [^|]*\| )*- start a program: /usr/bin/dash \(' "" 120
# A healthy restart: node asks for clone3, which systemd answers with an
# error (ENOSYS): counted, never told. Wait first until nothing waits.
sleep 70
quiet0=$(int_of "$(bget counts cage_quiet)")
base=$(msg_count)
sudo -n systemctl restart "$UNIT"
if answers "$PORT"; then pass m "the app answers after a restart"; else fail m "the app answers after a restart"; fi
pages m
sleep 75
n=$(cage_msgs "$base" | grep -c . || true)
if [ "$n" = 0 ]; then pass m "a healthy restart and the app's normal pages: no cage message (in 75 s)"; else fail m "a healthy restart and the app's normal pages: no cage message (got $n: $(cage_msgs "$base" | head -n 2 | cut -c1-400 | paste -sd'#' -))"; fi
info m "node's clone3 calls that were only counted at the restart: $(( $(int_of "$(bget counts cage_quiet)") - quiet0 ))"

# --- b: a new build -------------------------------------------------------------------
echo "== b: root builds the app again"
# The README's order: the app's writable folders go first (they are the
# app's: a build as root must not follow its links or read its cache).
sudo -n rm -rf "$SITE/.next/cache" "$SITE/.next/server/route-cache"
expect b "root removed the app's writable folders before the build" \
  "$(owner_of "$SITE/.next/cache") $(owner_of "$SITE/.next/server/route-cache")" "absent absent"
if build build2; then pass b "root builds the app again while it runs"; else fail b "root builds the app again while it runs"; tail -n 20 "$LOGS/build2.log"; fi
expect b "the app answers during and after the build" "$(code "http://127.0.0.1:$PORT/")" 200
case $(owner_of "$SITE/.next/cache") in
  "root "*) pass b "the cache folder the build made is root's (the app had no hand in it)" ;;
  absent) info b "the build made no cache folder" ;;
  *) fail b "the cache folder the build made is root's (got '$(owner_of "$SITE/.next/cache")')" ;;
esac
expect b "nothing in the writable folders is the app's before the restart" \
  "$(sudo -n find "$SITE/.next/cache" "$SITE/.next/server/route-cache" -user "$ACCT" 2>/dev/null | wc -l | tr -d ' ')" 0
info b "what the build left as root's in the app's cache folder: $(sudo -n find "$SITE/.next/cache" -user root 2>/dev/null | wc -l | tr -d ' ') file(s) or folder(s)"
sudo -n mkdir -p "$SITE/.next/cache"
sudo -n touch "$SITE/.next/cache/ci-roots-file"
sudo -n ln -s /etc/hostname "$SITE/.next/cache/ci-link"
hostname0=$(rights_of /etc/hostname)
t0=$(date +%s)
sudo -n systemctl restart "$UNIT"
if answers "$PORT"; then pass b "the app starts with the new build"; else fail b "the app starts with the new build"; sudo -n journalctl -u "$UNIT" -n 20 --no-pager -o cat | cut -c1-200; fi
expect b "the folders are back, the app's own" \
  "$(owner_of "$SITE/.next/cache") $(owner_of "$SITE/.next/server/route-cache")" "$ACCT 700 $ACCT 700"
expect b "what root wrote into the app's folders is the app's now" "$(sudo -n find "$SITE/.next/cache" "$SITE/.next/server/route-cache" ! -user "$ACCT" 2>/dev/null | wc -l | tr -d ' ')" 0
expect b "a link in there was not followed" "$(rights_of /etc/hostname)" "$hostname0"
sudo -n rm -f "$SITE/.next/cache/ci-link" "$SITE/.next/cache/ci-roots-file"
pages b
expect b "the app read its settings file" "$(setting)" apple
said=$(sudo -n journalctl -u "$UNIT" --since "@$t0" -o cat --no-pager 2>/dev/null | grep -i -E 'prerender cache|EACCES|EROFS|EPERM' | head -n 5 | cut -c1-200)
expect b "no complaint in the app's log after the new build" "$(printf '%s' "$said" | grep -c . || true)" 0
[ -z "$said" ] || printf '      | %s\n' "$said"
expect b "a command line is still refused" "$(hole sh id)" EACCES

# --- g: what role 12 refuses -------------------------------------------------------------
echo "== g: what role 12 refuses"
sudo -n chmod o+w "$SITE/.next"
rc=0
dplay g-loose -e autosec_plan_only=true || rc=$?
if [ "$rc" != 0 ]; then pass g "a folder above a writable folder that others can change: the plan refuses"; else fail g "a folder above a writable folder that others can change: the plan refuses (rc 0)"; fi
log_has g g-loose "[R12-5] The web app shop: $SITE/.next can be changed by somebody else than root" "R12-5 names the folder"
sudo -n chmod o-w "$SITE/.next"

# A secrets file that is a link: root's chgrp must never follow it.
sudo -n ln -s /etc/shadow "$SITE/.env.link"
shadow0=$(rights_of /etc/shadow)
SECRETS='[.env.local, .env.link]'
write_vars refuse
rc=0
dplay g-link || rc=$?
if [ "$rc" != 0 ]; then pass g "a secrets file that is a link: the run refuses"; else fail g "a secrets file that is a link: the run refuses (rc 0)"; fi
log_has g g-link "[R12-8] The web app shop: $SITE/.env.link is a link" "R12-8 names the file"
expect g "the file the link names is untouched" "$(rights_of /etc/shadow)" "$shadow0"
sudo -n rm -f "$SITE/.env.link"
SECRETS='[.env.local]'
write_vars refuse

# What the plan only notes: a settings file the app's account cannot read
# and that is not in secrets, and files of the app that are not root's.
echo "CAGE_TEST_OTHER=pear" | sudo -n tee "$SITE/.env.production" >/dev/null
sudo -n chmod 0600 "$SITE/.env.production"
sudo -n chown -h nobody "$SITE/public/pic.png"
rc=0
dplay g-notes -e autosec_plan_only=true || rc=$?
expect g "a plan with notes: ansible-playbook rc" "$rc" 0
log_has g g-notes "shop: $SITE/.env.production cannot be read by the app's account $ACCT" "the plan notes a settings file the app cannot read"
log_lacks g g-notes "$ENVF cannot be read" "it does not note the file that is in secrets"
log_has g g-notes "shop: 1 file(s) or folder(s) of the app are not root's (one of them: $SITE/public/pic.png, owner number $(id -u nobody))" "the plan notes a file that is not root's"
sudo -n rm -f "$SITE/.env.production"
sudo -n chown -h root "$SITE/public/pic.png"

sudo -n mkdir "$SITE/.next/ci-t"
sudo -n ln -s /etc/cron.d "$SITE/.next/ci-t/x"
out=$(sudo -n "$HELPER" "$ACCT" "$SITE" "$SITE/.next/ci-t/x" 2>&1)
expect g "the helper refuses a link: rc" "$?" 1
case $out in *"is a link"*) pass g "the helper says why" ;; *) fail g "the helper says why (got '$out')" ;; esac
expect g "the place the link names is untouched" "$(owner_of /etc/cron.d)" "root 755"
sudo -n rm -rf "$SITE/.next/ci-t"

twin_entry "$PORT"
write_vars refuse "$WORK/twin.yml"
echo "[Unit]" | sudo -n tee "/etc/systemd/system/$TWIN_UNIT" >/dev/null
rc=0
dplay g-foreign -e autosec_plan_only=true || rc=$?
if [ "$rc" != 0 ]; then pass g "a unit file that is not auto_sec's: the plan refuses"; else fail g "a unit file that is not auto_sec's: the plan refuses (rc 0)"; fi
log_has g g-foreign "[R12-4] The web app twin: /etc/systemd/system/$TWIN_UNIT is not auto_sec's" "R12-4 names the file"
sudo -n rm -f "/etc/systemd/system/$TWIN_UNIT"

rc=0
dplay g-busy || rc=$?
if [ "$rc" != 0 ]; then pass g "an app whose port is taken: the run fails"; else fail g "an app whose port is taken: the run fails (rc 0)"; fi
log_has g g-busy "[M12-2] $TWIN_UNIT" "M12-2 names the unit"
log_has g g-busy "EADDRINUSE" "M12-2 shows the app's own words"
log_has g g-busy "in the app's own words (each after app>): app> " "... each line marked as the app's"
case $(sudo -n systemctl is-active "$TWIN_UNIT") in
  inactive | failed) pass g "the app that did not stay up was stopped again" ;;
  *) fail g "the app that did not stay up was stopped again (it is $(sudo -n systemctl is-active "$TWIN_UNIT"))" ;;
esac
expect g "the first app is untouched" "$(code "http://127.0.0.1:$PORT/")" 200

twin_entry "$TWIN_PORT"
write_vars refuse "$WORK/twin.yml"
rc=0
dplay g-twin || rc=$?
expect g "the second app on a free port: ansible-playbook rc" "$rc" 0
sleep 2
expect g "the second app answers" "$(code "http://127.0.0.1:$TWIN_PORT/")" 200
expect g "the second app has a list of its own, in try-out" "$(label "$TWIN_UNIT")" "auto-sec-cage-twin (complain)"
expect g "the first app's list still refuses" "$(label "$UNIT")" "$PROFILE (enforce)"

# --- l: cage_log_refused_calls: false -----------------------------------------------------
echo "== l: cage_log_refused_calls: false"
LOGCALLS=false
write_vars refuse "$WORK/twin.yml"
rc=0
dplay l-plan -e autosec_plan_only=true || rc=$?
expect l "plan only: ansible-playbook rc" "$rc" 0
log_has l l-plan "remove: $REFUSED: systemd no longer writes the system calls it refuses into the audit log" "the plan removes auto_sec's setting"
log_has l l-plan "daemon-reload: systemd (it reads the changed setting in $REFUSED)" "and systemd reads its settings again"
rc=0
dplay l-run || rc=$?
expect l "the run: ansible-playbook rc" "$rc" 0
expect l "auto_sec's setting is gone" "$(sudo -n ls "$REFUSED" 2>/dev/null | wc -l | tr -d ' ')" 0
expect l "the first app is untouched" "$(code "http://127.0.0.1:$PORT/")" 200
# A file of that name that is not auto_sec's: noted, and left alone.
printf '%s\n' "# a test file of the runner, not auto_sec's" "[Manager]" | sudo -n tee "$REFUSED" >/dev/null
LOGCALLS=
write_vars refuse "$WORK/twin.yml"
rc=0
dplay l-foreign -e autosec_plan_only=true || rc=$?
expect l "a file that is not auto_sec's: plan only rc" "$rc" 0
log_has l l-foreign "$REFUSED is not auto_sec's (no auto_sec header, or not a plain file): auto_sec leaves it alone" "the plan notes the file"
log_lacks l l-foreign "write: $REFUSED" "the plan does not write it"
LOGCALLS=false
write_vars refuse "$WORK/twin.yml"
rc=0
dplay l-again || rc=$?
expect l "with false and that file: ansible-playbook rc" "$rc" 0
log_has l l-again "12 cage:      no change" "the plan changes nothing"
expect l "the file that is not auto_sec's is still there" "$(sudo -n head -n 1 "$REFUSED" 2>/dev/null)" "# a test file of the runner, not auto_sec's"
sudo -n rm -f "$REFUSED"

# --- z: the way back (-e cage_remove) -------------------------------------------------------
echo "== z: the way back"
# Part l took systemd's setting for refused calls out: an ordinary run puts it back.
LOGCALLS=
write_vars refuse "$WORK/twin.yml"
rc=0
dplay z-setting || rc=$?
expect z "systemd's setting for refused calls is back (an ordinary run): rc" "$rc" 0
expect z "... it is there" "$(sudo -n ls "$REFUSED" 2>/dev/null | wc -l | tr -d ' ')" 1

# 1. twin still runs: R12-10, nothing changed
cage_state >"$WORK/z-state0"
rc=0
dplay z-busy -e cage_remove=twin || rc=$?
if [ "$rc" != 0 ]; then pass z "twin still runs: the run refuses"; else fail z "twin still runs: the run refuses (rc 0)"; fi
log_has z z-busy "[R12-10] The web app twin still runs in its cage ($TWIN_UNIT is active)" "R12-10 names the app"
log_has z z-busy "Stop it yourself (sudo systemctl stop $TWIN_UNIT), then run again; start the app your own way when you need it up." \
  "... and says how to stop it, and to start it again only after the run"
same_state z "nothing changed" "$WORK/z-state0"

# 2. twin stopped: only twin's pieces go; the helper and the setting stay for shop
sudo -n systemctl stop "$TWIN_UNIT"
pid0=$(main_pid "$UNIT")
cage_state >"$WORK/z-state1"
rc=0
dplay z-twin-check -e cage_remove=twin --check || rc=$?
expect z "twin, --check: ansible-playbook rc" "$rc" 0
for s in "reload: AppArmor: the list $TWIN_PROFILE is taken out of the kernel" \
  "remove: $TWIN_LINK: the web app twin no longer starts at boot" \
  "remove: $TWIN_FILE: the unit of the web app twin" \
  "remove: $TWIN_PROFILE_FILE: the short list of the web app twin" \
  "daemon-reload: systemd (it forgets $TWIN_UNIT)" \
  "stay: the unit file of another caged web app is still here ($UNIT)" \
  "twin: the account $TWIN_ACCT stays"; do
  log_has z z-twin-check "$s" "the plan says '${s:0:60}...'"
done
log_lacks z z-twin-check "remove: $HELPER" "the plan keeps the helper"
log_lacks z z-twin-check "remove: $REFUSED" "the plan keeps systemd's setting for refused calls"
same_state z "--check changed nothing" "$WORK/z-state1"
rc=0
dplay z-twin -e cage_remove=twin || rc=$?
expect z "twin: the run: ansible-playbook rc" "$rc" 0
expect z "twin's link, unit file and list are gone" "$(sudo -n ls "$TWIN_LINK" "$TWIN_FILE" "$TWIN_PROFILE_FILE" 2>/dev/null | wc -l | tr -d ' ')" 0
expect z "twin's list is not loaded" "$(loaded_lists "$TWIN_PROFILE")" 0
expect z "shop is untouched (the same process)" "$(main_pid "$UNIT")" "$pid0"
expect z "shop still answers" "$(code "http://127.0.0.1:$PORT/")" 200
expect z "the helper and the setting are still there" "$(sudo -n ls "$HELPER" "$REFUSED" 2>/dev/null | wc -l | tr -d ' ')" 2
expect z "twin's account is still there" "$(getent passwd "$TWIN_ACCT" >/dev/null && echo there || echo none)" there

# 3. all with cage_enabled: true: R12-9 (no connection is needed for it)
rc=0
dplay z-all-on -e cage_remove=all || rc=$?
if [ "$rc" != 0 ]; then pass z "cage_remove=all with cage_enabled true: refused"; else fail z "cage_remove=all with cage_enabled true: refused (rc 0)"; fi
log_has z z-all-on "[R12-9] cage_remove is all and cage_enabled is true" "R12-9 says why"

# 4. cage_enabled: false and no switch: a note, no change
CAGE_ON=false
write_vars refuse "$WORK/twin.yml"
rc=0
dplay z-off || rc=$?
expect z "cage_enabled false: ansible-playbook rc" "$rc" 0
log_has z z-off "12 cage:      no change" "the plan changes nothing"
log_has z z-off "the cage of an earlier run stays on this server and keeps working (cage_enabled: false removes nothing): $UNIT. To take it out" \
  "the plan notes the cage that stays, and how to take it out"
expect z "cage_enabled false changes nothing" "$(changed_tasks z-off | tr '\n' ';')" ""

# 5. shop still runs: R12-10
cage_state >"$WORK/z-state2"
rc=0
dplay z-all-busy -e cage_remove=all || rc=$?
if [ "$rc" != 0 ]; then pass z "shop still runs: the run refuses"; else fail z "shop still runs: the run refuses (rc 0)"; fi
log_has z z-all-busy "[R12-10] The web app shop still runs in its cage" "R12-10 names the app"
same_state z "nothing changed" "$WORK/z-state2"

# 6. a set-user-ID file of the app's account in one of its folders
PLANT=$SITE/.next/cache/ci-planted
sudo -n -u "$ACCT" touch "$PLANT" && sudo -n -u "$ACCT" chmod 4755 "$PLANT"
expect z "planted: a set-user-ID file of the app's account" "$(owner_of "$PLANT")" "$ACCT 4755"
# ... and, as the app's account: a folder everybody may write, a file
# everybody may write, and a link. The link names a file outside the app's
# folders that is the account's and that everybody may write: a way back
# that followed the link would give that file to root and take its rights.
OPEN=$SITE/.next/cache/ci-open
OPENF=$SITE/.next/cache/ci-open-file
OPENL=$SITE/.next/cache/ci-link
AWAY=$WORK/z-link-target
sudo -n install -o "$ACCT" -g "$ACCT" -m 0666 /dev/null "$AWAY"
sudo -n -u "$ACCT" mkdir -m 0777 "$OPEN"
sudo -n -u "$ACCT" touch "$OPENF" && sudo -n -u "$ACCT" chmod 0666 "$OPENF"
sudo -n -u "$ACCT" ln -s "$AWAY" "$OPENL"
away0=$(rights_of "$AWAY")
expect z "planted: a folder and a file everybody may write, and a link" \
  "$(owner_of "$OPEN"), $(owner_of "$OPENF"), $(sudo -n test -L "$OPENL" && echo link || echo none)" "$ACCT 777, $ACCT 666, link"
expect z "... the link names a file of the app's account that everybody may write" "$(owner_of "$AWAY")" "$ACCT 666"
nlinks=$(sudo -n find "$SITE/.next/cache" -xdev -type l 2>/dev/null | wc -l | tr -d ' ')
info z "links in the app's cache folder now: $nlinks"
# ... and access lists (ACLs) on that folder: one for another account, and
# one that new files in there get
ACLS=no
acl_of() { # path: "named" when it has an entry for another account, "default" when it has entries for new files
  sudo -n getfacl -c -p -- "$1" 2>/dev/null \
    | awk '/^user:[^:]+:/ { u++ } /^default:/ { d++ } END { print (u ? "named" : "-") " " (d ? "default" : "-") }'
}
if command -v setfacl >/dev/null 2>&1 && command -v getfacl >/dev/null 2>&1; then
  ACLS=yes
  sudo -n -u "$ACCT" setfacl -m u:nobody:rwx "$OPEN" && sudo -n -u "$ACCT" setfacl -d -m u:nobody:rwx "$OPEN"
  expect z "planted: access lists on that folder" "$(acl_of "$OPEN")" "named default"
else
  info z "setfacl or getfacl is not on this runner: no access lists planted"
fi

# 7. shop stopped: everything goes
sudo -n systemctl stop "$UNIT"
code0=$(code_sum)
cage_state >"$WORK/z-state3"
rc=0
dplay z-all-check -e cage_remove=all --check || rc=$?
expect z "all, --check: ansible-playbook rc" "$rc" 0
for s in "reload: AppArmor: the list $PROFILE is taken out of the kernel" \
  "write: $SITE/.next/cache and what is in it: given back to root" \
  "write: $SITE/.next/server/route-cache and what is in it: given back to root" \
  "write: $ENVF: only root may read it again (group root, mode 0600)" \
  "now: group $ACCT, mode 640" \
  "remove: $LINK: the web app shop no longer starts at boot" \
  "remove: $UNIT_FILE: the unit of the web app shop" \
  "remove: $PROFILE_FILE: the short list of the web app shop" \
  "remove: $HELPER (root ran it before a caged app started; no caged web app is left)" \
  "remove: $REFUSED: systemd no longer writes the system calls it refuses into the audit log" \
  "daemon-reload: systemd (it forgets $UNIT; it reads the changed setting in $REFUSED)" \
  "shop: the account $ACCT stays (role 12 never deletes an account)" \
  "twin: nothing of its cage is on this server" \
  "shop: $SITE/.next/cache: $nlinks link(s) inside stay as they are" \
  "and nobody but root may write in there (no access lists)"; do
  log_has z z-all-check "$s" "the plan says '${s:0:60}...'"
done
same_state z "--check changed nothing" "$WORK/z-state3"
rc=0
dplay z-all -e cage_remove=all || rc=$?
expect z "all: the run: ansible-playbook rc" "$rc" 0
expect z "every file of the cage is gone" "$(sudo -n ls "$LINK" "$UNIT_FILE" "$PROFILE_FILE" "$HELPER" "$REFUSED" 2>/dev/null | wc -l | tr -d ' ')" 0
expect z "AppArmor keeps no copy of the list" "$(sudo -n find /var/cache/apparmor -name "$PROFILE" 2>/dev/null | wc -l | tr -d ' ')" 0
expect z "the list is not loaded" "$(loaded_lists "$PROFILE")" 0
expect z "nothing in the two folders is anybody's but root's" \
  "$(sudo -n find "$SITE/.next/cache" "$SITE/.next/server/route-cache" ! -user root 2>/dev/null | wc -l | tr -d ' ')" 0
expect z "the planted file is root's and no longer set-user-ID" "$(owner_of "$PLANT")" "root 755"
expect z "the folder everybody could write is root's, and only root may write it" "$(owner_of "$OPEN")" "root 755"
expect z "the file everybody could write is root's, and only root may write it" "$(owner_of "$OPENF")" "root 644"
expect z "the link is still a link" "$(sudo -n test -L "$OPENL" && echo link || echo none)" link
expect z "the file the link names is untouched" "$(rights_of "$AWAY")" "$away0"
log_has z z-all "$SITE/.next/cache: $nlinks link(s) inside were left as they are" "the result names the link in that folder"
if [ "$ACLS" = yes ]; then
  expect z "the access lists on that folder are gone" "$(acl_of "$OPEN")" "- -"
  log_lacks z z-all "setfacl is not installed" "the result has no note about setfacl"
fi
expect z "the settings file is for root only again" "$(rights_of "$ENVF")" "root root 600"
expect z "the app's code is unchanged" "$(code_sum)" "$code0"
expect z "the account is still there" "$(getent passwd "$ACCT" >/dev/null && echo there || echo none)" there
expect z "systemd no longer knows the unit" "$(systemctl show -p LoadState --value -- "$UNIT")" not-found
expect z "no unit of a cage has failed" "$(systemctl list-units --all --failed --no-legend --plain 'auto-sec-cage-*' 2>/dev/null | wc -l | tr -d ' ')" 0

# 8. the same run again: no change
rc=0
dplay z-all-again -e cage_remove=all || rc=$?
expect z "again: ansible-playbook rc" "$rc" 0
log_has z z-all-again "12 cage:      no change" "a second removal plans no change"
log_has z z-all-again "shop: nothing of its cage is on this server" "... and says that nothing is there"
expect z "a second removal changes nothing" "$(changed_tasks z-all-again | tr '\n' ';')" ""

# 9. back into the cage: the way back left a clean state
CAGE_ON=true
write_vars refuse "$WORK/twin.yml"
rc=0
dplay z-back || rc=$?
expect z "back into the cage: ansible-playbook rc" "$rc" 0
log_lacks z z-back "user: create system user $ACCT" "the account is used again (no new one)"
log_has z z-back "write: $UNIT_FILE: the web app shop as $ACCT" "the plan sets the cage up again"
if answers "$PORT"; then pass z "the app comes up in its cage and answers"; else fail z "the app comes up in its cage and answers"; sudo -n journalctl -u "$UNIT" -n 20 --no-pager -o cat | cut -c1-200; fi
expect z "it runs as its own account" "$(ps -o user= -p "$(main_pid "$UNIT")" 2>/dev/null | tr -d ' ')" "$ACCT"

finish
