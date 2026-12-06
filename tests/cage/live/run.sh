#!/usr/bin/env bash
# cage-live: role 12 (the cage for a web app) for real, on a GitHub runner,
# as root@127.0.0.1 over SSH with autosec_ci: true, site.yml --tags cage.
# The web app is tests/cage/site: a small Next.js site with a hole on
# purpose (127.0.0.1 only, GitHub runners only), installed and built by
# root under /srv. node is a copy of the runner's node in a folder of
# root's, as on a server.
#   p  the plan and --check: every change is listed, and nothing changes
#   r  mode report: the app runs as its own account, under its list in
#      try-out; its pages work, also the one that remakes itself and the
#      image optimizer; it reads its settings file, which only root could
#      read before; the hole still runs a command, but as the account,
#      and cannot read /etc/shadow or change the app's code; systemd's
#      setting for refused calls is there: a start and a page make few
#      seccomp records, and a call that systemd refuses (a set-user-ID
#      file) answers EPERM and leaves a record that names the app's list;
#      a second run changes nothing
#   f  mode refuse: the plan names what changes and that the app is not
#      restarted; the list refuses from the moment it is loaded (the same
#      process); a command line, a program and a program the app brings
#      along are refused; the app still writes its own two folders; after
#      a restart its code is read-only for it; a second run changes nothing
#   b  root builds the app again while it runs (a build removes one of the
#      two folders) and restarts it: it starts, the folder is back, and
#      what root wrote into the app's folders is the app's (no link followed)
#   g  what role 12 refuses: a folder above a writable folder that others
#      can change (R12-5), a secrets file that is a link (R12-8), a unit
#      file that is not auto_sec's (R12-4), the helper on a link, and an app
#      whose port is taken (M12-2: stopped again); what the plan only notes:
#      a settings file the app's account cannot read, files that are not
#      root's; then that second app on a free port
#   l  cage_log_refused_calls: false: the plan removes auto_sec's setting
#      and the run does; a file of that name that is not auto_sec's is
#      only noted, and left alone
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
TWIN_UNIT=auto-sec-cage-twin.service
ARMED=/etc/ci-cage-test-hole     # the hole of the test site answers only while this file is there
ENVF=$SITE/.env.local            # the test site's settings file: a test word, no real secret
SECRETS='[.env.local]'           # the field secrets of the first app
BUILD_ENV=(env "PATH=$NODEDIR:/usr/sbin:/usr/bin:/sbin:/bin" HOME=/root NEXT_TELEMETRY_DISABLED=1)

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
      cage_enabled: true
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

# --- b: a new build -------------------------------------------------------------------
echo "== b: root builds the app again"
if build build2; then pass b "root builds the app again while it runs"; else fail b "root builds the app again while it runs"; tail -n 20 "$LOGS/build2.log"; fi
expect b "the app answers during and after the build" "$(code "http://127.0.0.1:$PORT/")" 200
expect b "the build removed one of the two folders" "$(owner_of "$SITE/.next/server/route-cache")" absent
info b "what the build left as root's in the app's cache folder: $(sudo -n find "$SITE/.next/cache" -user root 2>/dev/null | wc -l | tr -d ' ') file(s) or folder(s)"
sudo -n touch "$SITE/.next/cache/ci-roots-file"
sudo -n ln -s /etc/hostname "$SITE/.next/cache/ci-link"
hostname0=$(rights_of /etc/hostname)
t0=$(date +%s)
sudo -n systemctl restart "$UNIT"
if answers "$PORT"; then pass b "the app starts with the new build"; else fail b "the app starts with the new build"; sudo -n journalctl -u "$UNIT" -n 20 --no-pager -o cat | cut -c1-200; fi
expect b "the folder is back, the app's own" "$(owner_of "$SITE/.next/server/route-cache")" "$ACCT 700"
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

finish
