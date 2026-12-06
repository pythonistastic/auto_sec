#!/usr/bin/env bash
# breakin-live: role 08's break-in alerts (0.8) for real, on a GitHub runner,
# as root@127.0.0.1 over SSH with autosec_ci: true. Every message goes to a
# fake Telegram on the runner itself (tests/detection/fake_telegram.py,
# through the CI-only switch autosec_ci_detect_api). The real Telegram is
# never called. That switch also writes test_mode = true into the watcher's
# settings: `auto-sec-breakin arm` may then end the learning time, the
# quiet time after the watcher's very first start is 60 seconds, not 15
# minutes, and nothing "new" is held back in the first 10 minutes after a
# boot (a runner boots a moment before its job).
#   u  the way up from 0.7.0: v0.7.0's own install of login alerts (a
#      second copy of the tag in $RUNNER_TEMP), then the plan of 0.8 with
#      detection_breakin: true: the three new files, the folder, the new
#      unit, the replaced sender and its settings, the two restarts, the
#      "from now on" line, no PAM line; nothing changes
#   a  the real run: the watcher's unit is active with the protections of
#      its unit file, status says on and learning, the first-start message,
#      file systems watched, a login alert still arrives
#   w  a web app with a hole on purpose (holed_webapp.py: 127.0.0.1 only,
#      GitHub runners only) as a service: a command line (once per pair),
#      a download tool, a program and a script from /tmp, python3 -c with
#      its code hidden, a program from memory, a command with a made-up
#      password (shown without it, and the password is in no message and no
#      file of auto_sec), the service looks around (once); the same web app
#      as a second service that starts programs without a shell: a script
#      started by its own name, a start of that known script that fails
#      followed by sh with another script in the same process (it must not
#      go by the known script's name), and a helper in the background that
#      starts curl 70 s after its request (still "a download tool")
#   n  something new: status says TEST MODE; a job's program is learned in
#      silence; `arm` ends the learning time; a new program then sends one
#      message, a known one none; a unit on the ignore list none; a unit
#      that is started for the first time sends one message with the
#      program systemd starts for it, and none when it is started again
#   c  the places intruders use to come back: an SSH key, a cron file, a
#      unit with its boot link, an account, a sudoers file,
#      /etc/ld.so.preload; taking them away sends nothing; a change made
#      during a login with the quiet key sends no alert, shows up in
#      status, and is told in one note after that login has ended
#   r  a login looks around: one message, also when the commands run
#      through a copy of sh that is named run-parts; never for a quiet
#      login; the daily message counts it
#   s  the watcher is killed (stop message, it comes back and still knows
#      what it told); stopped with systemctl (status DEAD, the checker's
#      message, the next run starts it again)
#   x  detection_breakin: false removes nothing (N08-10);
#      -e detection_breakin_remove=true takes the break-in part out and
#      login alerts go on; -e detection_remove=true takes out the rest;
#      and two questions to systemd itself that the removal relies on (a
#      oneshot job stopped at work counts as failed; reset-failed goes on
#      past a name it does not know)
#
# Before the removals one INFO line with numbers is printed (measure):
# what the watcher costs when a service starts 2000 short programs. That
# line is not a check and never fails the job.
#
# The watcher sends some things late on purpose, and some only once. The
# waits and the order of the checks follow that; each wait says why.
# Other services of the runner can send break-in alerts of their own while
# this runs, so no check asks for "no message at all": each one names what
# it is about.
#
# GITHUB-HOSTED RUNNERS ONLY (tests/full-live/lib.sh refuses elsewhere): it
# installs a web app with a hole on the machine it runs on.
# Ran green on GitHub's Ubuntu 22.04 and 24.04 runners (0.8): 165 checks on
# each machine, in about 14 minutes (167 since the two questions to
# systemd at the end of part x).
# Usage: bash tests/detection/live/breakin.sh [--only "u a w n c r s x"]
#   --only LIST   run only these parts, always in the order above. Every
#                 part but u needs part a (the install) in the same run.
# Part u needs the git history with the tag v0.7.0 (CI: fetch-depth: 0).
# Logs: $RUNNER_TEMP/breakin-live/logs (the sink's messages are in there).
# Exit 0 = every check passed, 1 = a check failed, 2 = setup problem.
set -u -o pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
NAME=breakin-live
WORK=${RUNNER_TEMP:-/tmp}/breakin-live
ONLY="u a w n c r s x"
while [ $# -gt 0 ]; do
  case $1 in
    --only) [ $# -ge 2 ] || { echo "ERROR: --only needs a list" >&2; exit 2; }; ONLY=$2; shift 2 ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done
for p in $ONLY; do
  case $p in u|a|w|n|c|r|s|x) ;; *) echo "ERROR: unknown part: $p" >&2; exit 2 ;; esac
done
want() { case " $ONLY " in *" $1 "*) return 0 ;; esac; return 1; }
if ! want a; then
  for p in w n c r s x; do
    if want "$p"; then echo "ERROR: part $p needs part a (the install) in the same run" >&2; exit 2; fi
  done
fi
# shellcheck source-path=SCRIPTDIR/../..
# shellcheck source=full-live/lib.sh
. "$ROOT/tests/full-live/lib.sh"
command -v curl >/dev/null 2>&1 || die "missing tool: curl"
command -v git >/dev/null 2>&1 || die "missing tool: git"

HOST=watched
SINK=$LOGS/sink                 # inside the logs folder: the sink's messages are kept with the logs
OLD_REF=v0.7.0
OLD=$WORK/v070
TOOLS=/usr/local/lib/ci-breakin-live
BIN=/usr/local/sbin/auto-sec-detect
BBIN=/usr/local/sbin/auto-sec-breakin
BCONF=/etc/auto-sec/breakin.conf
BSTATE=/var/lib/auto-sec/breakin
MARKERS=/var/lib/auto-sec/detect/logins   # the sender's notes for the watcher: one small file per login
SESSIONS=/run/systemd/sessions            # systemd-logind's files: one per login session
PROFILE=/usr/share/pam-configs/auto-sec-login-alert
PAM_FILES="/etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session
/etc/pam.d/common-session-noninteractive /var/lib/pam/auth /var/lib/pam/account /var/lib/pam/password
/var/lib/pam/session /var/lib/pam/session-noninteractive /var/lib/pam/seen"
WUNIT=auto-sec-breakin-watch.service
WUNIT_FILE=/etc/systemd/system/$WUNIT
WLINK=/etc/systemd/system/multi-user.target.wants/$WUNIT
UNITS07="auto-sec-alert.service auto-sec-login-watch.service auto-sec-alert.path auto-sec-alive.timer auto-sec-check.timer"
UNITS="$UNITS07 $WUNIT"
# The test's own units. Their names must not begin with auto-sec- or
# autosec-: the watcher leaves those out of "something new".
APP=ci-holed-webapp.service     # the web app with a hole
APP_PORT=18081
PLAIN=ci-holed-plain.service    # the same web app once more: this test only asks it to start programs without a shell
PLAIN_PORT=18082
JOB=ci-new-job.service          # a job whose script gets a new program after the learning time
IGN=ci-ignored-job.service      # a job on the owner's ignore list
DIRECT=ci-direct.service        # a unit whose only program is started by systemd itself; it runs for the first time after the learning time
LOAD=ci-load.service            # a job that starts /bin/true many times: only for the numbers at the end (measure), not for a check
LOAD_COUNT=2000
SECRET_WORD=S3cretLab99         # a made-up password: it must reach no message and no file of auto_sec
# Ten inspection commands (auto-sec-breakin: INSPECT), none of which needs
# its own arguments to count. Alert 3 wants 8 of 5 kinds, 2 of them of the
# "who am I" kind.
LOOK='{ id; whoami; groups; uname -a; hostname; ps -e; df -h; uptime; who; free -m; } >/dev/null 2>&1'
export AUTOSEC_CI_DETECT=fake-telegram

# --- the watcher's own times (roles/08-detection/files/auto-sec-breakin) ----------------
# The waits below follow them. A check that says "no message" waits longer
# than the watcher would need to send one, and says how long it waited.
NEW_QUIET=20        # NEW_QUIET: "something new" goes out 20 s after the unit's last new program
PLACES_EVERY=60     # the places are looked at once a minute
QUIET_GRACE=90      # a quiet login counts for 90 s after its session was last seen (looked at every 5 s)
FIRST_QUIET=60      # FIRST_QUIET_TEST: after the watcher's very first start, place changes wait (test mode)
STATUS_EVERY=30     # status.json and known.json are written every 30 s
# A dangerous sign goes out 2 s after its first program (SIGN_WAIT), the
# watcher's clock ticks once a second and the sender sends one message in
# 1.1 s: 10 s without a message means that none is coming.
SIGN_NONE=10
# The watcher remembers a process that has ended for 60 s. A helper that
# waits 70 s before it starts its program has no trace left that leads
# back to the request that started it (part w's last check).
LATE_SLEEP=70

# --- texts of the role (part C). Each one names its place in the build spec. -----------
# Ansible prints the plan as a list of quoted strings: a text that must end
# where the line ends holds the closing quote.
# 5.2, the generic loop: the folder and the three new files.
P_FOLDER="write: folders, root only (0700): $BSTATE"
P_PROGRAM="write: $BBIN\""
P_SETTINGS="write: $BCONF (0600): learning time 7 days; commands in messages: shown with passwords hidden; a message when a login looks around: yes; services left out: $IGN"
P_UNITFILE="write: $WUNIT_FILE\""
# 5.2, the unit's line.
P_UNIT="start: $WUNIT: the break-in watcher (start at boot) (start)"
P_UNIT_AGAIN="start: $WUNIT: the break-in watcher (start)"
# 5.1 and 5.2: the sender and its settings are replaced, and both services start again.
P_SENDER="replace: $BIN\""
P_SENDER_CONF="replace: /etc/auto-sec/detect.conf (0600)"
P_RESTART_SENDER="restart: auto-sec-alert.service: the sender (restart)"
P_RESTART_READER="restart: auto-sec-login-watch.service: the journal reader (restart)"
# 5.2, the network-call line of a first install of break-in alerts (its start and its end).
P_FROM_NOW_A="network-call: from now on, from the server to api.telegram.org: a message when a service runs a program from /tmp or from memory"
P_FROM_NOW_B="after 7 days of learning, when a service starts a program it never started before"
# 0.7's PAM plan lines (roles/08-detection/tasks/preflight.yml): neither the way up nor the
# removal of the break-in part has one. (Task names hold the word pam-auth-update: these are longer.)
P_PAM_A="one line added with pam-auth-update --enable"
P_PAM_B="(the PAM profile"
P_PAM_C="taken out with pam-auth-update --remove"
# 5.2, notes.
N_ALERT_ONLY="[N08-9] break-in alerts only tell you"
N_FALSE_STAYS="[N08-10]"
N_QUIET_CHANGES="[N08-11]"
N_DEAD="break-in alerts: DEAD since"
N_NO_CHANGE="08 detection: no change"
# 5.2, the removal of the break-in part alone: the goodbye (two pieces of one line), the unit,
# its link, the three files; the two folders are looked for by their paths in a "remove:" line.
P_BYE_A="network-call: one last message"
P_BYE_B="break-in alerts are being taken out"
P_RM_STOP="stop: $WUNIT"
P_RM_LINK="remove: $WLINK"
P_RM_PROGRAM="remove: $BBIN\""
P_RM_SETTINGS="remove: $BCONF\""
P_RM_UNITFILE="remove: $WUNIT_FILE\""
P_RM="remove: "

SINK_PID=""
QUIET_SSH=""                    # the open login with the quiet key (part c)
QUIET_SEEN=0                    # when a login with the quiet key was last open, as far as this test knows
UPGRADED=""                     # part u installed 0.7.0 first
APP_UP=""                       # the web app with a hole was started
DID_W=""                        # part w ran: the watcher knows the web app's first commands
LATE_AT=""                      # when part w started its helper in the background (its check comes 70 s later)
LATE_BASE=0                     # the number of messages at that moment
T_START=$(date +%s)

# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() {
  exec 9>&-
  [ -z "$QUIET_SSH" ] || kill "$QUIET_SSH" 2>/dev/null
  [ -z "$SINK_PID" ] || kill "$SINK_PID" 2>/dev/null
  # the web app with a hole does not stay up after the test
  [ -z "$APP_UP" ] || sudo -n systemctl stop "$APP" "$PLAIN" >/dev/null 2>&1
}
trap cleanup EXIT

# --- helpers -----------------------------------------------------------------------
pam_sums() { local f; for f in $PAM_FILES $PROFILE; do sudo -n sha256sum "$f" 2>/dev/null || echo "absent $f"; done; }
detect() { sudo -n /usr/bin/python3 -I "$BIN" "$@"; }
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
jget() { detect status --json 2>/dev/null | jpick "$@"; }      # a value of `auto-sec-detect status --json`
bget() { breakin status --json 2>/dev/null | jpick "$@"; }     # a value of `auto-sec-breakin status --json`
rjson() { sudo -n cat -- "$1" 2>/dev/null | jpick "${@:2}"; }  # file key...: a value of one of the watcher's own files
int_of() { local v=${1%.*}; if [[ $v =~ ^[0-9]+$ ]]; then echo "$v"; else echo 0; fi; }
now() { date +%s; }
wait_until() { local left; left=$(( $1 - $(now) )); if [ "$left" -gt 0 ]; then sleep "$left"; fi; }    # an epoch
file_time() { local t; t=$(sudo -n stat -c %Y -- "$1" 2>/dev/null) || t=0; echo "${t:-0}"; }
known_waiting() { # unit: how many messages wait for this unit in known.json ("nokey": the file has no such list)
  sudo -n cat -- "$BSTATE/known.json" 2>/dev/null | python3 -c 'import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
w = d.get("waiting")
print(sum(1 for b in w if isinstance(b, dict) and b.get("unit") == sys.argv[1]) if isinstance(w, list) else "nokey")' "$1" 2>/dev/null
}
learned() { # unit: the programs the watcher learned for this unit, one per line (auto-sec-breakin learned --json)
  breakin learned --json 2>/dev/null | python3 -c 'import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
for s in d.get("services", []) if isinstance(d, dict) else []:
    if isinstance(s, dict) and s.get("unit") == sys.argv[1]:
        print("\n".join(str(p) for p in s.get("programs", [])))' "$1" 2>/dev/null
}
msg_count() { if [ -f "$SINK/messages" ]; then wc -l <"$SINK/messages" | tr -d ' '; else echo 0; fi; }
new_msgs() { # base: the messages after number <base>, one per line (" | " for a line break)
  tail -n "+$(( $1 + 1 ))" "$SINK/messages" 2>/dev/null | python3 -c 'import json, sys
for ln in sys.stdin:
    if ln.strip():
        print(json.loads(ln)["text"].replace("\n", " | "))'
}
count_msgs() { new_msgs "$1" | grep -Ec -- "$2" || true; }     # base regex: how many new messages match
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
no_msg() { # case what base regex waited: no new message matches; the caller has waited that many seconds
  local got
  got=$(new_msgs "$3" | grep -E -- "$4" | head -n 3 | cut -c1-400 | paste -sd'#' -)
  if [ -z "$got" ]; then pass "$1" "$2 (none in $5 s)"; else fail "$1" "$2 (got: $got)"; fi
}
settle() { # let the sender finish what waits, then return the message count
  local a b i=0
  a=$(msg_count)
  while [ "$i" -lt 10 ]; do
    sleep 3
    b=$(msg_count)
    [ "$a" = "$b" ] && break
    a=$b
    i=$((i + 1))
  done
  echo "$b"
}
log_has2() { # case log-name fixed-a fixed-b what: one line of the log holds both
  if grep -F -- "$3" "$LOGS/$2.log" | grep -Fq -- "$4"; then pass "$1" "$5"
  else fail "$1" "$5 (no line with '$3' and '$4' in $2.log)"; fi
}
SSHO=(-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=15)
ssh_run() { ssh "${SSHO[@]}" -i "$1" root@127.0.0.1 "$2" </dev/null >/dev/null 2>&1; }    # key file, command
units_active() { local u n=0; for u in $1; do [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && n=$((n + 1)); done; echo "$n"; }
mark_out() { # wait until the mark of the last auto_sec run has run out (20 s after it): stop messages, the checker and alert 3 are quiet until then
  local i=0 t
  while [ "$i" -lt 40 ]; do
    t=$(sudo -n stat -c %Y /run/auto-sec/detect-planned 2>/dev/null) || return 0
    # 902, not 900: both times here are whole seconds (see run.sh).
    [ $(( $(now) - t )) -ge 902 ] && return 0
    sleep 1
    i=$((i + 1))
  done
}
# Ansible keeps its SSH connection open for 60 s after a run. That login is
# one with the quiet key: while its session is there (and for 90 s after),
# the watcher sends no place change. So the kept connection is ended at once.
close_masters() {
  local s
  for s in "$HOME"/.ansible/cp/*; do
    [ -S "$s" ] || continue
    ssh -F /dev/null -o ControlPath="$s" -O exit root@127.0.0.1 >/dev/null 2>&1 || true
  done
}
quiet_alive() { # how many logins that the sender noted as quiet have an open session (what the watcher looks at)
  # shellcheck disable=SC2016  # $ signs are for the root shell
  sudo -n sh -c 'n=0
for f in "$2"/*; do
  case ${f##*/} in *[!0-9c]*) continue ;; esac
  [ -f "$f" ] || continue
  if grep -q "^STATE=closing" "$f"; then continue; fi
  p=$(sed -n "s/^LEADER=//p" "$f")
  if [ -n "$p" ] && grep -q "^q " "$1/$p" 2>/dev/null; then n=$((n + 1)); fi
done
echo "$n"' sh "$MARKERS" "$SESSIONS" 2>/dev/null || echo 0
}
dplay() { # log-name args...: site.yml for role 08 (like run.sh), and the run's kept login is ended
  local name=$1 rc=0
  shift
  play "$name" -l "$HOST" --tags detection "$@" || rc=$?
  close_masters
  QUIET_SEEN=$(now)
  return "$rc"
}
play_old() { # log-name args...: v0.7.0's own site.yml, from its own tree, with an inventory that has no 0.8 setting
  local name=$1 rc=0
  shift
  (cd "$OLD" && ansible-playbook -i "$WORK/inventory-070.yml" site.yml "$@") >"$LOGS/$name.log" 2>&1 || rc=$?
  close_masters
  echo "      ansible-playbook ($OLD_REF) rc=$rc, log $LOGS/$name.log"
  if [ "$rc" != 0 ]; then
    grep -E '^(fatal|failed):|^\[ERROR\]' "$LOGS/$name.log" | head -n 4 | cut -c1-500 | sed 's/^/      | /'
  fi
  return "$rc"
}
places_view() { # for a FAIL line: how the watcher itself sees the places right now
  local born
  born=$(int_of "$(rjson "$BSTATE/places.json" born)")
  echo "first look $(( $(now) - born )) s ago; kept for later: $(rjson "$BSTATE/places.json" untold count) change(s); quiet logins open: $(quiet_alive); the mark's age: $(( $(now) - $(file_time /run/auto-sec/detect-planned) )) s; status quiet_changes: $(bget quiet_changes | cut -c1-300)"
}
# Wait until the watcher sends a place change at once again. It keeps a
# change for later (one note) while one of these holds:
#   1  the mark of an auto_sec run counts (20 s after the run)
#   2  a login with the quiet key is open, or was seen less than 90 s ago
#   3  its very first start was less than 60 s ago (test mode)
# and it holds a new file under /etc back while dpkg is at work (its status
# file changed in the last 5 minutes).
loud_wait() { # case
  local t0 i=0 born dp
  t0=$(now)
  mark_out
  close_masters
  while [ "$(quiet_alive)" != 0 ] && [ "$i" -lt 90 ]; do
    QUIET_SEEN=$(now)
    sleep 1
    i=$((i + 1))
  done
  # 90 s, 5 s between two looks at the sessions, 3 s to be sure
  wait_until $(( QUIET_SEEN + QUIET_GRACE + 8 ))
  i=0
  while [ "$(int_of "$(rjson "$BSTATE/places.json" born)")" = 0 ] && [ "$i" -lt 20 ]; do sleep 1; i=$((i + 1)); done
  born=$(int_of "$(rjson "$BSTATE/places.json" born)")
  wait_until $(( born + FIRST_QUIET + 3 ))
  dp=$(file_time /var/lib/dpkg/status)
  if [ $(( $(now) - dp )) -lt 305 ]; then
    info "$1" "dpkg's status file changed $(( $(now) - dp )) s ago: the watcher holds new files under /etc back for 5 minutes, and so does this test"
    wait_until $(( dp + 305 ))
  fi
  info "$1" "waited $(( $(now) - t0 )) s until no auto_sec run, no quiet login and no first start keeps a place change back"
}
hit() { curl -s -m 40 -G --data-urlencode "c=$1" "http://127.0.0.1:$APP_PORT/run" >/dev/null 2>&1 || true; }   # one request to the hole
hit2() { # words...: one request to the second web app: it starts the words as a program, without a shell
  local args=() w
  for w in "$@"; do args+=(--data-urlencode "a=$w"); done
  curl -s -m 40 -G "${args[@]}" "http://127.0.0.1:$PLAIN_PORT/exec" >/dev/null 2>&1 || true
}
webapp_up() { # unit port: start the web app as that service and wait until it answers
  local i=0
  APP_UP=yes
  sudo -n systemctl start "$1" || return 1
  while [ "$i" -lt 50 ]; do
    curl -s -m 2 "http://127.0.0.1:$2/" >/dev/null 2>&1 && return 0
    sleep 0.2
    i=$((i + 1))
  done
  return 1
}
listens() { ss -Hlnt "sport = :$1" 2>/dev/null | awk '{print $4}' | sort -u | paste -sd' ' -; }   # port: the addresses something listens on there
shown_pieces() { # text word: the pieces of the word, 3 characters or longer, that the text holds ("" when it holds none)
  python3 -c 'import sys
text, word = sys.argv[1], sys.argv[2]
found = []
for size in range(len(word), 2, -1):
    for i in range(len(word) - size + 1):
        piece = word[i:i + size]
        if piece in text and not any(piece in longer for longer in found):
            found.append(piece)
print(" ".join(found))' "$1" "$2"
}
root_file() { sudo -n tee "$1" >/dev/null; }                    # path: what stdin holds, as a file of root (0644)

# What explains a failure, kept in the logs folder. Never /etc/shadow, never
# the watcher's key file, never a whole places.json (it holds fingerprints
# of the password fields).
KNOWN_PY='import json, sys
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError) as exc:
    print("known.json cannot be read: %s" % type(exc).__name__)
    sys.exit(0)
print("learn_from %s armed_at %s" % (d.get("learn_from"), d.get("armed_at")))
print("programs  unit")
for unit, progs in sorted((d.get("units") or {}).items()):
    print("%8d  %s" % (len(progs), unit))
print("waiting: %s" % json.dumps(d.get("waiting"))[:6000])
print("looked: %s" % json.dumps(d.get("looked"))[:3000])
print("boot: %s" % json.dumps(d.get("boot"))[:3000])'
PLACES_PY='import json, sys
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError) as exc:
    print("places.json cannot be read: %s" % type(exc).__name__)
    sys.exit(0)
print("t %s born %s table %s files %d" % (d.get("t"), d.get("born"), d.get("table"), len(d.get("files") or {})))
print("quiet (the last 20): %s" % json.dumps((d.get("quiet") or [])[-20:], indent=1))
print("untold: %s" % json.dumps(d.get("untold"), indent=1))
print("wait: %s" % json.dumps(d.get("wait")))'
collect() { # tag
  local d=$LOGS/state-$1 f
  mkdir -p "$d"
  breakin status --json >"$d/breakin-status.json" 2>&1 || true
  breakin status >"$d/breakin-status.txt" 2>&1 || true
  breakin learned >"$d/breakin-learned.txt" 2>&1 || true
  detect status --json >"$d/detect-status.json" 2>&1 || true
  detect status >"$d/detect-status.txt" 2>&1 || true
  # shellcheck disable=SC2024  # the output goes to this user's work folder (also below)
  sudo -n /usr/bin/python3 -I -c "$KNOWN_PY" "$BSTATE/known.json" >"$d/known-units.txt" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n /usr/bin/python3 -I -c "$PLACES_PY" "$BSTATE/places.json" >"$d/places-quiet-untold.txt" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u "$WUNIT" --since "@$T_START" --no-pager -o short-iso >"$d/journal-$WUNIT.log" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u auto-sec-alert.service -u auto-sec-login-watch.service -u auto-sec-check.service \
    -u 'auto-sec-notify@*' --since "@$T_START" --no-pager -o short-iso >"$d/journal-auto-sec-alert.log" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u "$APP" -u "$PLAIN" -u "$JOB" -u "$IGN" -u "$DIRECT" --since "@$T_START" --no-pager -o short-iso \
    >"$d/journal-test-units.log" 2>&1 || true
  {
    echo "# units"
    # shellcheck disable=SC2086  # one unit per word
    systemctl show -p Id,ActiveState,SubState,MainPID,Result,NRestarts -- $UNITS "$APP" "$PLAIN" 2>&1 | awk -v RS= '{ gsub(/\n/, " "); print }'
    echo "# folders"
    sudo -n ls -la --time-style=+%H:%M:%S "$BSTATE" /var/lib/auto-sec/detect "$MARKERS" /var/spool/auto-sec/events /run/auto-sec 2>&1
    echo "# the sender's notes about logins (q = quiet, l = it sent an alert; the login's time; the account)"
    # shellcheck disable=SC2016  # $ signs are for the root shell
    sudo -n sh -c 'for f in "$1"/*; do [ -f "$f" ] && echo "${f##*/}: $(head -c 200 "$f")"; done' sh "$MARKERS" 2>&1
    echo "# login sessions"
    for f in "$SESSIONS"/*; do
      case ${f##*/} in *[!0-9c]*) continue ;; esac
      echo "${f##*/}: $(grep -E '^(LEADER|USER|STATE|REMOTE_HOST|SERVICE|REALTIME)=' "$f" 2>/dev/null | paste -sd' ' -)"
    done
    echo "# now: $(now); the mark of the last run: $(file_time /run/auto-sec/detect-planned)"
  } >"$d/server.txt" 2>&1
  python3 -c 'import json, sys, time
for ln in open(sys.argv[1], encoding="utf-8"):
    if ln.strip():
        m = json.loads(ln)
        print("--- %s  %s" % (m.get("n"), time.strftime("%H:%M:%S", time.gmtime(m.get("t", 0)))))
        print(m.get("text"))' "$SINK/messages" >"$d/messages.txt" 2>&1 || true
}

setup() {
  local myunit token
  echo "== setup"
  ssh_setup
  sudo_ready
  ssh-keygen -q -t ed25519 -N '' -C "ci-$NAME-other" -f "$KEYS/other" || die "ssh-keygen"
  printf '%s\n' "$(cat "$KEYS/other.pub")" | sudo -n tee -a /root/.ssh/authorized_keys >/dev/null
  FP_ADMIN=$(ssh-keygen -lf "$KEYS/admin.pub" | awk '{print $2}')
  FP_OTHER=$(ssh-keygen -lf "$KEYS/other.pub" | awk '{print $2}')
  ssh_run "$KEYS/other" true || die "the second key does not log in as root"

  # The test's own units and scripts. They are made now, before the watcher
  # is installed: its first look at the places then holds them, and none of
  # them is "a new service" later. (Part c makes its own new files.)
  sudo -n install -d -m 0755 "$TOOLS"
  sudo -n install -m 0755 "$HERE/holed_webapp.py" "$TOOLS/holed_webapp.py"
  # The web app starts only with GitHub's two variables. A service does not
  # get this job's environment, so the unit hands on what this job has.
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: a web app with a hole on purpose (GitHub runners only)' \
    '[Service]' "Environment=GITHUB_ACTIONS=$GITHUB_ACTIONS RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT" \
    "ExecStart=/usr/bin/python3 -I $TOOLS/holed_webapp.py $APP_PORT" | root_file "/etc/systemd/system/$APP"
  # The same program as a second service, on a port of its own. The test
  # only asks this one to start programs without a shell (/exec), so the
  # watcher never sees sh in this unit until part w wants it to.
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: the web app with a hole once more (GitHub runners only)' \
    '[Service]' "Environment=GITHUB_ACTIONS=$GITHUB_ACTIONS RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT" \
    "ExecStart=/usr/bin/python3 -I $TOOLS/holed_webapp.py $PLAIN_PORT" | root_file "/etc/systemd/system/$PLAIN"
  # Two small scripts for it: one that it will be known to start, and one
  # that stands for an intruder's own. Each lives for a second.
  printf '%s\n' '#!/bin/sh' 'sleep 1' >"$WORK/second.sh"
  sudo -n install -m 0755 "$WORK/second.sh" "$TOOLS/known.sh"
  sudo -n install -m 0755 "$WORK/second.sh" "$TOOLS/own.sh"
  # A script that ends with `exit 0`: the shell then starts every program
  # as a child of its own, never in its own place. (What systemd itself
  # starts for a unit is the shell; the programs are the shell's.)
  printf '%s\n' '#!/bin/sh' '# auto_sec live test: a job that starts one program' 'id >/dev/null' 'exit 0' | root_file "$TOOLS/job.sh"
  printf '%s\n' '#!/bin/sh' '# auto_sec live test: a job on the ignore list. It does what would be a dangerous sign.' \
    'cp /usr/bin/sleep /tmp/ci-breakin-ignored && /tmp/ci-breakin-ignored 1' 'hostname >/dev/null' 'exit 0' | root_file "$TOOLS/ignored.sh"
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: a job' '[Service]' 'Type=oneshot' "ExecStart=/bin/sh $TOOLS/job.sh" \
    | root_file "/etc/systemd/system/$JOB"
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: a job on the ignore list' '[Service]' 'Type=oneshot' \
    "ExecStart=/bin/sh $TOOLS/ignored.sh" | root_file "/etc/systemd/system/$IGN"
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: one program, started by systemd itself' '[Service]' 'Type=oneshot' \
    'ExecStart=/usr/bin/hostname' | root_file "/etc/systemd/system/$DIRECT"
  # For the numbers at the end (measure): a job that starts /bin/true as
  # often as the file load.count says, four at a time.
  # shellcheck disable=SC2016  # the $ signs are for the job's own shell
  printf '%s\n' '#!/bin/sh' '# auto_sec live test: starts /bin/true as often as load.count says, four at a time' \
    "read -r n <$TOOLS/load.count" 'i=0' 'while [ "$i" -lt "$n" ]; do' '  /bin/true & /bin/true & /bin/true & /bin/true &' \
    '  wait' '  i=$((i + 4))' 'done' 'exit 0' | root_file "$TOOLS/load.sh"
  echo 4 | root_file "$TOOLS/load.count"
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: many short programs (for a measurement)' '[Service]' 'Type=oneshot' \
    "ExecStart=/bin/sh $TOOLS/load.sh" | root_file "/etc/systemd/system/$LOAD"
  # Load them, and whatever unit edits the runner image left unloaded: a
  # run that has to reload systemd would stop there (R08-5). An operator
  # would load them first.
  sudo -n systemctl daemon-reload

  # The unit this job itself runs in (GitHub's agent). Every program this
  # script starts is a program of that service, and it starts shells, ssh
  # and curl all day. It goes on the owner's ignore list, which is made for
  # exactly this (a CI runner), next to the test's own ignored job.
  myunit=$(tr '/' '\n' </proc/self/cgroup | grep -m 1 -E '^[A-Za-z0-9@._:-]{1,120}\.service$' || true)
  info setup "this job runs in the unit '${myunit:-none}'${myunit:+: left out of alert 1 (detection_breakin_ignore_units)}"

  # The fake Telegram. Its token is read from its own file: no token is written here.
  token=$(sed -n 's/^TEST_TOKEN = "\(.*\)"$/\1/p' "$ROOT/tests/detection/fake_telegram.py")
  [ -n "$token" ] || die "no TEST_TOKEN in tests/detection/fake_telegram.py"
  TOKEN_HEAD=${token%%-for-*}
  mkdir -p "$SINK"
  python3 "$ROOT/tests/detection/fake_telegram.py" --dir "$SINK" --port 0 >/dev/null 2>&1 &
  SINK_PID=$!
  for _ in $(seq 30); do [ -s "$SINK/port" ] && break; sleep 0.5; done
  [ -s "$SINK/port" ] || die "the fake Telegram did not start"
  API="http://127.0.0.1:$(cat "$SINK/port")"
  # The daily message's time: 12 hours from now, so it never falls into the test.
  ALIVE_AT=$(date -d '+12 hours' +%H:%M)
  cat >"$WORK/vars-070.yml" <<EOF
      autosec_server: existing
      autosec_ci: true
      autosec_ci_detect_api: "$API"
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
      telegram_bot_token: "$token"
      telegram_chat_id: "-100123"
      detection_enabled: true
      detection_heartbeat_time: "$ALIVE_AT"
      detection_revert_seconds: 180
      detection_quiet_ssh_keys:
        - { fingerprint: "$FP_ADMIN", label: "ci run" }
EOF
  {
    cat "$WORK/vars-070.yml"
    echo "      detection_breakin: true"
    echo "      detection_breakin_ignore_units: [\"$IGN\"${myunit:+, \"$myunit\"}]"
  } >"$WORK/vars.yml"
  write_inv "$HOST" "$WORK/vars-070.yml"
  cp "$INV" "$WORK/inventory-070.yml"
  write_inv "$HOST" "$WORK/vars.yml"
  info setup "$(lsb_release -ds 2>/dev/null), $(systemctl --version | head -n 1), kernel $(uname -r), $(/usr/bin/python3 --version 2>&1), $(nproc) processors"
}

case_u() {
  local rc=0 id base pids sum07
  echo "== u: the way up from 0.7.0"
  if ! git -C "$ROOT" rev-parse -q --verify "refs/tags/$OLD_REF" >/dev/null 2>&1; then
    fail u "no tag $OLD_REF in this checkout (the job must fetch it: fetch-depth: 0)"
    return
  fi
  mkdir -p "$OLD"
  if ! git -C "$ROOT" archive "$OLD_REF" | tar -x -C "$OLD"; then
    fail u "cannot unpack the tree of $OLD_REF"
    return
  fi
  expect u "a second copy of the tag is unpacked: its VERSION" "$(cat "$OLD/VERSION" 2>/dev/null)" "${OLD_REF#v}"
  play_old u-install-070 -l "$HOST" --tags detection || rc=$?
  expect u "$OLD_REF's own install of login alerts: rc" "$rc" 0
  [ "$rc" = 0 ] || return
  UPGRADED=yes
  sum07=$(sha256sum "$OLD/roles/08-detection/files/auto-sec-detect" | cut -d' ' -f1)
  expect u "0.7.0 is on the server: the sender is the tag's file" "$(sudo -n sha256sum "$BIN" | cut -d' ' -f1)" "$sum07"
  expect u "0.7.0: status on, both sensors" "$(jget verdict) $(jget mode)" "on hook+journal"
  expect u "0.7.0: its five units are active" "$(units_active "$UNITS07")" 5
  expect u "0.7.0: messages go to the test sink on this runner, nowhere else" \
    "$(sudo -n sed -n 's/^api_base = //p' /etc/auto-sec/detect.conf)" "$API"
  id=$(grep -o 'Check Telegram for auto_sec test [0-9a-f]\{8\}' "$LOGS/u-install-070.log" | tail -n 1 | awk '{print $NF}')
  expect_msg u "0.7.0: its test message is in the chat" 0 "^auto_sec test ${id:-none}: alerts from $HOST reach this chat"
  pam_sums >"$WORK/pam.070"
  base=$(settle)
  pids=$(systemctl show -p MainPID --value auto-sec-alert.service auto-sec-login-watch.service | paste -sd' ' -)

  rc=0
  dplay u-plan -e autosec_plan_only=true || rc=$?
  expect u "the plan of 0.8 with detection_breakin: true for that server: rc" "$rc" 0
  log_has u u-plan "$P_FOLDER" "the plan lists the watcher's own folder"
  log_has u u-plan "$P_PROGRAM" "... the watcher's program"
  log_has u u-plan "$P_SETTINGS" "... its settings, with every value in words"
  log_has u u-plan "$P_UNITFILE" "... its unit file"
  log_has u u-plan "$P_UNIT" "... the new unit: started, and at every boot"
  log_has u u-plan "$P_SENDER" "... the sender's program is replaced"
  log_has u u-plan "$P_SENDER_CONF" "... the sender's settings are replaced"
  log_has u u-plan "$P_RESTART_SENDER" "... the sender is started again"
  log_has u u-plan "$P_RESTART_READER" "... the journal reader is started again"
  log_has2 u u-plan "$P_FROM_NOW_A" "$P_FROM_NOW_B" "... the messages that come from now on"
  log_has u u-plan "$N_ALERT_ONLY" "the plan's notes say that break-in alerts only tell (N08-9)"
  log_lacks u u-plan "$P_PAM_A" "the plan has no PAM line (the login hook is in place)"
  log_lacks u u-plan "$P_PAM_B" "... and no PAM profile"
  expect u "the plan changed nothing: the sender is still 0.7.0's" "$(sudo -n sha256sum "$BIN" | cut -d' ' -f1)" "$sum07"
  expect u "... nothing of the break-in alerts is on the server" \
    "$(sudo -n sh -c "ls -d $BBIN $BCONF $WUNIT_FILE $WLINK $BSTATE 2>/dev/null" | paste -sd' ' -)" ""
  expect u "... the PAM files are unchanged" "$(pam_sums | sha256sum)" "$(sha256sum <"$WORK/pam.070")"
  expect u "... the sender and the journal reader were not started again" \
    "$(systemctl show -p MainPID --value auto-sec-alert.service auto-sec-login-watch.service | paste -sd' ' -)" "$pids"
  expect u "... and no message was sent" "$(settle)" "$base"
}

case_a() {
  local rc=0 base id t0 bad="" p v kv w pid n st
  echo "== a: the real run"
  base=$(settle)
  t0=$(now)
  dplay a-install || rc=$?
  expect a "the run with detection_breakin: true: rc" "$rc" 0
  log_lacks a a-install "$TOKEN_HEAD" "the token is not in the run's output"
  if [ -n "$UPGRADED" ]; then
    expect a "the way up changed no PAM file" "$(pam_sums | sha256sum)" "$(sha256sum <"$WORK/pam.070")"
  fi
  expect a "the sender is this tree's file now" "$(sudo -n sha256sum "$BIN" | cut -d' ' -f1)" \
    "$(sha256sum "$ROOT/roles/08-detection/files/auto-sec-detect" | cut -d' ' -f1)"
  expect a "the watcher's program is this tree's file" "$(sudo -n sha256sum "$BBIN" | cut -d' ' -f1)" \
    "$(sha256sum "$ROOT/roles/08-detection/files/auto-sec-breakin" | cut -d' ' -f1)"
  expect a "the program 0700, its settings 0600, its unit file 0644, its folder 0700: all root's" \
    "$(sudo -n stat -c '%a %U' "$BBIN" "$BCONF" "$WUNIT_FILE" "$BSTATE" | paste -sd' ' -)" "700 root 600 root 644 root 700 root"
  expect a "the link that starts the watcher at boot" "$(sudo -n readlink "$WLINK")" "$WUNIT_FILE"
  expect a "the sender's settings say breakin = true" "$(sudo -n grep -c '^breakin = true$' /etc/auto-sec/detect.conf)" 1
  expect a "messages go to the test sink on this runner, nowhere else" \
    "$(sudo -n sed -n 's/^api_base = //p' /etc/auto-sec/detect.conf)" "$API"
  expect a "the watcher's settings: test mode (CI only), and the ignore list with the test's job" \
    "$(sudo -n grep -c '^test_mode = true$' "$BCONF") $(sudo -n sed -n 's/^ignore_units = //p' "$BCONF" | grep -c -- "$IGN")" "1 1"
  expect a "six units are active" "$(units_active "$UNITS")" 6

  # The protections of the unit file (build spec 3.10), as systemd itself reports them.
  for p in NoNewPrivileges ProtectHome PrivateTmp ProtectKernelTunables ProtectKernelModules ProtectKernelLogs \
           ProtectControlGroups ProtectClock ProtectHostname RestrictSUIDSGID RestrictRealtime RestrictNamespaces \
           LockPersonality MemoryDenyWriteExecute; do
    v=$(systemctl show -p "$p" --value "$WUNIT" 2>/dev/null)
    [ "$v" = yes ] || bad="$bad $p=$v"
  done
  # (lists are compared word by word, in sorted order: systemd prints them in an order of its own)
  for kv in "ProtectSystem=strict" "SystemCallArchitectures=native" "MemoryMax=209715200" "Restart=always" \
            "RestrictAddressFamilies=AF_NETLINK AF_UNIX" "IPAddressDeny=0.0.0.0/0 ::/0" \
            "CapabilityBoundingSet=cap_audit_read cap_dac_read_search cap_net_admin cap_sys_admin cap_sys_ptrace" \
            "ReadWritePaths=$BSTATE /var/spool/auto-sec"; do
    p=${kv%%=*}
    w=${kv#*=}
    v=$(systemctl show -p "$p" --value "$WUNIT" 2>/dev/null | tr -s ' ' '\n' | sort | paste -sd' ' -)
    [ "$v" = "$w" ] || bad="$bad $p=$v"
  done
  if [ -z "$bad" ]; then pass a "the watcher's unit runs with the protections of its unit file (22 settings, systemctl show)"
  else fail a "the watcher's unit: systemd shows these settings otherwise than its unit file:$bad"; fi
  pid=$(systemctl show -p MainPID --value "$WUNIT")
  expect a "the running watcher has five capabilities left and no other (CapBnd)" \
    "$(sudo -n awk '/^CapBnd:/ { print $2 }' "/proc/$pid/status" 2>/dev/null)" 0000002000281004

  st=$(breakin status --json 2>/dev/null)
  expect a "auto-sec-breakin status: on, learning, test mode" \
    "$(printf '%s\n' "$st" | jpick verdict) $(printf '%s\n' "$st" | jpick mode) $(printf '%s\n' "$st" | jpick test_mode)" "on learning True"
  if printf '%s\n' "$st" | jpick line | grep -Eq '^break-in alerts: learning until 20[0-9-]+ [0-9:]+ UTC \([0-9]+ programs of [0-9]+ services known\)'; then
    pass a "its line: break-in alerts: learning until <time> (<n> programs of <m> services known)"
  else fail a "its line says: $(printf '%s\n' "$st" | jpick line)"; fi
  n=$(int_of "$(printf '%s\n' "$st" | jpick marks)")
  if [ "$n" -gt 0 ]; then pass a "file systems are watched: $n"; else fail a "no file system is watched (marks: $(printf '%s\n' "$st" | jpick marks))"; fi
  expect a "no file system that could not be watched" "$(printf '%s\n' "$st" | jpick marks_failed)" "[]"
  expect a "status has its newest fields: marks_own, marks_own_at, counts.boot_new, counts.net_budget" \
    "$(printf '%s\n' "$st" | python3 -c 'import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    d = {}
c = d.get("counts") if isinstance(d.get("counts"), dict) else {}
gone = [k for k in ("marks_own", "marks_own_at") if k not in d] + ["counts." + k for k in ("boot_new", "net_budget") if k not in c]
print("missing: " + " ".join(gone) if gone else "all there")' 2>/dev/null)" "all there"
  expect a "the watcher names no problem" "$(printf '%s\n' "$st" | jpick problems)" "[]"
  expect_msg a "the first-start message: break-in alerts are on, learning until <time>" "$base" \
    "^auto_sec: $HOST \| Break-in alerts are on\. \| Learning until 20[0-9-]+ [0-9:]+ UTC: until then a message comes only for dangerous signs"
  expect a "auto-sec-detect status: on, and on for the break-in watcher" "$(jget verdict) $(jget breakin_verdict)" "on on"
  expect a "... no problem" "$(jget problems)" "[]"
  log_has a a-install "Check Telegram for auto_sec test " "the run prints the id of its test message"
  id=$(grep -o 'Check Telegram for auto_sec test [0-9a-f]\{8\}' "$LOGS/a-install.log" | tail -n 1 | awk '{print $NF}')
  expect_msg a "that test message is in the chat" "$base" "^auto_sec test ${id:-none}: alerts from $HOST reach this chat"
  # The run started units again. Each one says "stopped" through a unit of
  # its own a moment later; the run's mark keeps that quiet.
  no_msg a "the units the run started again sent no 'was stopped' message" "$base" 'the watcher on .* was stopped' "$(( $(now) - t0 ))"

  base=$(settle)
  ssh_run "$KEYS/other" true || fail a "the login with the key that is not quiet failed"
  expect_msg a "a login alert still arrives (root over SSH with a key that is not on the quiet list)" "$base" \
    'root logged in over SSH with a key \(ED25519 SHA256:.*from: 127\.0\.0\.1 ' "$FP_OTHER"
  n=$(sudo -n sh -c "cat $MARKERS/[0-9]* 2>/dev/null" | awk '$1 == "l" && $3 == "root"' | wc -l | tr -d ' ')
  if [ "$n" -ge 1 ]; then pass a "the sender left a note about that login for the watcher (l: it sent an alert)"
  else fail a "no note 'l <time> root' in $MARKERS: $(sudo -n sh -c "ls $MARKERS 2>&1" | head -n 5 | paste -sd' ' -)"; fi
  base=$(settle)
  mark_out
  sudo -n systemctl start auto-sec-check.service || true
  sleep 2
  no_msg a "the checker, run now, finds no problem" "$base" '^auto_sec detection problem:' 2
  # The job of the measurement at the end runs once now, with 4 programs.
  # The watcher is still learning: it learns the job's programs in silence,
  # and the 2000 at the end are then nothing new. (Not a check.)
  sudo -n systemctl start "$LOAD" >/dev/null 2>&1 || info a "$LOAD did not start: the measurement at the end may cause one 'never started before' message"
}

case_w() {
  local base rc=0 t0 found shown
  echo "== w: a web app with a hole"
  env -u GITHUB_ACTIONS -u RUNNER_ENVIRONMENT /usr/bin/python3 -I "$TOOLS/holed_webapp.py" "$APP_PORT" >"$LOGS/webapp-refusal.log" 2>&1 || rc=$?
  expect w "the web app refuses to start without GitHub's two variables: exit code" "$rc" 2
  log_has w webapp-refusal "REFUSED" "... and says so"
  if ! webapp_up "$APP" "$APP_PORT"; then
    fail w "the web app does not start as $APP: $(sudo -n journalctl -u "$APP" -n 3 --no-pager -o cat 2>&1 | paste -sd'#' -)"
    return
  fi
  DID_W=yes
  expect w "the web app is a service of its own and listens on 127.0.0.1 only" \
    "$(systemctl is-active "$APP") $(listens "$APP_PORT")" "active 127.0.0.1:$APP_PORT"

  # Every command sleeps a second first: the watcher reads a command line
  # when it works through the program's start, and a shell that is gone
  # after 2 ms would be shown by its path alone.
  base=$(msg_count)
  hit 'sleep 1; id; uname -a'
  expect_msg w "a request that runs id; uname -a: one break-in alert names the unit, 'a command line' and the command (sh -c, id, uname)" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP started a command line: \| - [^|]*sh -c [^|]*id[^|]*uname[^|]* \| started by: [^|]+ \| time: 20[^|]+ \| A network service that starts a command line is what a break-in through a hole looks like\."
  # What systemd itself starts for a unit as root is learned apart, as
  # "<program> (started by systemd)", and is never "a command line". This
  # unit runs as root and its one start command is python3. (The watcher
  # saves what it knows with every alert: the list on disk is that new.)
  expect w "the watcher learned the web app's own start command apart: python3 (started by systemd)" \
    "$(learned "$APP" | grep -Ec '^/usr/bin/python3[0-9.]* \(started by systemd\)$')" 1
  base=$(msg_count)
  t0=$(now)
  hit 'sleep 1; id; uname -a'
  wait_until $(( t0 + 1 + SIGN_NONE ))
  no_msg w "the same request again: no second alert (a pair is told once)" "$base" "^auto_sec break-in alert: $HOST \| The service $APP " "$(( $(now) - t0 ))"

  base=$(msg_count)
  hit "curl -s -m 5 http://127.0.0.1:$APP_PORT/slow"
  expect_msg w "curl: 'a download tool', with its name and the address it asks" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP started a download tool: \| - [^|]*curl [^|]*http://127\.0\.0\.1:$APP_PORT/slow"

  base=$(msg_count)
  hit 'cp /usr/bin/sleep /tmp/ci-holed-prog && /tmp/ci-holed-prog 1'
  expect_msg w "a program copied to /tmp and run: 'from /tmp', with its path" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP ran a program from /tmp: \| - [^|]*/tmp/ci-holed-prog.* \| Programs do not normally run from there\."

  base=$(msg_count)
  hit 'printf "#!/bin/sh\nsleep 1\n" >/tmp/ci-holed-script.sh; sh /tmp/ci-holed-script.sh'
  expect_msg w "a script in /tmp that is handed to sh: 'from /tmp', and the line names sh and the script" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP ran a program from /tmp: \| - [^|]*sh /tmp/ci-holed-script\.sh"

  # A script that is started by its own name (its first line names sh) is
  # a command line of its own: said once for each script, also when the
  # service has long been known to start sh.
  base=$(msg_count)
  hit "printf '#!/bin/sh\nsleep 1\n' >$TOOLS/direct.sh; chmod +x $TOOLS/direct.sh; $TOOLS/direct.sh"
  expect_msg w "a shell script started by its own name: 'a command line', with the script's path" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP started a command line: \| - [^|]*$TOOLS/direct\.sh"

  # python3 -c: the code sleeps a second, then puts a program (a copy of
  # sleep) into memory and runs it from there (the lab's one-liner).
  base=$(msg_count)
  hit 'python3 -c "import os, time; time.sleep(1); fd = os.memfd_create(\"ci-holed-mem\"); os.write(fd, open(\"/usr/bin/sleep\", \"rb\").read()); os.execv(\"/proc/self/fd/%d\" % fd, [\"ci-holed-mem\", \"2\"])"'
  expect_msg w "python3 -c: 'a command line', and the code itself is hidden" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP started a command line: \| - [^|]*python3[^|]* -c [^|]*\[code hidden: [0-9]+ characters"
  expect_msg w "a program run from memory: 'on no disk', with its name" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP ran a program that is on no disk \(from memory\): \| - [^|]*ci-holed-mem"
  expect w "... and no message holds a piece of that code" "$(count_msgs "$base" 'memfd_create')" 0

  # A password in a command line. bash is a shell this service has not
  # started yet, so its command is shown (a pair is told once). How much
  # of a command a message shows is the watcher's own rule, and it may
  # hide more than the password (the account's name too). So the check
  # asks for the two programs' names, and that nothing of the password is
  # there: not the word, and no piece of it of 3 characters or more.
  base=$(msg_count)
  hit "bash -c 'sleep 1; mysql -u shop -p$SECRET_WORD -e \"select 1\"'"
  if expect_msg w "a command with a password in it: 'a command line' that names bash and mysql" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP started a command line: \| - [^|]*bash -c [^|]*mysql"; then
    # (the lines of that message that show a command begin with "- ")
    shown=$(new_msgs "$base" | grep -F -- "The service $APP started a command line" | grep -F mysql | head -n 1 | sed 's/ | /\n/g' | grep '^- ')
    expect w "... and the command it shows holds no piece of the password (3 characters or more)" "$(shown_pieces "$shown" "$SECRET_WORD")" ""
  else
    fail w "... no shown command to look at for pieces of the password"
  fi
  sleep 3
  expect w "the password is in no message of the sink" "$(grep -c -F -- "$SECRET_WORD" "$SINK/messages")" 0
  found=$(sudo -n grep -r -l -F -- "$SECRET_WORD" /var/lib/auto-sec /var/spool/auto-sec /etc/auto-sec 2>/dev/null | paste -sd' ' -)
  expect w "... in no file under /var/lib/auto-sec, in the queue or in the settings" "$found" ""
  expect w "... and not in the journal of the watcher and of the sender" \
    "$(sudo -n journalctl -u "$WUNIT" -u auto-sec-alert.service --since "@$T_START" --no-pager -o cat 2>/dev/null | grep -c -F -- "$SECRET_WORD")" 0

  # Sign c: 6 inspection commands of 6 kinds in one request (5 of 4 kinds
  # are enough). Until here no minute held more than 4 of 2 kinds.
  base=$(msg_count)
  hit 'sleep 1; id; whoami; groups; uname -a; hostname; uptime'
  expect_msg w "the service looks around: one alert says so" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP is looking around: \| [0-9]+ inspection commands in [0-9]+ seconds? \(id, .* \| A network service does not do this by itself\."
  base=$(msg_count)
  t0=$(now)
  hit 'sleep 1; id; whoami; groups; uname -a; hostname; uptime'
  wait_until $(( t0 + 1 + SIGN_NONE ))
  no_msg w "the same look-around again: no second alert" "$base" "^auto_sec break-in alert: $HOST \| The service $APP " "$(( $(now) - t0 ))"

  # The same web app as a second service. The test only asks this one to
  # start programs without a shell, so the watcher has not seen sh in this
  # unit yet.
  if ! webapp_up "$PLAIN" "$PLAIN_PORT"; then
    fail w "the web app does not start a second time, as $PLAIN: $(sudo -n journalctl -u "$PLAIN" -n 3 --no-pager -o cat 2>&1 | paste -sd'#' -)"
    return
  fi
  expect w "the second web app service listens on 127.0.0.1 only too" "$(systemctl is-active "$PLAIN") $(listens "$PLAIN_PORT")" "active 127.0.0.1:$PLAIN_PORT"
  # A script that is started by its own name is a command line (the kernel
  # starts sh for it). The watcher knows that start by the script's own
  # path from now on, not by sh.
  base=$(msg_count)
  hit2 "$TOOLS/known.sh"
  expect_msg w "the second service starts a shell script by its own name: 'a command line', with the script's path" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $PLAIN started a command line: \| - [^|]*$TOOLS/known\.sh"
  # What somebody who has read auto_sec's code could try: start that known
  # script in a way that fails (its first line now names a program that
  # is not there; the kernel has opened the script by then, and that open
  # is all the watcher sees of a start that fails), and right after it, in
  # the same process, hand another script to sh. This start must not go by
  # the known script's name. sh is new in this unit, so one line of the
  # alert must begin with sh and name the other script. (bash stays alive
  # for a second first: its own line in the alert is read in that time.)
  printf '%s\n' '#!/nonexistent/sh' 'sleep 1' >"$WORK/broken.sh"
  sudo -n install -m 0755 "$WORK/broken.sh" "$TOOLS/known.sh"
  base=$(msg_count)
  hit2 /bin/bash -c "shopt -s execfail; sleep 1; exec $TOOLS/known.sh; exec sh $TOOLS/own.sh"
  expect_msg w "a start of that known script that fails, then sh with another script in the same process: a line of the alert begins with sh and names the other script" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $PLAIN started a command line: \| (- [^|]* \| )*- sh [^|]*$TOOLS/own\.sh"

  # A helper that outlives the request that started it. It runs in the
  # background, in a session of its own, and starts curl only after 70 s.
  # By then every process between the web app and the helper is long gone,
  # so nothing leads from curl back to the web app but the unit both are
  # in. The alert must come all the same: a unit answers the network as a
  # whole. (sh is known in this unit by now, so the helper itself sends
  # nothing.) The 70 s run alongside part n; late_tool does the check.
  LATE_BASE=$(msg_count)
  LATE_AT=$(now)
  hit2 /usr/bin/setsid -f /bin/sh -c "exec >/dev/null 2>&1; sleep $LATE_SLEEP; curl -s http://127.0.0.1:$PLAIN_PORT/slow"
}

# Part w's last check: what the helper in the background did, 70 s after
# its request. run_part calls it after part n, whose waits cover the 70 s,
# or right after part w when part n is not run.
late_tool() {
  wait_until $(( LATE_AT + LATE_SLEEP ))
  expect_msg w "a helper in the background starts curl $LATE_SLEEP s after its request: 'a download tool' all the same, with curl's name and the address" "$LATE_BASE" \
    "^auto_sec break-in alert: $HOST \| The service $PLAIN started a download tool: \| (- [^|]* \| )*- [^|]*curl [^|]*http://127\.0\.0\.1:$PLAIN_PORT/slow"
  LATE_AT=""
}

case_n() {
  local base t0 i rc=0 got st
  echo "== n: something new"
  # This part needs the watcher's test mode. `arm` works only with it, and
  # without it nothing "new" is said in the first 10 minutes after a boot
  # (a GitHub runner boots a moment before its job). A line that is
  # missing in the settings must fail here, in plain words, and not as a
  # riddle further down.
  st=$(breakin status 2>/dev/null || true)
  if printf '%s\n' "$st" | grep -q '^TEST MODE'; then
    pass n "auto-sec-breakin status says TEST MODE (test_mode = true is in the watcher's settings)"
  else
    fail n "auto-sec-breakin status does not say TEST MODE: without test_mode = true in $BCONF this part cannot work (status says: $(printf '%s\n' "$st" | head -n 2 | paste -sd'#' -))"
  fi

  # During the learning time a new program is learned in silence. The
  # watcher writes what it learned every 30 s.
  base=$(msg_count)
  t0=$(now)
  sudo -n systemctl start "$JOB" || fail n "$JOB does not start"
  i=0
  while [ "$i" -lt $(( STATUS_EVERY + 10 )) ] && ! learned "$JOB" | grep -Fxq /usr/bin/id; do sleep 1; i=$((i + 1)); done
  if learned "$JOB" | grep -Fxq /usr/bin/id; then pass n "a job runs id during the learning time: learned (auto-sec-breakin learned) [after $i s]"
  else fail n "the job's id is not in what the watcher learned after $i s: $(learned "$JOB" | paste -sd' ' -)"; fi
  wait_until $(( t0 + NEW_QUIET + 8 ))
  no_msg n "... and no message about it" "$base" "$JOB" "$(( $(now) - t0 ))"

  base=$(msg_count)
  breakin arm >"$LOGS/arm.out" 2>&1 || rc=$?
  expect n "auto-sec-breakin arm (test mode): rc" "$rc" 0
  if [ "$rc" != 0 ]; then
    info n "arm said: $(head -n 2 "$LOGS/arm.out" | paste -sd' ' -). The rest of this part needs the end of the learning time."
    return
  fi
  expect_msg n "the message 'the learning time is over'" "$base" \
    "^auto_sec: $HOST \| Break-in alerts: the learning time is over \(ended early by a test\)\. \| auto_sec now knows [0-9]+ programs of [0-9]+ services\. From now on a message comes when a service starts a program it never started before\."

  # The job gets one more program, and a unit that has never run is
  # started for the first time. Each gives one message of its own, 20 s
  # after its last new program.
  printf '%s\n' '#!/bin/sh' '# auto_sec live test: a job that now starts two programs' 'id >/dev/null' 'uname -a >/dev/null' 'exit 0' | root_file "$TOOLS/job.sh"
  base=$(msg_count)
  t0=$(now)
  sudo -n systemctl start "$JOB" || fail n "$JOB does not start"
  sudo -n systemctl start "$DIRECT" || fail n "$DIRECT does not start"
  expect_msg n "the job now also runs uname: one 'never started before' message, with uname alone" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $JOB started a program it never started before: \| - [^|]*uname[^|]* \| started by: .* \| auto_sec learned for less than a day what this service starts\. This is new\."
  info n "that message came $(( $(now) - t0 )) s after the job ran (the watcher waits $NEW_QUIET s for more new programs)"
  # What systemd itself starts for a unit is "something new" like every
  # other program of that unit. So the first start of a unit after the
  # learning time is said: its one program, started by systemd. (systemd's
  # own helper of systemd 255, systemd-executor, is never listed.)
  expect_msg n "a unit is started for the first time after the learning time: one message with the one program systemd starts for it" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $DIRECT started a program it never started before: \| - [^|]*hostname[^|]* \| started by: [^|]*systemd"
  i=0
  while [ "$i" -lt $(( STATUS_EVERY + 10 )) ] && [ "$(bget mode)" != armed ]; do sleep 1; i=$((i + 1)); done
  expect n "status: the learning time is over (armed)" "$(bget mode)" armed

  # Three things that must send nothing, at the same time, and one wait
  # for all three: the job again; a job on the ignore list that runs a
  # program from /tmp (a dangerous sign, 2 s, for any other unit) and a new
  # program; the new unit a second time.
  base=$(settle)
  t0=$(now)
  sudo -n systemctl start "$JOB" || fail n "$JOB does not start"
  sudo -n systemctl start "$IGN" || fail n "$IGN does not start"
  sudo -n systemctl start "$DIRECT" || fail n "$DIRECT does not start"
  wait_until $(( t0 + NEW_QUIET + 10 ))
  # After its message a unit's next "something new" waits 10 minutes, so
  # silence alone proves little: the watcher keeps what waits for a
  # message in known.json, and that list must hold neither unit.
  got=$(known_waiting "$JOB")
  expect n "the job again: nothing waits for a message (known.json)" "$got" 0
  no_msg n "... and no message" "$base" "$JOB" "$(( $(now) - t0 ))"
  no_msg n "a unit on the ignore list runs a program from /tmp and a new one: no message" "$base" "$IGN|ci-breakin-ignored" "$(( $(now) - t0 ))"
  expect n "... and the watcher learned nothing about it" "$(learned "$IGN" | wc -l | tr -d ' ')" 0
  expect n "the new unit is started a second time: nothing waits for a message" "$(known_waiting "$DIRECT")" 0
  no_msg n "... and no second message" "$base" "$DIRECT" "$(( $(now) - t0 ))"
}

case_c() {
  local base base2 t0 t1 lim=90 fp i made="" unit=/etc/systemd/system/ci-breakin-planted.service
  local place="^auto_sec break-in alert: $HOST \| Something changed in a place intruders use to come back: \| "
  echo "== c: the places intruders use to come back"
  loud_wait c
  base=$(settle)
  ssh-keygen -q -t ed25519 -N '' -C "ci-$NAME-planted" -f "$KEYS/planted" || fail c "ssh-keygen"
  fp=$(ssh-keygen -lf "$KEYS/planted.pub" | awk '{print $2}')
  printf '%s\n' '# auto_sec live test: this file gives nobody a right' >"$WORK/sudoers.planted"
  # One batch, made in a second: the places are looked at once a minute,
  # and one look gives one message.
  t0=$(now)
  printf '%s\n' "$(cat "$KEYS/planted.pub")" | sudo -n tee -a /root/.ssh/authorized_keys >/dev/null
  printf '%s\n' '# auto_sec live test: no job in here' | root_file /etc/cron.d/ci-breakin-planted
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: a unit that does nothing' '[Service]' 'Type=oneshot' 'ExecStart=/bin/true' \
    '[Install]' 'WantedBy=multi-user.target' | root_file "$unit"
  sudo -n ln -s "$unit" /etc/systemd/system/multi-user.target.wants/ci-breakin-planted.service
  sudo -n useradd -M -s /bin/sh ci-planted || fail c "useradd failed"
  # (one comment line, 0440, root's: it gives nobody a right and cannot break sudo)
  sudo -n install -m 0440 -o root -g root "$WORK/sudoers.planted" /etc/sudoers.d/ci-breakin-planted
  sudo -n visudo -c >/dev/null 2>&1 || fail c "visudo -c does not pass with the test's file in /etc/sudoers.d"
  if sudo -n test -e /etc/ld.so.preload; then info c "/etc/ld.so.preload is there already on this runner: not touched"
  else sudo -n touch /etc/ld.so.preload && made=yes; fi

  # Up to 60 s until the next look, a few seconds for the look itself (it
  # reads dpkg's records for new files under /etc), 2 s for the sender.
  # When a look began in the middle of the batch, the rest comes with the
  # next one, 60 s later. After the first line that is missing the others
  # are waited for 5 s only.
  if expect_msg c "a new key in root's authorized_keys is named, with its fingerprint" "$base" \
    "${place}.*A new SSH key can log in as root: ED25519 SHA256:.* \(comment: ci-$NAME-planted\) in /root/\.ssh/authorized_keys" "$fp" "$lim"; then lim=70; else lim=5; fi
  expect_msg c "... a file in /etc/cron.d" "$base" "${place}.*A new scheduled job: /etc/cron\.d/ci-breakin-planted " "" "$lim" || lim=5
  expect_msg c "... a new unit file" "$base" "${place}.*A new service: /etc/systemd/system/ci-breakin-planted\.service " "" "$lim" || lim=5
  expect_msg c "... its boot link" "$base" "${place}.*A service was set to start at boot: ci-breakin-planted\.service " "" "$lim" || lim=5
  expect_msg c "... a new account" "$base" "${place}.*A new account: ci-planted \(user id [0-9]+, shell /bin/sh\) " "" "$lim" || lim=5
  expect_msg c "... a file in /etc/sudoers.d" "$base" "${place}.*A new sudo rule: /etc/sudoers\.d/ci-breakin-planted " "" "$lim" || lim=5
  if [ -n "$made" ]; then
    expect_msg c "... an empty /etc/ld.so.preload" "$base" "${place}.*A file that every program loads was changed: /etc/ld\.so\.preload " "" "$lim" || lim=5
  fi
  expect_msg c "the message says when it was seen and what to do" "$base" \
    "${place}.* \| seen: 20[0-9-]+ [0-9:]+ UTC \(.* server time\) \(changed within the last minute\) \| If this was not you, look at the server now\." "" "$lim" || lim=5
  if [ "$lim" = 5 ]; then info c "$(( $(now) - t0 )) s after the changes the watcher sees it like this: $(places_view)"; fi

  # Take them away again. A removed file, key or account sends nothing: the
  # rest of this part (two looks at least) shows that.
  base2=$(settle)
  t1=$(now)
  sudo -n rm -f /etc/cron.d/ci-breakin-planted /etc/sudoers.d/ci-breakin-planted \
    /etc/systemd/system/multi-user.target.wants/ci-breakin-planted.service "$unit"
  if [ -n "$made" ] && ! sudo -n test -s /etc/ld.so.preload; then sudo -n rm -f /etc/ld.so.preload; fi
  sudo -n userdel ci-planted || true
  sudo -n sed -i "/ ci-$NAME-planted\$/d" /root/.ssh/authorized_keys
  sudo -n systemctl daemon-reload

  # A login with the quiet key that stays open: it reads from a pipe, and
  # ends when this script closes the pipe.
  base=$(msg_count)
  rm -f "$WORK/quiet.fifo"
  mkfifo "$WORK/quiet.fifo" || die "mkfifo"
  ssh "${SSHO[@]}" -i "$KEYS/admin" root@127.0.0.1 'cat >/dev/null' <"$WORK/quiet.fifo" >/dev/null 2>&1 &
  QUIET_SSH=$!
  exec 9>"$WORK/quiet.fifo"
  i=0
  while [ "$(quiet_alive)" = 0 ] && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
  expect c "a login with the quiet key is open, and the sender noted it as quiet for the watcher" "$(quiet_alive)" 1
  t0=$(now)
  printf '%s\n' '# auto_sec live test: no job in here' | root_file /etc/cron.d/ci-breakin-quiet
  i=0
  while [ "$i" -lt $(( PLACES_EVERY + 20 )) ] && ! rjson "$BSTATE/places.json" untold lines | grep -Fq /etc/cron.d/ci-breakin-quiet; do
    sleep 1
    i=$((i + 1))
  done
  if rjson "$BSTATE/places.json" untold lines | grep -Fq /etc/cron.d/ci-breakin-quiet; then
    pass c "a change made while that login is open is kept for later by the next look [after $i s]"
  else fail c "the change is not kept for later after $i s: $(places_view)"; fi
  exec 9>&-
  i=0
  while kill -0 "$QUIET_SSH" 2>/dev/null && [ "$i" -lt 10 ]; do sleep 1; i=$((i + 1)); done
  kill "$QUIET_SSH" 2>/dev/null
  wait "$QUIET_SSH" 2>/dev/null
  QUIET_SSH=""
  QUIET_SEEN=$(now)
  i=0
  while [ "$i" -lt $(( STATUS_EVERY + 10 )) ] && ! bget quiet_changes | grep -Fq 'A new scheduled job: /etc/cron.d/ci-breakin-quiet'; do
    sleep 1
    i=$((i + 1))
  done
  if bget quiet_changes | grep -Fq 'A new scheduled job: /etc/cron.d/ci-breakin-quiet'; then
    pass c "status shows it under quiet_changes [after $i s]"
  else fail c "status does not show it under quiet_changes: $(bget quiet_changes | cut -c1-300)"; fi
  # The note comes at the first look after the login was last seen 90 s
  # ago: 90 to 150 s after the logout, plus the sender's 2 s.
  expect_msg c "after that login has ended, one note tells about the change" "$base" \
    "^auto_sec: $HOST \| Watched places changed while auto_sec itself was at work .*- A new scheduled job: /etc/cron\.d/ci-breakin-quiet " "" \
    $(( QUIET_SEEN + QUIET_GRACE + PLACES_EVERY + 20 - $(now) )) \
    || info c "$(( $(now) - QUIET_SEEN )) s after the logout the watcher sees it like this: $(places_view)"
  sleep 3
  expect c "... exactly one note" "$(count_msgs "$base" "^auto_sec: $HOST \| Watched places changed while auto_sec itself was at work .*ci-breakin-quiet")" 1
  expect c "... and the watcher keeps nothing more for later (it cannot come twice)" "$(rjson "$BSTATE/places.json" untold count)" 0
  no_msg c "no break-in alert ever named that change" "$base" "^auto_sec break-in alert: .*ci-breakin-quiet" "$(( $(now) - t0 ))"
  no_msg c "taking the planted key, files and account away again is in no message" "$base2" \
    'ci-breakin-planted|ci-planted|ld\.so\.preload|authorized_keys' "$(( $(now) - t1 ))"
  sudo -n rm -f /etc/cron.d/ci-breakin-quiet
}

case_r() {
  local base first t0
  local looks="^auto_sec alert: $HOST \| The SSH login of root from 127\.0\.0\.1 is looking around: \| [0-9]+ inspection commands in [0-9]+ seconds? "
  echo "== r: a login looks around"
  mark_out                       # alert 3 is quiet while the mark of an auto_sec run counts
  base=$(settle)
  first=$base
  ssh_run "$KEYS/other" "$LOOK" || fail r "the login with the key that is not quiet failed"
  expect_msg r "a login with a key that is not quiet runs ten inspection commands: the login alert" "$base" \
    'root logged in over SSH with a key \(ED25519 SHA256:' "$FP_OTHER"
  # The list must begin with the login's own commands. If the greeting of
  # the login (PAM runs uname, find, who at every SSH login) were counted,
  # it would begin with those: this line is the proof, on a real login,
  # that the greeting is left out.
  expect_msg r "... and a message 'is looking around' that lists the login's own first commands, not its greeting's" "$base" \
    "${looks}\(id, whoami, groups, uname, hostname, \.\.\.\) \| time: 20[^|]+ \| Someone who just got in often does this first\. If this login was you, all is well\."
  base=$(settle)
  expect r "... exactly one for that login" "$(count_msgs "$first" "$looks")" 1

  # The greeting's commands are left out by the program that runs them,
  # run-parts. A copy of sh with that name must not hide a login.
  ssh_run "$KEYS/other" "cp /bin/sh /tmp/run-parts && /tmp/run-parts -c '$LOOK'" || fail r "the second login failed"
  expect_msg r "the same commands through a copy of sh named /tmp/run-parts: the message comes all the same" "$base" "$looks"

  # The sender's note about a login is waited for up to 10 s; a message
  # would follow at once. 20 s without one is silence.
  base=$(settle)
  t0=$(now)
  ssh_run "$KEYS/admin" "$LOOK" || fail r "the login with the quiet key failed"
  QUIET_SEEN=$(now)
  wait_until $(( t0 + 20 ))
  no_msg r "the same ten commands in a login with the quiet key: no login alert" "$base" 'logged in over SSH' "$(( $(now) - t0 ))"
  no_msg r "... and no 'is looking around'" "$base" 'is looking around' "$(( $(now) - t0 ))"

  # The daily message (asked for now; it also starts a new day of counts).
  base=$(msg_count)
  sudo -n systemctl start auto-sec-alive.service
  expect_msg r "the daily message has the watcher's own line, and counts break-in alerts and logins that looked around" "$base" \
    "^auto_sec alive: $HOST \| .* \| - break-in watch: (learning until|on since) [^|]+ \| - break-in alerts: [0-9]+; logins that looked around: [1-9]"
}

case_s() {
  local base rc=0 pid0 pid1 i t0
  echo "== s: the watcher's own health"
  webapp_up "$APP" "$APP_PORT" || fail s "the web app does not start as $APP"
  base=$(settle)
  mark_out                       # a stop message is quiet while the mark of an auto_sec run counts
  pid0=$(systemctl show -p MainPID --value "$WUNIT")
  t0=$(now)
  sudo -n systemctl kill -s KILL "$WUNIT"
  expect_msg s "the watcher is killed: the stop message names its unit" "$base" \
    "auto_sec: the watcher on $HOST was stopped\. \| Unit: auto-sec-breakin-watch\.service"
  # RestartSec=5. The new watcher writes its status file at its start,
  # after it has opened the kernel's two sources: from then on it sees.
  i=0
  while [ "$i" -lt 30 ] && [ "$(file_time "$BSTATE/status.json")" -le "$t0" ]; do sleep 1; i=$((i + 1)); done
  pid1=$(systemctl show -p MainPID --value "$WUNIT")
  expect s "... and it is running again by itself [after $i s]" "$(systemctl is-active "$WUNIT")" active
  if [ "$pid1" != "$pid0" ] && [ "${pid1:-0}" != 0 ] && [ "$(file_time "$BSTATE/status.json")" -gt "$t0" ]; then
    pass s "... as a new process that wrote its status"
  else fail s "... no new process, or no new status file (process $pid0 before, $pid1 now)"; fi
  expect s "status: on" "$(bget verdict)" on
  base=$(msg_count)
  t0=$(now)
  [ -z "$DID_W" ] || hit 'sleep 1; id; uname -a'
  hit 'cp /usr/bin/sleep /dev/shm/ci-holed-shm && /dev/shm/ci-holed-shm 1'
  expect_msg s "the new watcher sees the web app: a program run from /dev/shm" "$base" \
    "^auto_sec break-in alert: $HOST \| The service $APP ran a program from /dev/shm: \| - [^|]*/dev/shm/ci-holed-shm"
  if [ -n "$DID_W" ]; then
    wait_until $(( t0 + 1 + SIGN_NONE ))
    no_msg s "... and it still knows what it told before it was killed: the command line of part w is not told again" "$base" \
      "The service $APP started a command line" "$(( $(now) - t0 ))"
  fi

  # Stopped on purpose: it stays down. The stop message for this unit was
  # sent a moment ago (one in 10 minutes); the checker is what says it now.
  base=$(settle)
  sudo -n systemctl stop "$WUNIT"
  breakin status >"$LOGS/breakin-status-dead.out" 2>&1 || rc=$?
  expect s "stopped with systemctl: auto-sec-breakin status: exit code" "$rc" 3
  if head -n 1 "$LOGS/breakin-status-dead.out" | grep -Eq '^break-in alerts: DEAD since 20[0-9-]+ [0-9:]+ UTC \(the break-in watcher is not running \(auto-sec-breakin-watch\.service: inactive\)\)'; then
    pass s "... break-in alerts: DEAD since <time> (the break-in watcher is not running)"
  else fail s "... status says: $(head -n 1 "$LOGS/breakin-status-dead.out")"; fi
  expect s "login alerts are not dead: auto-sec-detect status says on, and dead for the break-in watcher" \
    "$(jget verdict) $(jget breakin_verdict)" "on dead"
  mark_out
  sudo -n systemctl start auto-sec-check.service || true
  expect_msg s "the checker's message names the unit" "$base" \
    "auto_sec detection problem: $HOST \| .*- the break-in watcher is not running \(auto-sec-breakin-watch\.service: inactive\).*repeats every hour"
  rc=0
  dplay s-fix -e detection_test_alert=false || rc=$?
  expect s "the next run: rc" "$rc" 0
  log_has s s-fix "$N_DEAD" "its plan says that the break-in watcher is DEAD"
  log_has s s-fix "$P_UNIT_AGAIN" "... and that it starts the watcher again"
  expect s "the watcher is active again" "$(systemctl is-active "$WUNIT")" active
  expect s "status: on again, for the watcher and in auto-sec-detect" "$(bget verdict) $(jget breakin_verdict)" "on on"
  base=$(settle)
  mark_out
  sudo -n systemctl start auto-sec-check.service || true
  expect_msg s "the checker says that it works again" "$base" "auto_sec detection is working again on $HOST"
}

case_x() {
  local rc=0 base q left
  echo "== x: taking it out"
  # detection_breakin: false alone removes nothing.
  q=$(bget quiet_changes)
  dplay x-plan -e detection_breakin=false -e autosec_plan_only=true || rc=$?
  expect x "plan with detection_breakin: false: rc" "$rc" 0
  log_has x x-plan "$N_FALSE_STAYS" "the plan says that the watcher stays and how to take it out (N08-10)"
  log_has x x-plan "$N_NO_CHANGE" "... and plans no change"
  if [ -n "$q" ] && [ "$q" != "[]" ]; then
    log_has x x-plan "$N_QUIET_CHANGES" "... its notes list the places that changed during quiet logins (N08-11)"
    if printf '%s\n' "$q" | grep -Fq /etc/cron.d/ci-breakin-quiet; then
      log_has x x-plan "A new scheduled job: /etc/cron.d/ci-breakin-quiet" "... with the change of part c"
    fi
  else info x "status has no quiet_changes: N08-11 is not looked for"; fi
  expect x "... the watcher is still active" "$(systemctl is-active "$WUNIT")" active

  base=$(settle)
  rc=0
  dplay x-breakin -e detection_breakin=false -e detection_breakin_remove=true || rc=$?
  expect x "the run with -e detection_breakin_remove=true: rc" "$rc" 0
  log_has2 x x-breakin "$P_BYE_A" "$P_BYE_B" "its plan lists the one last message"
  log_has x x-breakin "$P_RM_STOP" "... the unit that is stopped"
  log_has x x-breakin "$P_RM_LINK" "... its boot link"
  log_has x x-breakin "$P_RM_PROGRAM" "... the program"
  log_has x x-breakin "$P_RM_SETTINGS" "... its settings"
  log_has x x-breakin "$P_RM_UNITFILE" "... its unit file"
  log_has2 x x-breakin "$P_RM" "$BSTATE" "... the watcher's own folder"
  log_has2 x x-breakin "$P_RM" "$MARKERS" "... the sender's notes about logins"
  log_has x x-breakin "$P_SENDER_CONF" "... and the sender's settings, written again"
  log_lacks x x-breakin "$P_PAM_A" "no PAM change is planned: no line is added"
  log_lacks x x-breakin "$P_PAM_C" "... and none is taken out"
  expect_msg x "the goodbye message: break-in alerts are being taken out, login alerts stay" "$base" \
    "^auto_sec: break-in alerts are being taken out of $HOST by an auto_sec run \(-e detection_breakin_remove=true\), at 20.* \| Login alerts stay\."
  expect x "the watcher's unit is not active" "$(systemctl is-active "$WUNIT" 2>/dev/null)" inactive
  left=$(sudo -n sh -c "ls -d $BBIN $BCONF $WUNIT_FILE $WLINK $BSTATE $MARKERS 2>/dev/null" | paste -sd' ' -)
  expect x "the unit file, its link, the program, the settings, the watcher's folder and the notes about logins are gone" "$left" ""
  expect x "the sender's settings say breakin = false" "$(sudo -n grep -c '^breakin = false$' /etc/auto-sec/detect.conf)" 1
  expect x "the five units of the login alerts are active" "$(units_active "$UNITS07")" 5
  expect x "auto-sec-detect status: on, and off for the break-in watcher" "$(jget verdict) $(jget breakin_verdict)" "on off"
  no_msg x "the watcher that the run stopped sent no 'was stopped' message" "$base" 'the watcher on .* was stopped' "$(( $(now) - QUIET_SEEN ))"
  base=$(settle)
  ssh_run "$KEYS/other" true || fail x "the login with the key that is not quiet failed"
  expect_msg x "login alerts still work" "$base" 'root logged in over SSH with a key \(ED25519 SHA256:' "$FP_OTHER"
  expect x "... and the sender writes no note about logins any more" "$(sudo -n test -e "$MARKERS" && echo there || echo absent)" absent
  expect x "no failed unit of auto_sec is left" "$(systemctl list-units --state=failed --no-legend --plain 'auto-sec-*' | wc -l | tr -d ' ')" 0

  base=$(settle)
  rc=0
  dplay x-remove -e detection_enabled=false -e detection_breakin=false -e detection_remove=true || rc=$?
  expect x "the run with -e detection_remove=true: rc" "$rc" 0
  expect_msg x "one last message says that login alerts were taken out" "$base" \
    "auto_sec: login alerts are being taken out of $HOST by an auto_sec run"
  expect x "no unit is active" "$(units_active "$UNITS")" 0
  left=$(sudo -n sh -c "ls -d $BIN /usr/local/sbin/auto-sec-login-hook $BBIN /etc/auto-sec /var/spool/auto-sec /var/lib/auto-sec/detect $BSTATE \
    /etc/systemd/system/auto-sec-alert.* /etc/systemd/system/auto-sec-login-watch.service /etc/systemd/system/auto-sec-alive.* \
    /etc/systemd/system/auto-sec-check.* /etc/systemd/system/auto-sec-notify@.service $WUNIT_FILE /etc/systemd/system/*.wants/auto-sec-a* \
    /etc/systemd/system/*.wants/auto-sec-login-watch.service /etc/systemd/system/*.wants/auto-sec-check.timer $WLINK $PROFILE 2>/dev/null" | paste -sd' ' -)
  expect x "nothing of auto_sec's detection is left" "$left" ""
  expect x "no failed unit of auto_sec is left" "$(systemctl list-units --state=failed --no-legend --plain 'auto-sec-*' | wc -l | tr -d ' ')" 0

  # What the removal relies on, asked of this machine's systemd itself. The
  # checker and the daily message are oneshot jobs. One that is at work in
  # the second the removal stops it ends with a signal and counts as
  # failed, so the removal names every unit it stopped in one reset-failed.
  # That only helps when systemctl goes on past a name systemd no longer
  # knows. (Found by the first run of this suite on the tag v0.8.0: there
  # the checker was at work in that second, and stayed in the list.)
  sudo -n systemd-run --quiet --no-block --unit=ci-breakin-rf.service -p Type=oneshot /bin/sleep 60 || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(systemctl is-active ci-breakin-rf.service 2>/dev/null)" = activating ] && break
    sleep 0.5
  done
  sudo -n systemctl stop ci-breakin-rf.service || true
  expect x "systemd: a oneshot job that is stopped while it works counts as failed" "$(systemctl is-failed ci-breakin-rf.service 2>/dev/null)" failed
  sudo -n systemctl reset-failed ci-breakin-rf-not-there.service ci-breakin-rf.service 2>/dev/null || true
  expect x "systemd: reset-failed goes on past a name it does not know, and the failed job is forgotten" \
    "$(systemctl list-units --state=failed --no-legend --plain 'ci-breakin-rf*' | wc -l | tr -d ' ')" 0
  sudo -n systemctl stop ci-breakin-rf.service 2>/dev/null || true
}

# NOT A CHECK. One INFO line of numbers for the README: what the watcher
# costs when a service starts many short programs. It can never fail the
# job: a busy runner may lose some program starts, and that is a number to
# see, not a failure. The job's two programs are known since part a, so no
# message comes of it. The watcher writes its counts every 30 s; so this
# starts right after such a write and reads the counts again from the
# first write that is 5 s younger than the end of the job. About a minute.
measure() {
  local t0 t1 w0 i c c0 c1 e0 e1 s0 s1 g0 g1 o0 o1 mem peak
  if [ "$(systemctl is-active "$WUNIT" 2>/dev/null)" != active ]; then
    info cost "MEASURED, NOT A CHECK: nothing, the watcher is not running"
    return 0
  fi
  t0=$(now)
  w0=$(file_time "$BSTATE/status.json")
  i=0
  while [ "$i" -lt $(( STATUS_EVERY + 5 )) ] && [ "$(file_time "$BSTATE/status.json")" = "$w0" ]; do sleep 1; i=$((i + 1)); done
  e0=$(rjson "$BSTATE/status.json" execs)
  s0=$(rjson "$BSTATE/status.json" counts service)
  g0=$(rjson "$BSTATE/status.json" counts ignored)
  o0=$(rjson "$BSTATE/status.json" overflow)
  c0=$(systemctl show -p CPUUsageNSec --value "$WUNIT" 2>/dev/null)
  echo "$LOAD_COUNT" | root_file "$TOOLS/load.count" || true
  sudo -n systemctl start "$LOAD" >/dev/null 2>&1 || true
  t1=$(now)
  # The watcher's processor time, read once a second until it grows by
  # less than 5 ms in a second: then it has worked through the programs.
  c1=$(systemctl show -p CPUUsageNSec --value "$WUNIT" 2>/dev/null)
  i=0
  while [ "$i" -lt 30 ]; do
    sleep 1
    i=$((i + 1))
    c=$(systemctl show -p CPUUsageNSec --value "$WUNIT" 2>/dev/null)
    [[ $c =~ ^[0-9]+$ && $c1 =~ ^[0-9]+$ ]] || break
    if [ $(( c - c1 )) -lt 5000000 ]; then c1=$c; break; fi
    c1=$c
  done
  i=0
  while [ "$i" -lt $(( STATUS_EVERY + 10 )) ] && [ "$(file_time "$BSTATE/status.json")" -lt $(( t1 + 5 )) ]; do sleep 1; i=$((i + 1)); done
  e1=$(rjson "$BSTATE/status.json" execs)
  s1=$(rjson "$BSTATE/status.json" counts service)
  g1=$(rjson "$BSTATE/status.json" counts ignored)
  o1=$(rjson "$BSTATE/status.json" overflow)
  mem=$(systemctl show -p MemoryCurrent --value "$WUNIT" 2>/dev/null)
  peak=$(systemctl show -p MemoryPeak --value "$WUNIT" 2>/dev/null)
  # (systemd before 256 has no MemoryPeak: the kernel's own file, where it is there)
  [[ $peak =~ ^[0-9]+$ ]] || peak=$(sudo -n cat "/sys/fs/cgroup/system.slice/$WUNIT/memory.peak" 2>/dev/null) || true
  info cost "$(python3 -c 'import sys
n, took = int(sys.argv[1]), sys.argv[2]
v = []
for word in sys.argv[3:]:
    v.append(int(word) if word.isdigit() and int(word) < 2 ** 62 else None)   # (systemd prints a huge number for "not known")
e0, e1, s0, s1, g0, g1, c0, c1, o0, o1, mem, peak = v
def diff(a, b):
    return "?" if a is None or b is None else str(b - a)
def mb(x):
    return "?" if x is None else "%.1f MB" % (x / 1048576.0)
own = "?" if None in (s0, s1, g0, g1) else str((s1 - s0) - (g1 - g0))
cpu = "?" if c0 is None or c1 is None or c1 < c0 else "%.0f ms, that is %.3f ms for each started program" % ((c1 - c0) / 1e6, (c1 - c0) / 1e6 / n)
print("MEASURED, NOT A CHECK: a service started %d short programs (/bin/true, 4 at a time). The watcher counted %s more "
      "program starts on the whole machine, %s of them in services that are not left out (this job: the %d and its own "
      "shell). Processor time of the watcher for it: %s. Its memory now: %s; the most it ever held: %s. Overflow "
      "(kernel messages lost): %s before, %s after. This took %s s."
      % (n, diff(e0, e1), own, n, cpu, mb(mem), mb(peak), "?" if o0 is None else o0, "?" if o1 is None else o1, took))' \
    "$LOAD_COUNT" "$(( $(now) - t0 ))" "${e0:-x}" "${e1:-x}" "${s0:-x}" "${s1:-x}" "${g0:-x}" "${g1:-x}" "${c0:-x}" "${c1:-x}" \
    "${o0:-x}" "${o1:-x}" "${mem:-x}" "${peak:-x}" 2>/dev/null || echo "MEASURED, NOT A CHECK: the numbers could not be put together")"
}

run_part() { # letter: one part; when one of its checks failed, the server's state is kept in the logs
  local before=$FAILS t0
  t0=$(now)
  case $1 in
    u) case_u ;;
    a) case_a ;;
    w) case_w ;;
    n) case_n ;;
    c) case_c ;;
    r) case_r ;;
    s) case_s ;;
    x) case_x ;;
  esac
  if [ -n "$LATE_AT" ] && { [ "$1" = n ] || ! want n; }; then late_tool; fi
  info "$1" "this part took $(( $(now) - t0 )) s"
  [ "$FAILS" -eq "$before" ] || collect "after-$1"
}

setup
for p in u a w n c r s x; do
  want "$p" || continue
  if [ "$p" = x ]; then measure; collect before-x; fi
  run_part "$p"
  if [ "$p" = a ] && [ "$(systemctl is-active "$WUNIT" 2>/dev/null)" != active ]; then
    fail a "the watcher is not running after the install: the parts after this one need it and were not run"
    break
  fi
done
if want a && ! want x; then measure; fi         # (with part x it ran before the removals)
if want a; then
  # Test mode has no "first 10 minutes after a boot" (a runner boots a
  # moment before its job): nothing "new" may have been held back for a
  # note about that boot.
  expect end "no note about a boot came (test mode has no quiet time after a boot)" \
    "$(count_msgs 0 'The server started again \(a boot at |The list of the boot at ')" 0
fi
collect end
info end "messages in the sink: $(msg_count); break-in alerts about units that are not the test's: $(new_msgs 0 | grep -E '^auto_sec break-in alert: .* The service ' | grep -Evc "The service ($APP|$PLAIN|$JOB|$IGN|$DIRECT|$LOAD) " || true)"
finish
