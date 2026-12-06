#!/usr/bin/env bash
# buttons-live: role 08's buttons on the alerts (0.9) for real, on a GitHub
# runner, as root@127.0.0.1 over SSH with autosec_ci: true. Every message
# goes to a fake Telegram on the runner itself (tests/detection/fake_telegram.py,
# through the CI-only switch autosec_ci_detect_api), and the listener of
# the buttons asks that same fake Telegram for presses. The real Telegram
# is never called. A press is one line that this test adds to the fake's
# file "updates": what Telegram hands to a listener that asks.
# The path of the test is the path of a real server: login alerts and
# break-in alerts are there first, the buttons come later.
#   u  the way up from 0.8.1: v0.8.1's own install of login alerts and
#      break-in alerts (a second copy of the tag in $RUNNER_TEMP), then the
#      plan of 0.9 with detection_buttons: true: the lines the README
#      shows under "Switching it on" and the three of the way up, and
#      nothing changes; then the plan of 0.9 without the buttons: the
#      sender, the watcher and the settings replaced, three restarts, no
#      file of the buttons
#   a  the real run: the listener's unit and the unit that starts the
#      acting program are active, with the protections of their unit
#      files as systemd itself reports them; the running listener has no
#      capability; it asks the fake Telegram; status says buttons: on;
#      M08-8 passes; no failed unit
#   c  the cage: a probe (cage_probe.py) runs once with exactly the lines
#      of the installed unit of the listener and says what it can do: no
#      local socket (so not systemd's own socket and not D-Bus), an
#      internet socket; the closed places are closed; a file can be made
#      in the two folders and nowhere else; /tmp and /run are its own; the
#      settings can be read and a name can be looked up; /proc shows no
#      process 1. When the probe does not
#      start, each line of the unit is left out once, to name the line
#      that this machine's systemd does not take
#   h  the listener's own health: killed (it comes back by itself, and
#      systemd itself starts the unit that sends the stop message: no line
#      of the listener's unit runs outside the cage), stopped with
#      systemctl (it ends at once, buttons: DEAD, the checker's message,
#      the next run starts it again)
#   n  "Not me": a real SSH login of a test account with a test key, from
#      an address of the runner that is not 127.0.0.1; the alert with its
#      button; a press by an account that may not press; the two taps;
#      auto-sec-act.path starts the acting program; the session is over,
#      the key line is a comment in the key file that sshd -T names, a new
#      login with that key is refused, the address is in fail2ban's list
#      and really blocked; the result message; auto-sec-act list; undo
#      puts the key and the address back, and the watcher sends no "new
#      key" alert for it. Once more for an account whose key file is in
#      another place (AuthorizedKeysFile in a Match block), and with that
#      block in place role 03 runs again and reports no change
#   s  "Stop": the test's own service starts a command line; the alert
#      with "Stop <unit>"; No, then Yes; the service is stopped and still
#      starts at boot. A record for ssh.service, made by hand: refused
#   k  "Lock this key": a new key in a test account's key file, the alert
#      with its button, the press, the line is locked. And two keys that
#      try to hide (behind 3000 comment lines; a NUL byte right behind the
#      key): the SSH server takes a login with each, and the watcher
#      tells each
#   x  off, on, out: detection_buttons: false removes nothing, the
#      listener asks Telegram nothing, an alert has no button, and an
#      order written by hand gets the message "the buttons are switched
#      off"; true again; -e detection_buttons_remove=true takes the
#      buttons out, a locked key stays locked, login alerts and break-in
#      alerts go on; -e detection_remove=true takes out the rest
#
# What this test cannot show: name resolution and TLS to the real Telegram
# (the pretend one is http://127.0.0.1:<port>), and anything on Debian.
#
# What the test itself makes on the runner (three accounts, their keys, a
# unit, a line for the SSH server) is made before the watcher is
# installed. What it makes later (the probe's unit, new keys) the watcher
# tells like any other change, and other services of the runner can send
# alerts of their own. So no check asks for "no message at all": each one
# names what it is about.
# The watcher looks at the watched places once a minute, and it keeps a
# change for a later note while an auto_sec run or a login with the quiet
# key is near. The waits follow that; each wait says why.
#
# GITHUB-HOSTED RUNNERS ONLY (tests/full-live/lib.sh refuses elsewhere): it
# installs fail2ban, makes accounts, gives the loopback device one more
# address (192.0.2.10, a documentation address), has that address blocked,
# and starts a web app with a hole (holed_webapp.py) on the machine it
# runs on. The run's own way in is root@127.0.0.1 with a key of its own:
# no button is ever pressed for that login, and 127.0.0.1 is never blocked.
# The test ends no process and blocks no address itself: it presses
# buttons, and looks at what auto_sec's acting program did.
# Usage: bash tests/detection/live/buttons.sh [--only "u a c h n s k x"]
#   --only LIST   run only these parts, always in the order above. Every
#                 part but u needs part a (the install) in the same run.
# Part u needs the git history with the tag v0.8.1 (CI: fetch-depth: 0).
# Logs: $RUNNER_TEMP/buttons-live/logs (the sink's files are in there).
# Exit 0 = every check passed, 1 = a check failed, 2 = setup problem.
set -u -o pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
NAME=buttons-live
WORK=${RUNNER_TEMP:-/tmp}/buttons-live
ONLY="u a c h n s k x"
while [ $# -gt 0 ]; do
  case $1 in
    --only) [ $# -ge 2 ] || { echo "ERROR: --only needs a list" >&2; exit 2; }; ONLY=$2; shift 2 ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done
for p in $ONLY; do
  case $p in u|a|c|h|n|s|k|x) ;; *) echo "ERROR: unknown part: $p" >&2; exit 2 ;; esac
done
want() { case " $ONLY " in *" $1 "*) return 0 ;; esac; return 1; }
if ! want a; then
  for p in c h n s k x; do
    if want "$p"; then echo "ERROR: part $p needs part a (the install) in the same run" >&2; exit 2; fi
  done
fi
# shellcheck source-path=SCRIPTDIR/../..
# shellcheck source=full-live/lib.sh
. "$ROOT/tests/full-live/lib.sh"
for t in curl git ip ss; do
  command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
done

HOST=watched
SINK=$LOGS/sink                 # inside the logs folder: the sink's messages, presses and answers are kept with the logs
OLD_REF=v0.8.1
OLD=$WORK/v081
FILES=$ROOT/roles/08-detection/files
TOOLS=/usr/local/lib/ci-buttons-live
BIN=/usr/local/sbin/auto-sec-detect
BBIN=/usr/local/sbin/auto-sec-breakin
ABIN=/usr/local/sbin/auto-sec-act
CONF=/etc/auto-sec/detect.conf
BSTATE=/var/lib/auto-sec/breakin
STATE=/var/lib/auto-sec/detect
MARKERS=$STATE/logins             # the sender's notes for the watcher: one small file per login
ORDERS=/var/spool/auto-sec/orders # the listener writes an order here; the acting program takes it
LISTEN=$STATE/listen              # the listener's own state
ACTIONS=$STATE/actions            # the sender's records: what each button would do
ACT=/var/lib/auto-sec/act         # the acting program's own folder
SESSIONS=/run/systemd/sessions    # systemd-logind's files: one per login session
UD=/etc/systemd/system
PROFILE=/usr/share/pam-configs/auto-sec-login-alert
PAM_FILES="/etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session
/etc/pam.d/common-session-noninteractive /var/lib/pam/auth /var/lib/pam/account /var/lib/pam/password
/var/lib/pam/session /var/lib/pam/session-noninteractive /var/lib/pam/seen"
BTN=auto-sec-buttons.service      # the listener
APATH=auto-sec-act.path           # starts the acting program when an order waits
AJOB=auto-sec-act.service         # the acting program: a short job
WUNIT=auto-sec-breakin-watch.service
UNITS08="auto-sec-alert.service auto-sec-login-watch.service auto-sec-alert.path auto-sec-alive.timer auto-sec-check.timer $WUNIT"
# The test's own units. Their names must not begin with auto-sec- or
# autosec-: the watcher leaves those out, and the acting program never
# stops them.
APP=ci-btn-webapp.service       # the web app with a hole: the service that "Stop" stops
APP_RE=${APP//./\\.}
APP_PORT=18091
CAGE=ci-buttons-cage.service    # the probe, with the lines of the listener's unit
LOOKUP=github.com               # a name the probe looks up: only this runner's own name resolver is asked
# The test login must not come from 127.0.0.1: "Not me" blocks no address
# for a login from the server itself. So the loopback device gets one more
# address, from a range that is kept for documentation (192.0.2.0/24), and
# the test accounts log in from that address to that address. The run
# itself goes on over 127.0.0.1.
ADDR=192.0.2.10
ADDR_RE=${ADDR//./\\.}
U_NOTME=ci-notme                # its login is ended by "Not me"; its key is in its home
U_ELSE=ci-elsewhere             # the same, with its key in another place (a Match block of the test)
U_KEYS=ci-keys                  # the account that gets new keys (part k), and that logs in where a plain login alert is wanted
ELSE_DIR=/etc/ssh/ci-buttons-keys
DROPIN=/etc/ssh/sshd_config.d/zz-ci-buttons-live.conf
# Made-up numbers of Telegram accounts, and a made-up chat (a group: there
# nobody may press until an account is named).
OWNER=111111111                 # named in detection_buttons_users
STRANGER=222222222              # not named
CHAT=-100123
export AUTOSEC_CI_DETECT=fake-telegram

# --- the programs' own times -------------------------------------------------------
PLACES_EVERY=60     # auto-sec-breakin: the places are looked at once a minute
QUIET_GRACE=90      # ... a quiet login counts for 90 s after its session was last seen (looked at every 5 s)
FIRST_QUIET=60      # ... FIRST_QUIET_TEST: after the watcher's very first start, place changes wait (test mode)
POLL_OPEN=10        # seconds the fake Telegram keeps a question of the listener open (the real one: up to 50)

# --- texts of the role. Each one names where it comes from. ------------------------
# Ansible prints the plan as a list of quoted strings: a text that must end
# where the line ends holds the closing quote, and a quote inside a line
# has a backslash in front of it.
# README, "Buttons (0.9)", "Switching it on": the plan on a server that has
# login alerts and break-in alerts already (roles/08-detection/tasks/preflight.yml).
P_FOLDERS="write: folders, root only (0700): $ORDERS, $LISTEN, $ACTIONS, $ACT\""
P_ABIN="write: $ABIN: the acting program of the buttons\""
P_CONF="replace: $CONF (0600)"
P_CONF_ON="; break-in alerts: on; buttons: on; may press: the Telegram account $OWNER; never stopped, next to the built-in list: none; never locked, next to the quiet keys: none; \\\"Not me\\\" blocks the address: yes"
P_CONF_OFF="; break-in alerts: on; buttons: off"
P_AJOB="write: $UD/$AJOB: the acting program's unit ($APATH starts it when a pressed button waits; this run does not start it)\""
P_APATH="write: $UD/$APATH\""
P_BTN="write: $UD/$BTN\""
P_RESTART_SENDER="restart: auto-sec-alert.service: the sender (restart)"
P_RESTART_READER="restart: auto-sec-login-watch.service: the journal reader (restart)"
P_START_APATH="start: $APATH: starts the acting program when a pressed button waits (start at boot) (start)"
P_START_BTN="start: $BTN: the listener of the buttons (start at boot) (start)"
P_START_BTN_AGAIN="start: $BTN: the listener of the buttons (start)"
P_LISTENS="network-call: from now on, from the server to api.telegram.org: the listener asks whether a button was pressed (one question at a time; Telegram may keep it open for up to 50 seconds, then the next one is asked; outgoing only, no port is opened), answers each press and changes the buttons under that message; and one message says what a pressed button did\""
P_TEST="network-call: one test message now, from the server to api.telegram.org\""
# The way up from 0.8.1 has five lines more: the two programs of 0.8.1 are
# replaced, and the watcher is started again; since 0.10 the watcher's unit
# file is replaced too (one more right: it reads the kernel's audit
# messages), and systemd reads it (a daemon-reload).
P_SENDER="replace: $BIN\""
P_WATCHER="replace: $BBIN\""
P_RESTART_WATCHER="restart: $WUNIT: the break-in watcher (restart)"
# The removal of the buttons alone (preflight.yml, the lines of _det_plan.btn_rm).
P_RM_BTN="stop: $BTN\""
P_RM_APATH="stop: $APATH\""
P_RM_AJOB="stop: $AJOB (the acting program: an order it is working on is finished first)\""
P_RM_ABIN="remove: $ABIN\""
P_RM_FILES="remove: the buttons' own files in $ORDERS, $LISTEN, $ACTIONS, $ACT, and the sender's list of the last logins ($STATE/logins.json), then the folders that are empty: $ORDERS, $LISTEN, $ACTIONS, $ACT\""
# The PAM lines of 0.7 (preflight.yml): no run of this test has one.
P_PAM_A="one line added with pam-auth-update --enable"
P_PAM_C="taken out with pam-auth-update --remove"
# Notes (preflight.yml, _det_notes).
N_NOBODY="[N08-12]"
N_NO_JAIL="[N08-13]"
N_ONLY_NOTME="[N08-14]"
N_ONE_BOT="[N08-15] one Telegram bot can serve the buttons of one server only"
N_UNDO_STAYS="[N08-16] taking the buttons out does not undo what a button did"
N_FALSE_OFF="[N08-17] detection_buttons is false, but the buttons of an earlier run are on this server"
N_DEAD="[W08-2] buttons: DEAD ("

SINK_PID=""
LOGIN_SSH=""                    # the open login of a test account (part n)
QUIET_SEEN=0                    # when a login with the quiet key was last open, as far as this test knows
UPGRADED=""                     # part u installed 0.8.1 first
APP_UP=""                       # the web app with a hole was started
ADDR_UP=""                      # the loopback device has the test's address
DROPIN_UP=""                    # the SSH server's settings hold the test's Match block
F2B=""                          # fail2ban runs with its jail sshd
ROLE03=""                       # role 03 has taken fail2ban into its care (part n)
HEARS=""                        # the listener answers the fake Telegram
ELSE_OK=""                      # the SSH server takes the key file in the other place
UPD=0                           # the number of the last press that was handed to the fake Telegram
NM_CODE=""                      # the code of the "Not me" button that was pressed last
NM_T=0                          # ... and when
NM_OWN=""                       # ... and the owner and mode of the key file before it
LOCKED_CODE=""                  # the code of the "Lock this key" button of part k
T_START=$(date +%s)

teardown() { # what the test put on the runner's network and into the SSH server's settings goes again
  if [ -n "$ADDR_UP" ]; then
    sudo -n ip addr del "$ADDR/32" dev lo >/dev/null 2>&1
    ADDR_UP=""
  fi
  if [ -n "$DROPIN_UP" ]; then
    sudo -n rm -f "$DROPIN"
    sudo -n systemctl reload ssh.service >/dev/null 2>&1
    DROPIN_UP=""
  fi
  sudo -n rm -f "$UD/multi-user.target.wants/$APP" "$UD/$CAGE" >/dev/null 2>&1
}
# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() {
  exec 8>&-
  [ -z "$LOGIN_SSH" ] || kill "$LOGIN_SSH" 2>/dev/null
  [ -z "$SINK_PID" ] || kill "$SINK_PID" 2>/dev/null
  # the web app with a hole does not stay up after the test
  [ -z "$APP_UP" ] || sudo -n systemctl stop "$APP" >/dev/null 2>&1
  teardown
}
trap cleanup EXIT

# --- helpers: the programs and their files -----------------------------------------
pam_sums() { local f; for f in $PAM_FILES $PROFILE; do sudo -n sha256sum "$f" 2>/dev/null || echo "absent $f"; done; }
detect() { sudo -n /usr/bin/python3 -I "$BIN" "$@"; }
breakin() { sudo -n /usr/bin/python3 -I "$BBIN" "$@"; }
act() { sudo -n "$ABIN" "$@"; }                                  # by its own first line, the way the README says it
f2b() { sudo -n fail2ban-client "$@"; }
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
rjson() { sudo -n cat -- "$1" 2>/dev/null | jpick "${@:2}"; }  # file key...: a value of one of the programs' own files
int_of() { local v=${1%.*}; if [[ $v =~ ^[0-9]+$ ]]; then echo "$v"; else echo 0; fi; }
now() { date +%s; }
wait_until() { local left; left=$(( $1 - $(now) )); if [ "$left" -gt 0 ]; then sleep "$left"; fi; }    # an epoch
file_time() { local t; t=$(sudo -n stat -c %Y -- "$1" 2>/dev/null) || t=0; echo "${t:-0}"; }
there() { if [ -e "$1" ]; then echo there; else echo absent; fi; }
root_file() { sudo -n tee "$1" >/dev/null; }                    # path: what stdin holds, as a file of root (0644)
on_server() { # paths...: those of them that are on the server, in one line
  # shellcheck disable=SC2016  # $ signs are for the root shell
  sudo -n sh -c 'ls -d "$@" 2>/dev/null' sh "$@" | paste -sd' ' -
}
sums() { sudo -n sha256sum "$@" 2>/dev/null | cut -d' ' -f1 | paste -sd' ' -; }       # files of the server: their checksums in one line
units_active() { local u n=0; for u in $1; do [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] && n=$((n + 1)); done; echo "$n"; }
main_pids() { systemctl show -p MainPID --value auto-sec-alert.service auto-sec-login-watch.service "$WUNIT" | grep . | paste -sd' ' -; }
failed_units() { systemctl list-units --state=failed --no-legend --plain 'auto-sec-*' | wc -l | tr -d ' '; }
new_code() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }       # a code as the sender makes one: 16 random bytes
banned() { f2b status sshd 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | grep .; }     # fail2ban's list of the jail sshd, one address per line

# --- helpers: the fake Telegram's files --------------------------------------------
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
under() { # base regex: the buttons under the first new message that matches, one line "<message id> <code> <label>" for each; "<message id> - -" when it has none
  tail -n "+$(( $1 + 1 ))" "$SINK/messages" 2>/dev/null | python3 -c 'import json, re, sys
want = re.compile(sys.argv[1])
for ln in sys.stdin:
    if not ln.strip():
        continue
    m = json.loads(ln)
    if not want.search(str(m.get("text")).replace("\n", " | ")):
        continue
    rows = (m.get("reply_markup") or {}).get("inline_keyboard") or []
    found = [(str(b.get("callback_data")), str(b.get("text"))) for row in rows for b in row]
    for data, label in found:
        print("%s %s %s" % (m.get("n"), data[2:] if re.fullmatch("a:[0-9a-f]{32}", data) else "?", label))
    if not found:
        print("%s - -" % m.get("n"))
    break' "$2"
}
press() { # who message-id data: one press of a button, as Telegram hands it to a listener that asks. Its answer has the id q$UPD.
  UPD=$((UPD + 1))
  printf '{"update_id": %d, "callback_query": {"id": "q%d", "from": {"id": %d, "first_name": "Lab"}, "message": {"message_id": %d, "chat": {"id": %d}}, "data": "%s"}}\n' \
    "$UPD" "$UPD" "$1" "$2" "$CHAT" "$3" >>"$SINK/updates"
}
answered() { # query-id [seconds]: what the listener answered to that press: its text, with "(as an alert) " in front when Telegram is to show it as one. "" when no answer came.
  local i=0 got="" lim=$(( ${2:-20} * 2 ))
  while :; do
    got=$(python3 -c 'import json, sys
for ln in open(sys.argv[1], encoding="utf-8"):
    if ln.strip():
        c = json.loads(ln)
        if c.get("method") == "answerCallbackQuery" and c.get("callback_query_id") == sys.argv[2]:
            print(("(as an alert) " if c.get("show_alert") is True else "") + str(c.get("text")))' "$SINK/calls" "$1" 2>/dev/null | tail -n 1)
    if [ -n "$got" ] || [ "$i" -ge "$lim" ]; then break; fi
    sleep 0.5
    i=$((i + 1))
  done
  printf '%s\n' "$got"
}
keyboard_of() { # message-id: the buttons the listener put under that message last: "label|label"; "none" when it took them away; "" when it changed nothing
  python3 -c 'import json, sys
last = None
for ln in open(sys.argv[1], encoding="utf-8"):
    if ln.strip():
        c = json.loads(ln)
        if c.get("method") == "editMessageReplyMarkup" and str(c.get("message_id")) == sys.argv[2]:
            last = [str(b.get("text")) for row in (c.get("reply_markup") or {}).get("inline_keyboard") or [] for b in row]
if last is not None:
    print("|".join(last) or "none")' "$SINK/calls" "$1" 2>/dev/null
}
asked() { # what the listener asked the fake Telegram last: "<seconds the question may stay open> <the kinds of news it asks for>"
  tail -n 1 "$SINK/polls" 2>/dev/null | python3 -c 'import json, sys
try:
    q = json.loads(sys.stdin.readline())
    print(q.get("timeout"), ",".join(q.get("allowed_updates") or []))
except ValueError:
    pass'
}
poll_count() { if [ -f "$SINK/polls" ]; then wc -l <"$SINK/polls" | tr -d ' '; else echo 0; fi; }       # how many questions the listener has asked so far
tap() { # case what who message-id data answer: one tap, and the listener answers with exactly that text
  local got
  press "$3" "$4" "$5"
  got=$(answered "q$UPD")
  expect "$1" "$2" "$got" "$6"
  [ "$got" = "$6" ]
}
# An order as the listener writes it ("this account pressed button <code>"),
# made by hand: under another name first, then renamed, so that
# auto-sec-act.path never sees half a file.
ORDER_PY='import os, sys, time
folder, code, who = sys.argv[1:4]
ident = "%013d-%s" % (int(time.time() * 1000), os.urandom(6).hex())
pairs = (("code", code), ("by", who), ("name", "Lab"), ("ts", "%d" % time.time()))
blob = b"v=1\0" + b"".join(("%s=%s" % pair).encode("ascii") + b"\0" for pair in pairs) + b"end=1\0"
tmp = os.path.join(folder, ".tmp." + ident)
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as fh:
    fh.write(blob)
os.replace(tmp, os.path.join(folder, "o.%s.ord" % ident))'
hand_order() { sudo -n /usr/bin/python3 -I -c "$ORDER_PY" "$ORDERS" "$1" "$2"; }       # code who
# A record as the sender writes one for a "Stop" button, made by hand, for a
# unit that no real alert would get a button for.
RECORD_PY='import json, os, sys, time
folder, code, unit = sys.argv[1:4]
now = int(time.time())
rec = {"v": 1, "code": code, "kind": "stop_unit", "t": now, "made": now, "expires": now + 86400, "label": "Stop " + unit,
       "about": "the service " + unit, "msg": 0, "row": 0, "user": "", "pid": 0, "ses": "", "rhost": "", "method": "",
       "fp": "", "unit": unit}
tmp = os.path.join(folder, code + ".json.new")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(rec, fh)
os.replace(tmp, os.path.join(folder, code + ".json"))'
hand_record() { sudo -n /usr/bin/python3 -I -c "$RECORD_PY" "$ACTIONS" "$1" "$2"; }    # code unit
two_taps() { # case label message-id code: the two taps of the account that may press. When the listener does not hear, the order is written by hand, so that the acting program is still tested.
  local got
  if [ -n "$HEARS" ]; then
    press "$OWNER" "$3" "a:$4"
    got=$(answered "q$UPD")
    expect "$1" "the first tap by the account that may press: nothing is done yet, the listener asks for a second tap" "$got" "Press Yes within a minute to do it."
    if [ -n "$got" ]; then
      expect "$1" "... and the buttons under the message are now Yes and No" "$(keyboard_of "$3")" "Yes: $2|No"
      tap "$1" "the second tap, Yes: the listener takes the press" "$OWNER" "$3" "y:$4" "Working on it. The result comes as a message." || true
      expect "$1" "... and takes the buttons away from under the message" "$(keyboard_of "$3")" none
      return 0
    fi
    HEARS=""
    info "$1" "the listener does not answer: from here on a press is written as an order by hand"
  else
    fail "$1" "the listener does not hear: the two taps for \"$2\" cannot be made"
  fi
  hand_order "$4" "$OWNER" || fail "$1" "the order could not be written by hand either"
}
act_stamp() { systemctl show -p ExecMainStartTimestampMonotonic --value "$AJOB" 2>/dev/null; }      # when the acting program's unit was started last (0: never)
act_done() { # stamp-before [seconds]: wait until the acting program's unit has run once more and has ended; prints how that run ended
  local i=0 lim=$(( ${2:-40} * 2 )) stamp state
  while [ "$i" -lt "$lim" ]; do
    stamp=$(act_stamp)
    state=$(systemctl show -p ActiveState --value "$AJOB" 2>/dev/null)
    if [ -n "$stamp" ] && [ "$stamp" != 0 ] && [ "$stamp" != "$1" ] && [ "$state" != activating ] && [ "$state" != active ]; then
      systemctl show -p Result -p ExecMainStatus "$AJOB" 2>/dev/null | sort | paste -sd' ' -
      return 0
    fi
    sleep 0.5
    i=$((i + 1))
  done
  echo "it did not run in $(( lim / 2 )) s"
  return 1
}
orders_waiting() { sudo -n ls -A "$ORDERS" 2>/dev/null | wc -l | tr -d ' '; }      # how many files are in the folder of the orders

# --- helpers: the plan of a run ----------------------------------------------------
log_has2() { # case log-name fixed-a fixed-b what: one line of the log holds both
  if grep -F -- "$3" "$LOGS/$2.log" | grep -Fq -- "$4"; then pass "$1" "$5"
  else fail "$1" "$5 (no line with '$3' and '$4' in $2.log)"; fi
}
plan08() { # log-name: role 08's own lines of the plan (its row and the rows under it), without the notes
  awk '/^ *"auto_sec [^ ]+ plan for / { notes = 0 }
       /^ *"Notes \(not part of the plan id\):"/ { notes = 1; on = 0; next }
       !notes && /^ *"  08 detection: / { on = 1; print; next }
       on && /^ *"   / { print; next }
       { on = 0 }' "$LOGS/$1.log"
}
plan_has() { # case log-name fixed-string what: a line of role 08's part of the plan holds it
  if plan08 "$2" | grep -Fq -- "$3"; then pass "$1" "$4"; else fail "$1" "$4 (no '$3' in role 08's lines of the plan in $2.log)"; fi
}
plan_has2() { # case log-name fixed-a fixed-b what: one of those lines holds both
  if plan08 "$2" | grep -F -- "$3" | grep -Fq -- "$4"; then pass "$1" "$5"
  else fail "$1" "$5 (no line with '$3' and '$4' in role 08's lines of the plan in $2.log)"; fi
}
plan_lacks() { # case log-name fixed-string what: none of those lines holds it
  if plan08 "$2" | grep -Fq -- "$3"; then fail "$1" "$4 ('$3' is in role 08's lines of the plan in $2.log)"; else pass "$1" "$4"; fi
}
plan_count() { plan08 "$1" | grep -c -- "$2" || true; }          # log-name text: how many of those lines hold it

# --- helpers: logins ---------------------------------------------------------------
SSHO=(-F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=15)
ssh_run() { ssh "${SSHO[@]}" -i "$1" root@127.0.0.1 "$2" </dev/null >/dev/null 2>&1; }    # key file, command: as root from 127.0.0.1, the run's own way in
ssh_user() { # key account: `true` as that account, from 127.0.0.1. What ssh said is in ssh-last.err.
  ssh "${SSHO[@]}" -i "$1" "$2@127.0.0.1" true </dev/null >/dev/null 2>"$LOGS/ssh-last.err"
}
ssh_from() { # key account: the same from the test's own address, to that address (the host key is the one of 127.0.0.1)
  ssh "${SSHO[@]}" -o HostKeyAlias=127.0.0.1 -b "$ADDR" -i "$1" "$2@$ADDR" true </dev/null >/dev/null 2>"$LOGS/ssh-last.err"
}
ssh_said() { tail -n 2 "$LOGS/ssh-last.err" 2>/dev/null | cut -c1-200 | paste -sd' ' -; }
login_open() { # key account: a login from the test's own address that stays open. It reads from a pipe, and ends when this script closes the pipe.
  rm -f "$WORK/login.fifo"
  mkfifo "$WORK/login.fifo" || die "mkfifo"
  ssh "${SSHO[@]}" -o HostKeyAlias=127.0.0.1 -b "$ADDR" -i "$1" "$2@$ADDR" 'cat >/dev/null' <"$WORK/login.fifo" >/dev/null 2>"$LOGS/login-$2.err" &
  LOGIN_SSH=$!
  exec 8>"$WORK/login.fifo"
}
login_close() { # end what is left of that login from this side
  local i=0
  exec 8>&-
  [ -n "$LOGIN_SSH" ] || return 0
  while kill -0 "$LOGIN_SSH" 2>/dev/null && [ "$i" -lt 10 ]; do sleep 1; i=$((i + 1)); done
  kill "$LOGIN_SSH" 2>/dev/null
  wait "$LOGIN_SSH" 2>/dev/null
  LOGIN_SSH=""
}
ssh_sessions() { # account: its open SSH login sessions as systemd-logind lists them, one line each: "<session> <the process that opened it> <address>"
  local f id
  for f in "$SESSIONS"/*; do
    id=${f##*/}
    case $id in *[!0-9c]*) continue ;; esac
    [ -f "$f" ] || continue
    grep -qx "USER=$1" "$f" 2>/dev/null || continue
    grep -qx 'SERVICE=sshd' "$f" 2>/dev/null || continue
    if grep -q '^STATE=closing' "$f" 2>/dev/null; then continue; fi
    echo "$id $(sed -n 's/^LEADER=//p' "$f" 2>/dev/null) $(sed -n 's/^REMOTE_HOST=//p' "$f" 2>/dev/null)"
  done
}
sessions_of() { ssh_sessions "$1" | wc -l | tr -d ' '; }          # account: how many of them
key_patterns() { # account: where the SSH server looks for that account's keys (sshd -T, AuthorizedKeysFile), as the acting program asks it
  sudo -n /usr/sbin/sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" 2>/dev/null | awk 'tolower($1) == "authorizedkeysfile" { $1 = ""; sub(/^ /, ""); print }'
}
locked_lines() { # file code key-in-base64: how many lines of the key file hold that key in the locked form of that button
  sudo -n grep -a -F -- " $3" "$1" 2>/dev/null | grep -a -c -E "^# auto_sec locked this key \(20[0-9-]+ [0-9:]+ UTC, button ${2:0:8}\): ssh-ed25519 " || true
}
open_lines() { # file key-in-base64: how many lines of the key file hold that key as a key that can log in
  sudo -n grep -a -F -- "$2" "$1" 2>/dev/null | grep -a -c -v '^#' || true
}
# A TCP connection from an address of this runner to its own SSH port. It
# reads the SSH server's first line and closes: no login is tried.
KNOCK_PY='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(6)
try:
    s.bind((sys.argv[1], 0))
    s.connect((sys.argv[1], 22))
    print("open: " + s.recv(40).decode("ascii", "replace").strip()[:40])
except OSError as exc:
    print("closed: " + type(exc).__name__)
finally:
    s.close()'
knock() { python3 -c "$KNOCK_PY" "$1" 2>&1 | head -n 1; }          # address: "open: SSH-2.0-..." or "closed: <why>"

# --- helpers: the watcher ----------------------------------------------------------
mark_out() { # wait until the mark of the last auto_sec run has run out (20 s after it): stop messages, the checker and place changes are quiet until then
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
fwplay() { # log-name: site.yml for role 03, which takes fail2ban into its care here; ufw stays as the runner has it
  local rc=0
  play "$1" -l "$HOST" --tags firewall -e fail2ban_hardening_enabled=true || rc=$?
  close_masters
  QUIET_SEEN=$(now)
  return "$rc"
}
play_old() { # log-name args...: v0.8.1's own site.yml, from its own tree, with an inventory that has no 0.9 setting
  local name=$1 rc=0
  shift
  (cd "$OLD" && ansible-playbook -i "$WORK/inventory-081.yml" site.yml "$@") >"$LOGS/$name.log" 2>&1 || rc=$?
  close_masters
  QUIET_SEEN=$(now)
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
key_known() { rjson "$BSTATE/places.json" keys "$1" | grep -c -F -- "$2" || true; }        # key-file fingerprint: 1 when the watcher's last look found that key in that file
seen_gone() { # key-file fingerprint: wait until the watcher has looked at that key file and no longer finds the key there (it looks once a minute)
  local i=0
  while [ "$i" -lt $(( PLACES_EVERY + 30 )) ]; do
    [ "$(key_known "$1" "$2")" = 0 ] && return 0
    sleep 1
    i=$((i + 1))
  done
  return 1
}
hit() { curl -s -m 40 -G --data-urlencode "c=$1" "http://127.0.0.1:$APP_PORT/run" >/dev/null 2>&1 || true; }   # one request to the hole
webapp_up() { # start the test's own service and wait until it answers
  local i=0
  APP_UP=yes
  sudo -n systemctl start "$APP" || return 1
  while [ "$i" -lt 50 ]; do
    curl -s -m 2 "http://127.0.0.1:$APP_PORT/" >/dev/null 2>&1 && return 0
    sleep 0.2
    i=$((i + 1))
  done
  return 1
}
listens() { ss -Hlnt "sport = :$1" 2>/dev/null | awk '{print $4}' | sort -u | paste -sd' ' -; }   # port: the addresses something listens on there ("" when nothing does)

# --- helpers: the cage -------------------------------------------------------------
cage_unit() { # the installed unit file of the listener with the probe in the listener's place: a job that runs once
  sudo -n cat "$UD/$BTN" | awk -v run="ExecStart=/usr/bin/python3 -I $TOOLS/cage_probe.py --cage --unit $UD/$BTN --connect ${API#http://} --resolve $LOOKUP" '
    NR == 1 { print "# auto_sec live test (buttons.sh): the unit of the listener of the buttons with a probe in its place. Removed after the probe."; next }
    /^ExecStart=/ { print run; next }
    /^Type=/ { print "Type=oneshot"; next }
    /^(Restart|RestartSec|OnSuccess|OnFailure)=/ { next }
    { print }'
}
cage_rest() { grep -v -E '^(#|$|ExecStart=|Type=|Restart=|RestartSec=|OnSuccess=|OnFailure=)'; }     # stdin: a unit file without its comments and without the six lines that the probe's unit changes
cage_get() { # log-name kind what: the probe's answer to one try, "<yes|no|is> <more>" ("" when it has no such line)
  awk -v k="$2" -v w="$3" '$1 == "CAGE" && $2 == k && $3 == w { sub(/^CAGE [^ ]+ [^ ]+ /, ""); print; exit }' "$LOGS/$1.log" 2>/dev/null
}
cage_no() { # case kind what text: in the cage the probe could not do it (the kernel's reason is added)
  local got
  got=$(cage_get cage-inside "$2" "$3")
  case $got in
    "no "*) pass "$1" "$4 (${got#no })" ;;
    *) fail "$1" "$4 (the probe says: ${got:-nothing})" ;;
  esac
}
cage_can() { # case kind what text: in the cage the probe could do it
  local got
  got=$(cage_get cage-inside "$2" "$3")
  case $got in
    "yes "*) pass "$1" "$4" ;;
    *) fail "$1" "$4 (the probe says: ${got:-nothing})" ;;
  esac
}
# The probe did not run in the cage. Which line of the unit stands in the
# way on this machine? Each line of its [Service] part is left out once.
cage_bisect() {
  local line found=""
  while IFS= read -r line; do
    grep -v -F -x -- "$line" "$WORK/cage.unit" | root_file "$UD/$CAGE"
    sudo -n systemctl daemon-reload </dev/null
    sudo -n systemctl reset-failed "$CAGE" </dev/null >/dev/null 2>&1
    if sudo -n systemctl start "$CAGE" </dev/null >/dev/null 2>&1; then
      info c "the probe RUNS in the cage when this one line of the unit is left out: $line"
      found=yes
    fi
  done < <(sed -n '/^\[Service\]/,/^\[Install\]/p' "$WORK/cage.unit" | cage_rest | grep -E '^[A-Z][A-Za-z]*=')
  [ -n "$found" ] || info c "the probe runs with no single line left out: more than one line of the unit stands in the way, or something that is no line of it (see cage-start.log and cage-inside.log)"
}
listener_trouble() { # case since: the listener does not run. What systemd and the listener said about it goes into the output and into the logs.
  local line
  # shellcheck disable=SC2024  # the output goes to this user's work folder (also below)
  sudo -n journalctl -u "$BTN" --since "@$2" --no-pager -o short-iso >"$LOGS/listener-journal.log" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n systemd-analyze verify "$UD/$BTN" >"$LOGS/listener-verify.log" 2>&1 || true
  systemctl show "$BTN" >"$LOGS/listener-show.log" 2>&1 || true
  info "$1" "the listener's unit: $(systemctl show -p ActiveState -p SubState -p Result -p ExecMainCode -p ExecMainStatus -p NRestarts "$BTN" 2>/dev/null | paste -sd' ' -)"
  grep -E 'Failed|refus|not permitted|denied|Invalid|Unknown|Traceback|Error' "$LOGS/listener-journal.log" | tail -n 6 | cut -c1-400 \
    | while IFS= read -r line; do info "$1" "its journal: $line"; done
  grep -F -- "$BTN" "$LOGS/listener-verify.log" | head -n 4 | cut -c1-400 \
    | while IFS= read -r line; do info "$1" "systemd-analyze verify: $line"; done
}

# What explains a failure, kept in the logs folder. Never /etc/shadow, never
# the token, never a whole places.json (it holds fingerprints of the
# password fields).
PLACES_PY='import json, sys
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError) as exc:
    print("places.json cannot be read: %s" % type(exc).__name__)
    sys.exit(0)
print("t %s born %s table %s files %d" % (d.get("t"), d.get("born"), d.get("table"), len(d.get("files") or {})))
print("keys: %s" % json.dumps(d.get("keys"), indent=1)[:6000])
print("quiet (the last 20): %s" % json.dumps((d.get("quiet") or [])[-20:], indent=1))
print("untold: %s" % json.dumps(d.get("untold"), indent=1))'
collect() { # tag
  local d=$LOGS/state-$1 u f
  mkdir -p "$d"
  detect status --json >"$d/detect-status.json" 2>&1 || true
  detect status >"$d/detect-status.txt" 2>&1 || true
  breakin status >"$d/breakin-status.txt" 2>&1 || true
  act list >"$d/act-list.txt" 2>&1 || true
  for u in "$BTN" "$APATH" "$AJOB"; do
    # shellcheck disable=SC2024  # the output goes to this user's work folder (also below)
    sudo -n systemctl status --no-pager --full --lines=30 "$u" >"$d/status-$u.txt" 2>&1 || true
    systemctl show "$u" >"$d/show-$u.txt" 2>&1 || true
    # shellcheck disable=SC2024
    sudo -n journalctl -u "$u" --since "@$T_START" --no-pager -o short-iso >"$d/journal-$u.log" 2>&1 || true
  done
  # shellcheck disable=SC2024
  sudo -n journalctl -u auto-sec-alert.service -u auto-sec-login-watch.service -u auto-sec-check.service -u 'auto-sec-notify@*' \
    -u "$WUNIT" --since "@$T_START" --no-pager -o short-iso >"$d/journal-other-auto-sec-units.log" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u ssh.service -u fail2ban.service -u systemd-logind.service -u "$APP" --since "@$T_START" --no-pager -o short-iso \
    >"$d/journal-ssh-fail2ban-logind.log" 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n /usr/bin/python3 -I -c "$PLACES_PY" "$BSTATE/places.json" >"$d/places-keys-quiet-untold.txt" 2>&1 || true
  {
    echo "# units"
    # shellcheck disable=SC2086  # one unit per word
    systemctl show -p Id,ActiveState,SubState,MainPID,Result,NRestarts,ExecMainStatus -- $UNITS08 "$BTN" "$APATH" "$AJOB" "$APP" ssh.service fail2ban.service 2>&1 \
      | awk -v RS= '{ gsub(/\n/, " "); print }'
    echo "# failed units"
    systemctl list-units --state=failed --no-legend --plain 2>&1
    echo "# folders"
    sudo -n ls -la --time-style=+%H:%M:%S "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" "$STATE" /var/spool/auto-sec/events /run/auto-sec 2>&1
    echo "# login sessions"
    for f in "$SESSIONS"/*; do
      case ${f##*/} in *[!0-9c]*) continue ;; esac
      echo "${f##*/}: $(grep -E '^(LEADER|USER|STATE|REMOTE_HOST|SERVICE|REALTIME)=' "$f" 2>/dev/null | paste -sd' ' -)"
    done
    echo "# the addresses of the loopback device"
    ip -o addr show dev lo 2>&1
    echo "# fail2ban's jail sshd"
    f2b status sshd 2>&1
    echo "# the firewall, where it names fail2ban or the test's address"
    { sudo -n nft list ruleset 2>/dev/null; sudo -n iptables-save 2>/dev/null; } | grep -i -E "f2b|$ADDR_RE" | head -n 40
    echo "# the key files of the test accounts (public keys only)"
    sudo -n head -c 2000 "/home/$U_NOTME/.ssh/authorized_keys" "$ELSE_DIR/$U_ELSE" 2>&1 | tr -d '\000'
    sudo -n grep -a -v '^# nothing to see here$' "/home/$U_KEYS/.ssh/authorized_keys" 2>&1 | tr -d '\000'
    echo "# now: $(now); the mark of the last run: $(file_time /run/auto-sec/detect-planned)"
  } >"$d/server.txt" 2>&1
  # The buttons' own files: what each button would do, the listener's
  # state, what was done and how to undo it. And the settings without
  # the token.
  # shellcheck disable=SC2016,SC2024  # $ signs are for the root shell; the output goes to this user's work folder
  sudo -n sh -c 'for f in "$1"/*.json "$2"/state.json "$3"/done.log "$3"/changed "$3"/*.undo.json "$4"/logins.json; do
  if [ -f "$f" ]; then echo "--- $f"; cat "$f"; echo; fi
done
echo "--- $5 (without the token)"
sed "s/^\(telegram_bot_token = \).*/\1(not shown)/" "$5"' sh "$ACTIONS" "$LISTEN" "$ACT" "$STATE" "$CONF" >"$d/buttons-files.txt" 2>&1 || true
  python3 -c 'import json, sys, time
for ln in open(sys.argv[1], encoding="utf-8"):
    if ln.strip():
        m = json.loads(ln)
        print("--- %s  %s" % (m.get("n"), time.strftime("%H:%M:%S", time.gmtime(m.get("t", 0)))))
        print(m.get("text"))
        for row in (m.get("reply_markup") or {}).get("inline_keyboard") or []:
            print("    [button] " + " | ".join("%s (%s)" % (b.get("text"), b.get("callback_data")) for b in row))' "$SINK/messages" >"$d/messages.txt" 2>&1 || true
}

setup() {
  local myunit token u i=0
  echo "== setup"
  ssh_setup
  sudo_ready
  FP_ADMIN=$(ssh-keygen -lf "$KEYS/admin.pub" | awk '{print $2}')
  # The test's own keys. None of them is on the quiet list: a login with
  # one of them sends an alert.
  for u in notme elsewhere base planted far nul; do
    ssh-keygen -q -t ed25519 -N '' -C "ci-$NAME-$u" -f "$KEYS/$u" || die "ssh-keygen"
  done
  FP_NOTME=$(ssh-keygen -lf "$KEYS/notme.pub" | awk '{print $2}')
  FP_ELSE=$(ssh-keygen -lf "$KEYS/elsewhere.pub" | awk '{print $2}')
  FP_BASE=$(ssh-keygen -lf "$KEYS/base.pub" | awk '{print $2}')
  FP_PLANTED=$(ssh-keygen -lf "$KEYS/planted.pub" | awk '{print $2}')
  FP_FAR=$(ssh-keygen -lf "$KEYS/far.pub" | awk '{print $2}')
  FP_NUL=$(ssh-keygen -lf "$KEYS/nul.pub" | awk '{print $2}')

  # Everything below is made now, before anything of auto_sec is installed:
  # the watcher's first look then holds it, and none of it is "new" later.
  # Three accounts. Two have their key in their own home, as usual.
  for u in "$U_NOTME" "$U_ELSE" "$U_KEYS"; do
    id "$u" >/dev/null 2>&1 || sudo -n useradd -m -s /bin/sh "$u" || die "useradd $u"
  done
  for u in "$U_NOTME:notme" "$U_KEYS:base"; do
    sudo -n install -d -m 0700 -o "${u%%:*}" -g "$(id -gn "${u%%:*}")" "/home/${u%%:*}/.ssh" || die "cannot make the key folder of ${u%%:*}"
    sudo -n install -m 0600 -o "${u%%:*}" -g "$(id -gn "${u%%:*}")" "$KEYS/${u##*:}.pub" "/home/${u%%:*}/.ssh/authorized_keys" \
      || die "cannot write the key file of ${u%%:*}"
  done
  # The third account's key is in a folder of root's, and the SSH server is
  # told so for that account alone. The file sorts last in its folder, and
  # a Match block ends where its file ends.
  sudo -n install -d -m 0755 -o root -g root "$ELSE_DIR" || die "cannot make $ELSE_DIR"
  sudo -n install -m 0644 -o root -g root "$KEYS/elsewhere.pub" "$ELSE_DIR/$U_ELSE" || die "cannot write $ELSE_DIR/$U_ELSE"
  printf '%s\n' "# auto_sec live test (buttons.sh): the keys of one test account are in a folder of root's. Removed when the test ends." \
    "Match User $U_ELSE" "    AuthorizedKeysFile $ELSE_DIR/%u" | root_file "$DROPIN"
  DROPIN_UP=yes
  sudo -n /usr/sbin/sshd -t || die "sshd -t fails with the test's line for the SSH server"
  sleep 1                        # (every run of auto_sec asks whether the SSH server has read its files: the reload must be later than the file)
  sudo -n systemctl reload ssh.service >/dev/null 2>&1 || true
  while ! ssh_run "$KEYS/admin" true && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
  ssh_run "$KEYS/admin" true || die "root@127.0.0.1 does not log in after the SSH server read its settings again"
  ssh_load_info setup            # (what that question of every run will read)
  # One more address for the loopback device, taken away again when the test ends.
  sudo -n ip addr add "$ADDR/32" dev lo || die "cannot give the loopback device the address $ADDR"
  ADDR_UP=yes
  ssh_from "$KEYS/notme" "$U_NOTME" || die "$U_NOTME does not log in from $ADDR with its key ($(ssh_said))"
  ssh_user "$KEYS/base" "$U_KEYS" || die "$U_KEYS does not log in with its key ($(ssh_said))"
  if ssh_from "$KEYS/elsewhere" "$U_ELSE"; then ELSE_OK=yes
  else info setup "$U_ELSE does not log in with the key in $ELSE_DIR/$U_ELSE ($(ssh_said)): part n says so"; fi

  # The test's own service and its tools.
  sudo -n install -d -m 0755 "$TOOLS"
  sudo -n install -m 0755 "$HERE/holed_webapp.py" "$TOOLS/holed_webapp.py"
  sudo -n install -m 0644 "$HERE/cage_probe.py" "$TOOLS/cage_probe.py"
  # The web app starts only with GitHub's two variables. A service does not
  # get this job's environment, so the unit hands on what this job has. It
  # has a link that starts it at boot: "Stop" must leave that link alone.
  printf '%s\n' '[Unit]' 'Description=auto_sec live test: a web app with a hole on purpose (GitHub runners only)' \
    '[Service]' "Environment=GITHUB_ACTIONS=$GITHUB_ACTIONS RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT" \
    "ExecStart=/usr/bin/python3 -I $TOOLS/holed_webapp.py $APP_PORT" '[Install]' 'WantedBy=multi-user.target' | root_file "$UD/$APP"
  sudo -n ln -s "$UD/$APP" "$UD/multi-user.target.wants/$APP" || die "cannot make the boot link of $APP"
  # Load it, and whatever unit edits the runner image left unloaded: a run
  # that has to reload systemd would stop there (R08-5).
  sudo -n systemctl daemon-reload

  # fail2ban with its jail sshd, set up the way the fail2ban live job does
  # it: the package, enabled and started. Without it "Not me" blocks no
  # address, and says so: then that branch is what this test sees.
  if apt_update && apt_install fail2ban; then
    sudo -n systemctl enable --now fail2ban.service >/dev/null 2>&1
    i=0
    while ! f2b status sshd >/dev/null 2>&1 && [ "$i" -lt 60 ]; do sleep 1; i=$((i + 1)); done
    if f2b status sshd >/dev/null 2>&1; then F2B=yes; fi
  fi
  if [ -n "$F2B" ]; then info setup "fail2ban runs with its jail sshd ($(f2b version 2>/dev/null | head -n 1)): \"Not me\" is tested with a real block of $ADDR"
  else info setup "fail2ban's jail sshd could NOT be had on this runner: \"Not me\" is tested without a block of the address, and role 03 is not run"; fi

  # The unit this job itself runs in (GitHub's agent). Every program this
  # script starts is a program of that service. It goes on the owner's
  # ignore list, which is made for exactly this (a CI runner).
  myunit=$(tr '/' '\n' </proc/self/cgroup | grep -m 1 -E '^[A-Za-z0-9@._:-]{1,120}\.service$' || true)
  info setup "this job runs in the unit '${myunit:-none}'${myunit:+: left out of the break-in alerts (detection_breakin_ignore_units)}"

  # The fake Telegram. Its token is read from its own file: no token is written here.
  token=$(sed -n 's/^TEST_TOKEN = "\(.*\)"$/\1/p' "$ROOT/tests/detection/fake_telegram.py")
  [ -n "$token" ] || die "no TEST_TOKEN in tests/detection/fake_telegram.py"
  TOKEN_HEAD=${token%%-for-*}
  mkdir -p "$SINK"
  # A question of the listener stays open there for up to 10 seconds, the
  # way the real Telegram keeps one open (for up to 50): a press is handed
  # out at once, and a stop of the listener has to cut an open question.
  echo "$POLL_OPEN" >"$SINK/poll"
  python3 "$ROOT/tests/detection/fake_telegram.py" --dir "$SINK" --port 0 >"$LOGS/fake-telegram.log" 2>&1 &
  SINK_PID=$!
  for _ in $(seq 30); do [ -s "$SINK/port" ] && break; sleep 0.5; done
  [ -s "$SINK/port" ] || die "the fake Telegram did not start"
  API="http://127.0.0.1:$(cat "$SINK/port")"
  # The daily message's time: 12 hours from now, so it never falls into the test.
  ALIVE_AT=$(date -d '+12 hours' +%H:%M)
  cat >"$WORK/vars-common.yml" <<EOF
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
      telegram_chat_id: "$CHAT"
      detection_enabled: true
      detection_heartbeat_time: "$ALIVE_AT"
      detection_revert_seconds: 180
      detection_quiet_ssh_keys:
        - { fingerprint: "$FP_ADMIN", label: "ci run" }
EOF
  # What 0.8.1 knows: login alerts and break-in alerts. And what 0.9 adds.
  {
    cat "$WORK/vars-common.yml"
    echo "      detection_breakin: true"
    echo "      detection_breakin_ignore_units: [${myunit:+\"$myunit\"}]"
  } >"$WORK/vars-081.yml"
  {
    cat "$WORK/vars-081.yml"
    echo "      detection_buttons: true"
    echo "      detection_buttons_users: [$OWNER]"
  } >"$WORK/vars.yml"
  write_inv "$HOST" "$WORK/vars-081.yml"
  cp "$INV" "$WORK/inventory-081.yml"
  write_inv "$HOST" "$WORK/vars.yml"
  # A server that has run for a while has the kernel's "binfmt_misc" mounted
  # at /proc/sys/fs/binfmt_misc (systemd mounts it at its first use; on
  # Ubuntu that is at boot). A runner that was made a minute ago may not.
  # A newer systemd copies what is mounted under /proc into the fresh /proc
  # of a unit with limits like the listener's. So this runner gets that
  # mount now, before any unit of auto_sec is started: the listener and the
  # probe are then looked at the way they are on a server (part c).
  ls /proc/sys/fs/binfmt_misc/ >/dev/null 2>&1 || true
  grep -q ' /proc/sys/fs/binfmt_misc .* - binfmt_misc ' /proc/self/mountinfo ||
    sudo -n mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc >/dev/null 2>&1 || true
  info setup "binfmt_misc under /proc on this runner: mounted $(grep -c ' - binfmt_misc ' /proc/self/mountinfo || true) time(s) (what is mounted at /proc/sys/fs/binfmt_misc: $(awk '$5 == "/proc/sys/fs/binfmt_misc" { for (i = 7; i <= NF; i++) if ($i == "-") { printf "%s%s", sep, $(i + 1); sep = ", "; break } } END { if (!sep) printf "nothing" }' /proc/self/mountinfo))"
  info setup "$(lsb_release -ds 2>/dev/null), $(systemctl --version | head -n 1), kernel $(uname -r), $(/usr/bin/python3 --version 2>&1), $(ssh -V 2>&1 | cut -d, -f1)"
}

case_u() {
  local rc=0 id base pids sum
  echo "== u: the way up from 0.8.1"
  if ! git -C "$ROOT" rev-parse -q --verify "refs/tags/$OLD_REF" >/dev/null 2>&1; then
    fail u "no tag $OLD_REF in this checkout (the job must fetch it: fetch-depth: 0)"
    return
  fi
  mkdir -p "$OLD"
  if ! git -C "$ROOT" archive "$OLD_REF" | tar -x -C "$OLD"; then
    fail u "cannot unpack the tree of $OLD_REF"
    return
  fi
  expect u "a second copy of the tag is unpacked: its VERSION, and it has no acting program yet" \
    "$(cat "$OLD/VERSION" 2>/dev/null) $(there "$OLD/roles/08-detection/files/auto-sec-act")" "${OLD_REF#v} absent"
  play_old u-install-081 -l "$HOST" --tags detection || rc=$?
  expect u "$OLD_REF's own install of login alerts and break-in alerts: rc" "$rc" 0
  [ "$rc" = 0 ] || return
  UPGRADED=yes
  sum=$(sha256sum "$OLD/roles/08-detection/files/auto-sec-detect" "$OLD/roles/08-detection/files/auto-sec-breakin" | cut -d' ' -f1 | paste -sd' ' -)
  expect u "0.8.1 is on the server: the sender and the watcher are the tag's files" "$(sums "$BIN" "$BBIN")" "$sum"
  expect u "0.8.1: login alerts on with both sensors, the break-in watcher on" "$(jget verdict) $(jget mode) $(jget breakin_verdict)" "on hook+journal on"
  expect u "0.8.1: its six units are active" "$(units_active "$UNITS08")" 6
  expect u "0.8.1: messages go to the test sink on this runner, nowhere else" "$(sudo -n sed -n 's/^api_base = //p' "$CONF")" "$API"
  expect u "0.8.1: nothing of the buttons is on the server, and its settings have no line about them" \
    "$(on_server "$ABIN" "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" "$STATE/logins.json")$(sudo -n grep -c '^buttons' "$CONF")" 0
  id=$(grep -o 'Check Telegram for auto_sec test [0-9a-f]\{8\}' "$LOGS/u-install-081.log" | tail -n 1 | awk '{print $NF}')
  expect_msg u "0.8.1: its test message is in the chat" 0 "^auto_sec test ${id:-none}: alerts from $HOST reach this chat"
  pam_sums >"$WORK/pam.081"
  base=$(settle)
  pids=$(main_pids)

  rc=0
  dplay u-plan -e autosec_plan_only=true || rc=$?
  expect u "the plan of 0.9 with detection_buttons: true for that server: rc" "$rc" 0
  plan_has u u-plan "$P_FOLDERS" "the plan lists what the README shows under \"Switching it on\": the four folders of the buttons"
  plan_has u u-plan "$P_ABIN" "... the acting program"
  plan_has2 u u-plan "$P_CONF" "$P_CONF_ON" "... the settings, with the account that may press named by its number, and every other value in words"
  plan_has u u-plan "$P_AJOB" "... the acting program's unit, which the run does not start"
  plan_has u u-plan "$P_APATH" "... the unit that starts it"
  plan_has u u-plan "$P_BTN" "... the listener's unit"
  plan_has u u-plan "$P_RESTART_SENDER" "... the sender is started again"
  plan_has u u-plan "$P_RESTART_READER" "... the journal reader is started again"
  plan_has u u-plan "$P_START_APATH" "... the unit that starts the acting program: started, and at every boot"
  plan_has u u-plan "$P_START_BTN" "... the listener: started, and at every boot"
  plan_has u u-plan "$P_LISTENS" "... the questions to Telegram that begin now"
  plan_has u u-plan "$P_TEST" "... and one test message"
  plan_has u u-plan "$P_SENDER" "the way up from 0.8.1 adds five lines: the sender's program is replaced"
  plan_has u u-plan "$P_WATCHER" "... the watcher's program is replaced"
  plan_has u u-plan "replace: $UD/$WUNIT" "... the watcher's unit file is replaced (0.10: it may read the kernel's audit messages)"
  plan_has u u-plan "daemon-reload: systemd (a detection unit file changes)" "... systemd reads the changed unit file"
  plan_has u u-plan "$P_RESTART_WATCHER" "... and the watcher is started again"
  expect u "... and role 08's part of the plan has these 17 lines and no other" "$(plan08 u-plan | wc -l | tr -d ' ')" 17
  log_has u u-plan "$N_ONE_BOT" "the plan's notes say: one bot serves the buttons of one server (N08-15)"
  log_lacks u u-plan "$N_NOBODY" "... an account is named, so no note says that nobody can press (N08-12)"
  log_lacks u u-plan "$N_ONLY_NOTME" "... break-in alerts are on, so no note says that only \"Not me\" will appear (N08-14)"
  if [ -n "$F2B" ]; then log_lacks u u-plan "$N_NO_JAIL" "... fail2ban's jail sshd is active on this runner, so no note about it (N08-13)"
  else log_has u u-plan "$N_NO_JAIL" "... fail2ban's jail sshd is not active on this runner, and a note says so (N08-13)"; fi
  log_lacks u u-plan "$P_PAM_A" "the plan has no PAM line (the login hook is in place)"
  expect u "the plan changed nothing: the sender and the watcher are still 0.8.1's" "$(sums "$BIN" "$BBIN")" "$sum"
  expect u "... nothing of the buttons is on the server" \
    "$(on_server "$ABIN" "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" "$STATE/logins.json")" ""
  expect u "... the sender, the journal reader and the watcher were not started again" "$(main_pids)" "$pids"
  expect u "... and no message was sent" "$(settle)" "$base"

  rc=0
  dplay u-plan-without -e detection_buttons=false -e autosec_plan_only=true || rc=$?
  expect u "the plan of 0.9 WITHOUT the buttons for that server: rc" "$rc" 0
  plan_has u u-plan-without "$P_SENDER" "it replaces the sender's program"
  plan_has u u-plan-without "$P_WATCHER" "... the watcher's program"
  plan_has2 u u-plan-without "$P_CONF" "$P_CONF_OFF" "... and the settings, which then say that the buttons are off"
  plan_has u u-plan-without "$P_RESTART_SENDER" "... the sender is started again"
  plan_has u u-plan-without "$P_RESTART_READER" "... the journal reader"
  plan_has u u-plan-without "$P_RESTART_WATCHER" "... and the watcher"
  plan_has u u-plan-without "replace: $UD/$WUNIT" "... and the watcher's unit file (0.10: it may read the kernel's audit messages)"
  expect u "... four files replaced, three restarts, nothing new written and no unit started for the first time" \
    "$(plan_count u-plan-without ' replace: ') $(plan_count u-plan-without ' restart: ') $(plan_count u-plan-without ' write: ') $(plan_count u-plan-without ' start: ')" "3 3 0 0"
  plan_lacks u u-plan-without "auto-sec-act" "... no file and no unit of the acting program is in that plan"
  plan_lacks u u-plan-without "auto-sec-buttons" "... nor the listener's unit"
  plan_lacks u u-plan-without "$ORDERS" "... nor a folder of the buttons"
  expect u "that plan changed nothing either: the same files, the same processes, no message" "$(sums "$BIN" "$BBIN") $(main_pids) $(settle)" "$sum $pids $base"
}

case_a() {
  local rc=0 base id t0 bad="" p v kv w pid i=0 st
  echo "== a: the real run with the buttons"
  base=$(settle)
  t0=$(now)
  dplay a-install || rc=$?
  expect a "the run with detection_buttons: true: rc" "$rc" 0
  log_lacks a a-install "$TOKEN_HEAD" "the token is not in the run's output"
  log_has a a-install "Detection M08-8: the listener of the buttons must answer as running" "the run asked the listener twice whether it runs (M08-8)"
  log_lacks a a-install "[M08-8]" "... and it did: the run did not stop there"
  if [ -n "$UPGRADED" ]; then
    expect a "the way up changed no PAM file" "$(pam_sums | sha256sum)" "$(sha256sum <"$WORK/pam.081")"
  fi
  expect a "the sender, the watcher and the acting program are this tree's files" "$(sums "$BIN" "$BBIN" "$ABIN")" \
    "$(sha256sum "$FILES/auto-sec-detect" "$FILES/auto-sec-breakin" "$FILES/auto-sec-act" | cut -d' ' -f1 | paste -sd' ' -)"
  expect a "the three unit files of the buttons are this tree's files" "$(sums "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB")" \
    "$(sha256sum "$FILES/$BTN" "$FILES/$APATH" "$FILES/$AJOB" | cut -d' ' -f1 | paste -sd' ' -)"
  expect a "the acting program 0700, the three unit files 0644, the four folders 0700: all root's" \
    "$(sudo -n stat -c '%a %U' "$ABIN" "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" | paste -sd' ' -)" \
    "700 root 644 root 644 root 644 root 700 root 700 root 700 root 700 root"
  expect a "two links start the listener and the unit that starts the acting program at boot" \
    "$(sudo -n readlink "$UD/multi-user.target.wants/$BTN") $(sudo -n readlink "$UD/paths.target.wants/$APATH")" "$UD/$BTN $UD/$APATH"
  expect a "... the acting program's own unit has no link: only $APATH starts it" "$(on_server "$UD"/*.wants/"$AJOB")" ""
  expect a "the settings say buttons = true, name the one account that may press, and have the address blocked" \
    "$(sudo -n grep -c -x -e 'buttons = true' -e "button_users = $OWNER" -e 'block = true' "$CONF")" 3
  expect a "messages and questions go to the test sink on this runner, nowhere else" "$(sudo -n sed -n 's/^api_base = //p' "$CONF")" "$API"
  expect a "eight units are active: the six of the alerts, the listener, and the unit that starts the acting program" "$(units_active "$UNITS08 $BTN $APATH")" 8
  expect a "the acting program itself was not started by the run" "$(systemctl is-active "$AJOB" 2>/dev/null) $(act_stamp)" "inactive 0"

  # The protections of the listener's unit file, as systemd itself reports them.
  for p in NoNewPrivileges ProtectHome PrivateTmp PrivateDevices ProtectKernelTunables ProtectKernelModules ProtectKernelLogs \
           ProtectControlGroups ProtectClock ProtectHostname RestrictSUIDSGID RestrictRealtime RestrictNamespaces \
           LockPersonality MemoryDenyWriteExecute; do
    v=$(systemctl show -p "$p" --value "$BTN" 2>/dev/null)
    [ "$v" = yes ] || bad="$bad $p=$v"
  done
  # (lists are compared word by word, in sorted order: systemd prints them in an order of its own)
  for kv in "ProtectSystem=strict" "ProtectProc=ptraceable" "ProcSubset=pid" "SystemCallArchitectures=native" "MemoryMax=104857600" "Restart=always" \
            "UMask=0077" "CapabilityBoundingSet=" "RestrictAddressFamilies=AF_INET AF_INET6" "ReadWritePaths=$LISTEN $ORDERS"; do
    p=${kv%%=*}
    w=${kv#*=}
    v=$(systemctl show -p "$p" --value "$BTN" 2>/dev/null | tr -s ' ' '\n' | grep . | sort | paste -sd' ' -)
    [ "$v" = "$w" ] || bad="$bad $p=$v"
  done
  v=$(systemctl show -p InaccessiblePaths --value "$BTN" 2>/dev/null | tr -s ' ' '\n' | sed 's/^[-+]*//' | grep . | sort | paste -sd' ' -)
  w=$(sed -n 's/^InaccessiblePaths=//p' "$FILES/$BTN" | tr -s ' ' '\n' | sed 's/^[-+]*//' | grep . | sort | paste -sd' ' -)
  [ "$v" = "$w" ] || bad="$bad InaccessiblePaths=$v"
  if [ -z "$bad" ]; then pass a "the listener's unit runs with the protections of its unit file (25 settings and the $(printf '%s\n' "$w" | wc -w | tr -d ' ') closed places, systemctl show)"
  else fail a "the listener's unit: systemd shows these settings otherwise than its unit file:$(printf '%s' "$bad" | cut -c1-900)"; fi
  # A line that this machine's systemd does not know is left out without an
  # error: the unit starts, and a protection is missing. systemd-analyze
  # names such a line with the file and the number of the line.
  # shellcheck disable=SC2024  # the output goes to this user's work folder
  sudo -n systemd-analyze verify "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" >"$LOGS/units-verify.log" 2>&1 || true
  v=$(grep -F -e "$UD/$BTN:" -e "$UD/$APATH:" -e "$UD/$AJOB:" "$LOGS/units-verify.log" | head -n 3 | cut -c1-300 | paste -sd'#' -)
  expect a "this machine's systemd knows every line of the three unit files of the buttons (systemd-analyze verify names no line of them)" "${v:-none}" none
  # Not a check, a fact for the reader: the list of system calls is too long to compare.
  v=$(systemctl show -p SystemCallFilter --value "$BTN" 2>/dev/null)
  info a "NOT A CHECK: the listener's system-call filter as systemd shows it: $(printf '%s\n' "$v" | wc -w | tr -d ' ') names, beginning with '$(printf '%s' "$v" | cut -c1-40)'; of mount, ptrace, reboot, swapon, init_module and kexec_load it names $(printf '%s\n' "$v" | tr -s ' ' '\n' | grep -c -x -E 'mount|ptrace|reboot|swapon|init_module|kexec_load' || true)"
  pid=$(systemctl show -p MainPID --value "$BTN")
  expect a "the running listener is root without any capability, cannot gain one, and runs under a system-call filter (Uid, CapPrm, CapEff, CapBnd, NoNewPrivs, Seccomp)" \
    "$(sudo -n awk '/^(Uid|CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):/ { printf "%s%s", sep, $2; sep = " " }' "/proc/$pid/status" 2>/dev/null)" \
    "0 0000000000000000 0000000000000000 0000000000000000 1 2"
  # ... and what matters of the acting program's unit: a short job without network.
  bad=""
  for kv in "Type=oneshot" "NoNewPrivileges=yes" "PrivateTmp=yes" "IPAddressDeny=0.0.0.0/0 ::/0" "ProtectKernelTunables=yes" \
            "ProtectKernelModules=yes" "ProtectKernelLogs=yes" "ProtectClock=yes" "RestrictRealtime=yes" "LockPersonality=yes" \
            "SystemCallArchitectures=native" "UMask=0077"; do
    p=${kv%%=*}
    w=${kv#*=}
    v=$(systemctl show -p "$p" --value "$AJOB" 2>/dev/null | tr -s ' ' '\n' | grep . | sort | paste -sd' ' -)
    [ "$v" = "$w" ] || bad="$bad $p=$v"
  done
  if [ -z "$bad" ]; then pass a "the acting program's unit is a short job without network, with the protections of its unit file (12 settings)"
  else fail a "the acting program's unit: systemd shows these settings otherwise than its unit file:$bad"; fi
  expect a "$APATH watches the folder of the orders, and $AJOB is what it starts" \
    "$(systemctl show -p Paths "$APATH" 2>/dev/null | grep -c -F -- "$ORDERS") $(systemctl show -p Triggers --value "$APATH" 2>/dev/null)" "1 $AJOB"

  st=$(detect status --json 2>/dev/null)
  expect a "auto-sec-detect status: login alerts on, the watcher on, the buttons on, one account may press" \
    "$(printf '%s\n' "$st" | jpick verdict) $(printf '%s\n' "$st" | jpick breakin_verdict) $(printf '%s\n' "$st" | jpick buttons_verdict) $(printf '%s\n' "$st" | jpick buttons_may_press)" "on on on 1"
  expect a "... no problem" "$(printf '%s\n' "$st" | jpick problems)" "[]"
  detect status >"$LOGS/status-on.log" 2>&1 || true
  log_has a status-on "buttons:       on" "its plain text says buttons: on"
  log_has a status-on "may press:     1 account(s)" "... and how many accounts may press"
  expect a "no unit of auto_sec is failed" "$(failed_units)" 0
  v=$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd' ' -)
  [ -z "$v" ] || info a "failed units of the runner itself (not auto_sec's): $v"

  # The listener asks the fake Telegram. Its first answer comes when the
  # first question was open for 10 seconds (no press waits yet).
  while [ "$i" -lt 40 ] && [ "$(int_of "$(rjson "$LISTEN/state.json" last_ok)")" -lt "$t0" ]; do sleep 1; i=$((i + 1)); done
  if [ "$(int_of "$(rjson "$LISTEN/state.json" last_ok)")" -ge "$t0" ]; then
    pass a "the listener got an answer from the pretend Telegram, and wrote its state into its own folder [after $i s]"
    HEARS=yes
  else
    fail a "the listener got no answer from the pretend Telegram in $i s (its journal: $(sudo -n journalctl -u "$BTN" --since "@$t0" --no-pager -o cat 2>/dev/null | tail -n 3 | cut -c1-300 | paste -sd'#' -))"
  fi
  expect a "... it asks for presses of buttons and nothing else, with one question that Telegram may keep open for 50 seconds" "$(asked)" "50 callback_query"
  if sudo -n journalctl -u "$BTN" --since "@$t0" --no-pager -o cat 2>/dev/null | grep -Fq "listener started (TEST MODE: $API): 1 account(s) may press"; then
    pass a "its journal says that it started, where it asks, and that one account may press"
  else fail a "the listener's journal has no line 'listener started (TEST MODE: $API): 1 account(s) may press'"; fi
  log_has a a-install "Check Telegram for auto_sec test " "the run prints the id of its test message"
  id=$(grep -o 'Check Telegram for auto_sec test [0-9a-f]\{8\}' "$LOGS/a-install.log" | tail -n 1 | awk '{print $NF}')
  expect_msg a "that test message is in the chat" "$base" "^auto_sec test ${id:-none}: alerts from $HOST reach this chat"
  # The run started units again. Each one says "stopped" through a unit of
  # its own a moment later; the run's mark keeps that quiet.
  no_msg a "the units the run started again sent no 'was stopped' message" "$base" 'the watcher on .* was stopped' "$(( $(now) - t0 ))"
  if [ "$(systemctl is-active "$BTN" 2>/dev/null)" != active ]; then listener_trouble a "$t0"; fi
}

case_c() {
  local rc=0 t0 res n=0 total=0 bad="" gone="" path out got bm pid
  echo "== c: the cage, for real"
  # (binfmt_misc was mounted on this runner in the setup, before the
  # listener was first started: see there.)
  bm=$(grep -c ' - binfmt_misc ' /proc/self/mountinfo || true)
  # The probe gets the lines of the INSTALLED unit of the listener. Only what
  # makes it a job that runs once differs: ExecStart (the probe), Type, and
  # no Restart, RestartSec, OnSuccess and OnFailure (the probe's end is no
  # stop of the listener).
  cage_unit >"$WORK/cage.unit"
  root_file "$UD/$CAGE" <"$WORK/cage.unit"
  expect c "the probe's unit is the installed unit of the listener: only ExecStart, Type, Restart, RestartSec, OnSuccess and OnFailure differ" \
    "$(sudo -n cat "$UD/$BTN" | cage_rest | sha256sum | cut -d' ' -f1) $(grep -c -E '^(ExecStart|Type)=' "$WORK/cage.unit") $(grep -c -E '^(Restart|RestartSec|OnSuccess|OnFailure)=' "$WORK/cage.unit")" \
    "$(cage_rest <"$WORK/cage.unit" | sha256sum | cut -d' ' -f1) 2 0"
  info c "the cage has $(cage_rest <"$WORK/cage.unit" | grep -c '=') lines of settings"
  sudo -n systemctl daemon-reload
  # shellcheck disable=SC2024  # the output goes to this user's work folder (also below)
  sudo -n systemd-analyze verify "$UD/$CAGE" >"$LOGS/cage-verify.log" 2>&1 || true
  # The same program outside the cage, as plain root. It only looks: what is
  # there on this runner to be closed?
  # shellcheck disable=SC2024
  sudo -n /usr/bin/python3 -I "$TOOLS/cage_probe.py" --unit "$UD/$BTN" --connect "${API#http://}" --resolve "$LOOKUP" >"$LOGS/cage-outside.log" 2>&1 || true
  t0=$(now)
  # shellcheck disable=SC2024
  sudo -n systemctl start "$CAGE" >"$LOGS/cage-start.log" 2>&1 || rc=$?
  sudo -n journalctl --sync >/dev/null 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u "$CAGE" --since "@$t0" --no-pager -o cat >"$LOGS/cage-inside.log" 2>&1 || true
  res=$(systemctl show -p Result -p ExecMainStatus "$CAGE" 2>/dev/null | sort | paste -sd' ' -)
  if [ "$rc $res" = "0 ExecMainStatus=0 Result=success" ] && grep -q '^CAGE done all is ' "$LOGS/cage-inside.log"; then
    pass c "the probe ran to its end in the cage: no line of the listener's unit keeps a program from starting on this machine ($(grep -c '^CAGE ' "$LOGS/cage-inside.log") answers)"
  else
    fail c "the probe did not run to its end in the cage (systemctl start: rc $rc; $res): $(grep -v '^CAGE ' "$LOGS/cage-inside.log" | grep -E 'Failed|refus|denied|not permitted|Invalid|Unknown|Traceback|Error' | tail -n 3 | cut -c1-300 | paste -sd'#' -)"
    cage_bisect
    # (with PrivateTmp= left out, the probe's two files are in the real folders)
    sudo -n rm -f "$UD/$CAGE" /tmp/ci-buttons-cage.marker /var/tmp/ci-buttons-cage.marker
    sudo -n systemctl daemon-reload
    sudo -n systemctl reset-failed "$CAGE" >/dev/null 2>&1 || true
    return
  fi

  cage_no c socket unix "a local socket cannot be made in the cage (socket(AF_UNIX) fails)"
  cage_no c reach /run/systemd/private "... so systemd's own socket cannot be reached"
  cage_no c reach /run/dbus/system_bus_socket "... and D-Bus cannot either"
  expect c "... while the same program outside the cage, as plain root, reaches both" \
    "$(cage_get cage-outside reach /run/systemd/private | cut -d' ' -f1) $(cage_get cage-outside reach /run/dbus/system_bus_socket | cut -d' ' -f1)" "yes yes"
  cage_no c socket unix-datagram "no local datagram socket either (the kind the system log takes)"
  cage_no c socket netlink "... and no socket to the kernel (netlink)"
  cage_can c socket inet "an internet socket can be made (IPv4)"
  cage_can c socket inet6 "... and an IPv6 one"
  cage_can c reach "${API#http://}" "... and the pretend Telegram on 127.0.0.1 can be reached from the cage"

  # The closed places. "There" means: the same program, outside the cage
  # and as root, could read or list it on this runner.
  for path in /etc/shadow /etc/ssh /root /var/log /dev/shm /dev/pts /run/credentials; do
    case "$(cage_get cage-outside read "$path")" in "yes "*) n=$((n + 1)) ;; *) gone="$gone $path" ;; esac
    out=$(cage_get cage-inside read "$path")
    case $out in "no "*) ;; *) bad="$bad $path(${out:-no answer})" ;; esac
  done
  if [ -z "$bad" ] && [ "$n" -ge 6 ]; then
    pass c "/etc/shadow, /etc/ssh, /root, /var/log, /dev/shm, /dev/pts and /run/credentials cannot be read or listed in the cage ($n of the 7 are on this runner and open to root outside the cage${gone:+; not there:$gone})"
  else
    fail c "the seven places that must be closed in the cage: $n of them are on this runner and open to root outside${gone:+ (not there:$gone)}; open in the cage:${bad:- none}"
  fi
  n=0
  bad=""
  while IFS= read -r path; do
    total=$((total + 1))
    case "$(cage_get cage-outside read "$path")" in "yes "*) ;; *) continue ;; esac
    n=$((n + 1))
    case "$(cage_get cage-inside read "$path")" in "no "*) ;; *) bad="$bad $path" ;; esac
  done < <(sudo -n sed -n 's/^InaccessiblePaths=//p' "$UD/$BTN" | tr -s ' ' '\n' | sed 's/^[-+]*//' | grep '^/')
  if [ -z "$bad" ] && [ "$n" -gt 0 ]; then pass c "every place of the unit's InaccessiblePaths= lines that is on this runner is closed in the cage ($n of $total are there)"
  else fail c "the places of the unit's InaccessiblePaths= lines: $n of $total are on this runner; open in the cage:${bad:- none}"; fi

  bad=""
  for path in "$ORDERS" "$LISTEN"; do
    out=$(cage_get cage-inside write "$path")
    [ "$out" = "yes made an empty file and removed it" ] || bad="$bad $path(${out:-no answer})"
  done
  if [ -z "$bad" ]; then pass c "a file can be made in the cage's two folders, $ORDERS and $LISTEN"
  else fail c "a file cannot be made and removed in the cage's own two folders:$bad"; fi
  # shellcheck disable=SC2016  # $ signs are for the root shell
  expect c "... and the probe left none there" "$(sudo -n sh -c 'ls -A "$1" "$2" 2>/dev/null' sh "$ORDERS" "$LISTEN" | grep -c 'ci-cage-probe')" 0
  bad=""
  for path in /etc /etc/auto-sec /usr /usr/local/sbin /var /var/lib "$STATE" "$ACTIONS" "$ACT" /var/spool/auto-sec /var/spool/auto-sec/events \
              /run /run/systemd /run/systemd/system /run/systemd/resolve /run/udev /run/lock /sys/fs/cgroup; do
    out=$(cage_get cage-inside write "$path")
    case $out in "no "*) ;; *) bad="$bad $path(${out:-no answer})" ;; esac
  done
  if [ -z "$bad" ]; then pass c "... and nowhere else: not in /etc or the settings folder, not in /usr or /var, not in the sender's folder or the folder of the records, not in the acting program's folder, not in the queue, and not in /run or a folder under it (systemd's unit files of the moment, udev's rules)"
  else fail c "a file can be made in the cage where it must not:$bad"; fi
  # /run. A newer systemd gives the cage an empty /run of its own: what the
  # running system keeps in the real one does not show there. An older one
  # (249) keeps the real /run in place and makes it read-only, with all
  # that is mounted under it. Either way no file can be made there (above).
  out=$(cage_get cage-inside names /run)          # "is <n>: name,name,..."
  n=0
  bad=""
  if [ "$out" = "is 1: systemd" ]; then
    for path in /run/systemd/system /run/systemd/units /run/udev /run/utmp /run/lock /run/auto-sec /run/sshd.pid /run/dbus; do
      case "$(cage_get cage-outside read "$path")" in "yes "*) n=$((n + 1)) ;; esac
      got=$(cage_get cage-inside read "$path")
      case $got in "no "*) ;; *) bad="$bad $path(${got:-no answer})" ;; esac
    done
    if [ -z "$bad" ] && [ "$n" -ge 4 ]; then pass c "the cage has an empty /run of its own (only the folder that systemd itself puts there): what the running system keeps in the real one does not show (systemd's own folders, udev's, the list of logins, the lock folder, auto_sec's marks, the SSH server's process number, D-Bus: $n of the 8 are on this runner)"
    else fail c "the cage's own /run: $n of the 8 places are on this runner and open to root outside; showing in the cage:${bad:- none}"; fi
  else
    n=$(awk '$1 == "CAGE" && $2 == "mount" && ($3 == "/run" || index($3, "/run/") == 1) { n++ } END { print n + 0 }' "$LOGS/cage-inside.log")
    bad=$(awk '$1 == "CAGE" && $2 == "mount" && ($3 == "/run" || index($3, "/run/") == 1) && $5 != "ro" { printf " %s(%s)", $3, $5 }' "$LOGS/cage-inside.log")
    if [ -z "$bad" ] && [ "$n" -ge 1 ]; then pass c "this machine's systemd ($(systemctl --version | awk 'NR == 1 { print $2 }')) keeps the real /run in place for the cage and makes it read-only, with all that is mounted under it ($n mounts; /run holds ${out#is } there)"
    else fail c "the real /run shows in the cage and is not read-only everywhere ($n mounts at or under /run):${bad:- no mount at /run}"; fi
  fi
  # Every mount the cage sees, from its own /proc/self/mountinfo: the ones
  # that are not read-only. A place counts when ANY mount there is not
  # read-only: one that lies hidden under another is in that list too.
  # This is the check for the place that nobody thought of.
  got=$(awk '$1 == "CAGE" && $2 == "mount" && $3 != "count" && $5 != "ro" { print $3 }' "$LOGS/cage-inside.log" | LC_ALL=C sort -u | paste -sd' ' -)
  expect c "of the $(cage_get cage-inside mount count | awk '{print $2}') mounts the cage sees, only these are not read-only: /proc, its own /tmp and /var/tmp, and its two folders" \
    "$got" "/proc /tmp $LISTEN $ORDERS /var/tmp"
  cage_no c read /sys "/sys, the kernel's switches, cannot be read or listed in the cage"
  # /proc/sys and binfmt_misc. Of /proc the cage has the processes only.
  cage_no c read /proc/sys "... and the kernel's settings under /proc/sys are not in the cage's view either (ProcSubset=pid)"
  got=$(awk '$1 == "CAGE" && $2 == "mount" && $6 == "binfmt_misc" { printf "%s%s(%s)", sep, $3, $5; sep = " " }' "$LOGS/cage-inside.log")
  if [ "$(int_of "${bm:-0}")" -ge 1 ]; then
    expect c "binfmt_misc is mounted on this runner, and no mount of that kind is in the cage's list: not read-only, and not hidden under another either" "${got:-none}" none
    cage_no c read /proc/sys/fs/binfmt_misc "... and its folder cannot be read or listed in the cage"
  else
    info c "binfmt_misc could not be mounted on this runner: whether the cage keeps it out was not looked at (in the cage's list: ${got:-none})"
  fi
  cage_can c read /etc/resolv.conf "the name resolver's settings can be read in the cage (/etc/resolv.conf, also when it is a link into /run)"
  case "$(cage_get cage-outside resolve "$LOOKUP")" in
    "yes "*) cage_can c resolve "$LOOKUP" "... and a name can be looked up in the cage, as outside it ($LOOKUP)" ;;
    *) info c "this runner looks up no name outside the cage either ($LOOKUP: $(cage_get cage-outside resolve "$LOOKUP")): whether the cage can is not looked at" ;;
  esac
  expect c "what the probe left in /tmp and /var/tmp is not in the real folders: the cage has its own" \
    "$(on_server /tmp/ci-buttons-cage.marker /var/tmp/ci-buttons-cage.marker)" ""
  info c "in the cage: /tmp: $(cage_get cage-inside tmp /tmp); /var/tmp: $(cage_get cage-inside tmp /var/tmp); /dev: $(cage_get cage-inside write /dev)"

  cage_can c read "$CONF" "the settings can be read in the cage (the listener needs the chat and the token)"
  cage_can c read "$ACTIONS" "... and the folder of the records (for a button's label; it cannot write there)"
  cage_can c read "$ACT" "... and the acting program's folder (to see that a button was used; it cannot write there)"

  # /proc. What shows there is what the probe could look into: root's
  # processes that hold no capability either, and a service that systemd
  # runs in a user namespace of root's (root owns that namespace).
  out=$(cage_get cage-inside proc others)        # "is <n> shown, <m> with rights or of another account"
  n=$(printf '%s\n' "$out" | awk '{print $2}')
  bad=$(awk '$1 == "CAGE" && $2 == "proc" && $3 ~ /^other-/ && $NF != "CapPrm=0000000000000000" { printf " %s", $5 }' "$LOGS/cage-inside.log")
  if [ "$(cage_get cage-inside proc process-1 | cut -d' ' -f1)" = no ] && [ -z "$bad" ] && [ -n "$n" ] && [ "$(int_of "${n:-99}")" -le 20 ]; then
    pass c "/proc in the cage shows no process 1 and no process that holds a capability: next to the probe $n process(es) show ($(awk '$1 == "CAGE" && $2 == "proc" && $3 ~ /^other-/ { printf "%s%s", sep, $5; sep = " " }' "$LOGS/cage-inside.log")); outside the cage root sees: $(cage_get cage-outside proc list | cut -d' ' -f2-)"
  else
    fail c "/proc in the cage: process 1: $(cage_get cage-inside proc process-1); the others: ${out:-no answer}; with a capability:${bad:- none}"
  fi
  expect c "the probe ran as root with no capability at all, cannot gain one, and under a system-call filter (uid, CapPrm, CapEff, CapBnd, NoNewPrivs, Seccomp)" \
    "$(for path in uid CapPrm CapEff CapBnd NoNewPrivs Seccomp; do cage_get cage-inside self "$path" | awk '{print $2}'; done | paste -sd' ' -)" \
    "0 0000000000000000 0000000000000000 0000000000000000 1 2"
  # Not a check, a fact for the reader: a program that runs as root may
  # send a signal to root's other programs also without any capability.
  info c "NOT A CHECK: a signal from the cage to process 1: $(cage_get cage-inside signal process-1)"

  # The running listener itself, looked at from outside the way one looks
  # at a server: the list of mounts of its own process.
  pid=$(systemctl show -p MainPID --value "$BTN" 2>/dev/null)
  if [ "$(int_of "${pid:-0}")" -gt 0 ]; then
    # shellcheck disable=SC2016  # $ signs are for awk
    got=$(sudo -n awk '{ n = split($6, o, ","); ro = 0; for (i = 1; i <= n; i++) if (o[i] == "ro") ro = 1; if (!ro) print $5 }' "/proc/$pid/mountinfo" 2>/dev/null | LC_ALL=C sort -u | paste -sd' ' -)
    expect c "the running listener itself (its own list of mounts, read from outside): the same five places and no other are not read-only" \
      "$got" "/proc /tmp $LISTEN $ORDERS /var/tmp"
    expect c "... and no mount of the kind binfmt_misc is in that list" "$(sudo -n grep -c ' - binfmt_misc ' "/proc/$pid/mountinfo" 2>/dev/null || true)" 0
  else
    fail c "the listener has no process: its own list of mounts could not be read"
  fi

  # The same cage once more, without ProcSubset=pid: what a kernel that does
  # not know that setting gives the listener. /proc/sys shows then, and the
  # unit's second line (InaccessiblePaths=-/proc/sys/fs/binfmt_misc) is what
  # closes the one folder that matters.
  grep -v -x 'ProcSubset=pid' "$WORK/cage.unit" | root_file "$UD/$CAGE"
  sudo -n systemctl daemon-reload
  sudo -n systemctl reset-failed "$CAGE" >/dev/null 2>&1 || true
  sleep 2
  t0=$(now)
  rc=0
  # shellcheck disable=SC2024
  sudo -n systemctl start "$CAGE" >"$LOGS/cage2-start.log" 2>&1 || rc=$?
  sudo -n journalctl --sync >/dev/null 2>&1 || true
  # shellcheck disable=SC2024
  sudo -n journalctl -u "$CAGE" --since "@$t0" --no-pager -o cat >"$LOGS/cage2-inside.log" 2>&1 || true
  if [ "$rc" = 0 ] && grep -q '^CAGE done all is ' "$LOGS/cage2-inside.log"; then
    case "$(cage_get cage2-inside read /proc/sys)" in
      "yes "*) pass c "without ProcSubset=pid the same cage has /proc/sys in its view: that line is what takes it out ($(cage_get cage2-inside read /proc/sys | cut -d' ' -f2-))" ;;
      *) fail c "without ProcSubset=pid the same cage should have /proc/sys in its view (the probe says: $(cage_get cage2-inside read /proc/sys))" ;;
    esac
    got=$(cage_get cage2-inside read /proc/sys/fs/binfmt_misc)
    case $got in
      "no "*) pass c "... and binfmt_misc's folder is still closed there, by the unit's second line (${got#no })" ;;
      *) fail c "... without ProcSubset=pid, binfmt_misc's folder is open in the cage (the probe says: ${got:-nothing})" ;;
    esac
    info c "the mounts of the kind binfmt_misc that this systemd ($(systemctl --version | awk 'NR == 1 { print $2 }')) gives that cage: $(awk '$1 == "CAGE" && $2 == "mount" && $6 == "binfmt_misc" { printf "%s%s(%s)", sep, $3, $5; sep = " " } END { if (!sep) printf "none" }' "$LOGS/cage2-inside.log")"
  else
    fail c "the probe did not run to its end in the cage without ProcSubset=pid (systemctl start: rc $rc): $(grep -v '^CAGE ' "$LOGS/cage2-inside.log" | tail -n 3 | cut -c1-300 | paste -sd'#' -)"
  fi

  sudo -n rm -f "$UD/$CAGE" /tmp/ci-buttons-cage.marker /var/tmp/ci-buttons-cage.marker
  sudo -n systemctl daemon-reload
  sudo -n systemctl reset-failed "$CAGE" >/dev/null 2>&1 || true
}

case_h() {
  local base base0 rc=0 pid0 pid1="" i=0 t0 n0 took got
  echo "== h: the listener's own health"
  base=$(settle)
  base0=$base
  mark_out                       # a stop message is quiet while the mark of an auto_sec run counts
  pid0=$(systemctl show -p MainPID --value "$BTN")
  t0=$(now)
  sudo -n systemctl kill -s KILL "$BTN"
  n0=$(poll_count)
  # RestartSec=5, and then its first question to the fake Telegram.
  while [ "$i" -lt 30 ]; do
    pid1=$(systemctl show -p MainPID --value "$BTN")
    if [ "${pid1:-0}" != 0 ] && [ "$pid1" != "$pid0" ] && [ "$(poll_count)" -gt "$n0" ]; then break; fi
    sleep 1
    i=$((i + 1))
  done
  expect h "the listener is killed: it is running again by itself [after $i s]" "$(systemctl is-active "$BTN")" active
  if [ "${pid1:-0}" != 0 ] && [ "$pid1" != "$pid0" ] && [ "$(poll_count)" -gt "$n0" ]; then
    pass h "... as a new process that asks the pretend Telegram again"
  else fail h "... no new process, or no new question to the pretend Telegram (process $pid0 before, ${pid1:-none} now; questions: $n0 before, $(poll_count) now)"; fi
  expect h "status: the buttons are on" "$(jget buttons_verdict)" on
  # The listener itself can talk to nobody on this server, and no line of
  # its unit runs outside the cage. systemd starts the unit that sends the
  # message (OnFailure= of the listener's unit; OnSuccess= after a stop).
  expect_msg h "... and the stop message names its unit" "$base" \
    "auto_sec: the watcher on $HOST was stopped\. \| Unit: auto-sec-buttons\.service"

  # Stopped on purpose: it stays down. The stop message for this unit was
  # sent a moment ago (one in 10 minutes); the checker is what says it now.
  # The stop comes right after the listener has asked a new question, which
  # the fake Telegram keeps open for 10 s: a listener that waited for the
  # answer would need longer than the 5 s that this check allows.
  settle >/dev/null
  n0=$(poll_count)
  i=0
  while [ "$(poll_count)" = "$n0" ] && [ "$i" -lt 30 ]; do sleep 0.5; i=$((i + 1)); done
  [ "$(poll_count)" != "$n0" ] || info h "the listener asked no new question in 15 s: the stop below does not show that an open question is cut"
  t0=$(now)
  sudo -n systemctl stop "$BTN"
  took=$(( $(now) - t0 ))
  got=$(systemctl show -p Result --value "$BTN" 2>/dev/null)
  if [ "$took" -le 5 ] && [ "$got" = success ]; then
    pass h "stopped with systemctl right after it asked a question that Telegram keeps open for $POLL_OPEN s: it ends at once ($took s, result $got)"
  else fail h "systemctl stop of the listener took $took s and ended with the result '$got' (an open question to Telegram must be cut at once)"; fi
  expect h "auto-sec-detect status: the buttons are dead, login alerts are not" "$(jget buttons_verdict) $(jget verdict)" "dead on"
  got=$(jget buttons_line)
  if printf '%s\n' "$got" | grep -Eq '^DEAD \(the listener of the buttons is not running \(auto-sec-buttons\.service: inactive\)\)'; then
    pass h "... its line for the buttons: DEAD (the listener of the buttons is not running)"
  else fail h "... its line for the buttons says: $got"; fi
  detect status >"$LOGS/status-dead.log" 2>&1 || rc=$?
  expect h "... and status still ends with exit code 0: no alert is lost while the listener is down" "$rc" 0
  log_has h status-dead "buttons:       DEAD (the listener of the buttons is not running (auto-sec-buttons.service: inactive))" \
    "... and its plain text says DEAD too, not on"
  info h "status in plain text then says: $(grep -E '^(buttons|listener|problem):' "$LOGS/status-dead.log" | tr -s ' ' | paste -sd'#' -)"
  mark_out
  sudo -n systemctl start auto-sec-check.service || true
  # (Looked for since before the kill: the checker's own timer can have run
  # in the 5 seconds the killed listener was down, and a problem that it
  # has said is not said again within the hour.)
  expect_msg h "the checker's message names the unit" "$base0" \
    "auto_sec detection problem: $HOST \| .*- the listener of the buttons is not running \(auto-sec-buttons\.service: [a-z-]+\).*repeats every hour"
  rc=0
  dplay h-fix -e detection_test_alert=false || rc=$?
  expect h "the next run: rc" "$rc" 0
  log_has h h-fix "$N_DEAD" "its plan says that the buttons are DEAD (W08-2)"
  plan_has h h-fix "$P_START_BTN_AGAIN" "... and that it starts the listener again"
  expect h "the listener is active again, and the status says that the buttons are on" "$(systemctl is-active "$BTN") $(jget buttons_verdict)" "active on"
  base=$(settle)
  mark_out
  sudo -n systemctl start auto-sec-check.service || true
  expect_msg h "the checker says that it works again" "$base" "auto_sec detection is working again on $HOST"
}

# One "Not me", from the login to the result: a login of a test account
# from the test's own address that stays open, its alert with the button,
# (a press by an account that may not press,) the two taps, and what the
# acting program did: the session, the key file, the address, the message,
# its own list. Returns 0 when the button was pressed; NM_CODE is its code.
notme_press() { # case account key-file fingerprint key-file-on-the-server stranger(yes|"")
  local c=$1 user=$2 key=$3 fp=$4 file=$5 base mid code label ses leader rhost stamp res i=0 rc=0 got b64 file_re said end
  NM_CODE=""
  file_re=${file//./\\.}
  b64=$(awk '{print $2}' "$key.pub")
  # shellcheck disable=SC2024  # the output goes to this user's work folder
  if ! sudo -n cat "$file" >"$WORK/before.$user" 2>/dev/null; then
    fail "$c" "the key file $file of $user cannot be read"
    return 1
  fi
  NM_OWN=$(sudo -n stat -c '%a %U %G' "$file")
  base=$(settle)
  login_open "$key" "$user"
  if ! expect_msg "$c" "a real SSH login of $user with its key, from $ADDR: the login alert names the account, the key and the address, and says that it has buttons" "$base" \
       "$user logged in over SSH with a key \(ED25519 SHA256:.*from: $ADDR_RE .*Buttons work for 24 hours\.\$" "$fp"; then
    info "$c" "what ssh said: $(tail -n 2 "$LOGS/login-$user.err" 2>/dev/null | cut -c1-200 | paste -sd' ' -)"
    login_close
    return 1
  fi
  read -r mid code label < <(under "$base" "$user logged in over SSH with a key .*from: $ADDR_RE ")
  expect "$c" "... one button is under it" "$label" "Not me"
  if [[ ! $code =~ ^[0-9a-f]{32}$ ]]; then
    fail "$c" "... there is no button to press under that alert"
    login_close
    return 1
  fi
  NM_CODE=$code
  read -r ses leader rhost < <(ssh_sessions "$user" | tail -n 1)
  expect "$c" "the sender wrote down what the button would do, from the server's own facts: the kind, the account, the address, how the login was made, the key" \
    "$(rjson "$ACTIONS/$code.json" kind) $(rjson "$ACTIONS/$code.json" user) $(rjson "$ACTIONS/$code.json" rhost) $(rjson "$ACTIONS/$code.json" method) $(rjson "$ACTIONS/$code.json" fp)" \
    "not_me $user $ADDR publickey $fp"
  expect "$c" "... and the process that opened the login's session, which is the one systemd-logind names as that session's leader" \
    "$(rjson "$ACTIONS/$code.json" pid)" "${leader:-(logind lists no open SSH session of $user)}"
  expect "$c" "... that session is open, from $ADDR" "${rhost:-none}" "$ADDR"

  if [ -n "$6" ] && [ -n "$HEARS" ]; then
    stamp=$(act_stamp)
    tap "$c" "a press by a Telegram account that may not press: it is told so, with its own number" "$STRANGER" "$mid" "a:$code" \
      "(as an alert) This Telegram account may not press auto_sec's buttons on $HOST. Its number is $STRANGER." || true
    sleep 2
    expect "$c" "... no order was written, the acting program was not started, and the login is still open" \
      "$(orders_waiting) $(if [ "$(act_stamp)" = "$stamp" ]; then echo not-started; else echo started; fi) $(sessions_of "$user")" "0 not-started 1"
  fi

  stamp=$(act_stamp)
  NM_T=$(now)
  two_taps "$c" "Not me" "$mid" "$code"
  res=$(act_done "$stamp") || true
  expect "$c" "$APATH started the acting program for that order (nothing else starts it), and it ended well" "$res" "ExecMainStatus=0 Result=success"
  expect "$c" "... the order is taken: the folder of the orders is empty again" "$(orders_waiting)" 0

  while kill -0 "$LOGIN_SSH" 2>/dev/null && [ "$i" -lt 20 ]; do sleep 1; i=$((i + 1)); done
  if kill -0 "$LOGIN_SSH" 2>/dev/null; then
    fail "$c" "the login's own ssh is still connected $i s after the press (the session was not ended)"
  else
    wait "$LOGIN_SSH" 2>/dev/null || rc=$?
    pass "$c" "the login is over: the server cut its ssh off (exit code $rc) [after $i s]"
    LOGIN_SSH=""
  fi
  i=0
  while [ "$(sessions_of "$user")" != 0 ] && [ "$i" -lt 10 ]; do sleep 1; i=$((i + 1)); done
  expect "$c" "... and systemd-logind has no open SSH session of $user any more" "$(sessions_of "$user")" 0
  login_close

  expect "$c" "the key's line is a comment now, in the key file that the SSH server names for $user (sshd -T): locked lines, lines that still log in" \
    "$(locked_lines "$file" "$code" "$b64") $(open_lines "$file" "$b64")" "1 0"
  expect "$c" "... every other byte of that file is as it was, and so are its mode and its owner" \
    "$(if sudo -n sed 's/^# auto_sec locked this key ([^)]*): //' "$file" | cmp -s - "$WORK/before.$user"; then echo same; else echo differs; fi) $(sudo -n stat -c '%a %U %G' "$file")" \
    "same $NM_OWN"
  rc=0
  ssh_user "$key" "$user" || rc=$?
  if [ "$rc" != 0 ] && grep -q 'Permission denied' "$LOGS/ssh-last.err"; then
    pass "$c" "a new login with that key is refused by the SSH server (tried from 127.0.0.1, which is not blocked): Permission denied"
  else fail "$c" "a new login with the locked key: ssh ended with $rc and said: $(ssh_said)"; fi

  if [ -n "$F2B" ]; then
    expect "$c" "the address is in fail2ban's list of the jail sshd" "$(banned | grep -c -x -F -- "$ADDR")" 1
    got=$(knock "$ADDR")
    case $got in
      closed:*) pass "$c" "... and it is really blocked: a connection from $ADDR to the SSH port is turned away ($got)" ;;
      *) fail "$c" "... the address is in fail2ban's list, but a connection from $ADDR to the SSH port still gets through ($got)" ;;
    esac
    expect "$c" "... 127.0.0.1, where the run itself comes from, is not blocked" "$(knock 127.0.0.1 | cut -c1-12)" "open: SSH-2."
    expect "$c" "... and nothing was added to ufw: no file of ufw names the address" "$(sudo -n grep -r -l -F -- "$ADDR" /etc/ufw 2>/dev/null | wc -l | tr -d ' ')" 0
    end="- The address $ADDR_RE is blocked for a while \(fail2ban, jail sshd\)\. \| To put the key and the address back: auto-sec-act undo ${code:0:8} \(as root on the server\)\$"
  else
    info "$c" "fail2ban's jail sshd is not active on this runner: no address can be blocked, and the result message must say so"
    end="- The address $ADDR_RE was NOT blocked: fail2ban's jail sshd is not active\. \| To put the key back: auto-sec-act undo ${code:0:8} \(as root on the server\)\$"
  fi

  said="^auto_sec: $HOST \| \"Not me\" was pressed for the SSH login of $user from $ADDR_RE \([0-9:]+ UTC\)\. \| Pressed by Lab \(Telegram account $OWNER\) at 20[0-9-]+ [0-9:]+ UTC\. \| "
  if expect_msg "$c" "the result message: what was pressed, for which login, by which account and when" "$base" "$said"; then
    expect_msg "$c" "... the login was ended, with the number of its session" "$base" "${said}- The login was ended \(session ${ses:-[0-9c]+}\)\. \| " "" 5 || true
    expect_msg "$c" "... the key was locked, in that file" "$base" "${said}.*- The key was locked: 1 line in $file_re\. \| " "" 5 || true
    expect_msg "$c" "... no key of the account is left: said in one plain sentence" "$base" \
      "${said}.*- No key that can log in as $user is left in its key files: if this locked you out, your provider's console is the way in\. \| " "" 5 || true
    expect_msg "$c" "... what happened to the address, and how to put things back" "$base" "${said}.*$end" "" 5 || true
  fi
  act list >"$LOGS/act-list-$user.log" 2>&1 || true
  if grep -E -q "^  20[0-9-]+ [0-9:]+ UTC  ${code:0:8}  not_me  by $OWNER  The login was ended " "$LOGS/act-list-$user.log"; then
    pass "$c" "auto-sec-act list shows what the button did: the time, the code, the kind, who pressed and the outcome"
  else fail "$c" "auto-sec-act list has no line for the button ${code:0:8} (see act-list-$user.log)"; fi
  if grep -E -q "^  ${code:0:8}  20[0-9-]+ [0-9:]+ UTC  1 line in $file_re${F2B:+; the block of $ADDR_RE}\$" "$LOGS/act-list-$user.log"; then
    pass "$c" "... and what can be put back: the key line${F2B:+ and the block of the address}"
  else fail "$c" "auto-sec-act list does not show what can be put back for ${code:0:8} (see act-list-$user.log)"; fi
  if [ -n "$HEARS" ]; then
    tap "$c" "a button works once: a tap on it afterwards is told so" "$OWNER" "$mid" "a:$code" "This button no longer works." || true
  fi
  return 0
}
notme_undo() { # case account key-file fingerprint key-file-on-the-server: `auto-sec-act undo` for the button that notme_press pressed
  local c=$1 user=$2 key=$3 file=$5 code=$NM_CODE rc=0 got
  act undo "${code:0:8}" >"$LOGS/act-undo-$user.log" 2>&1 || rc=$?
  expect "$c" "auto-sec-act undo ${code:0:8}, typed as root on the server: exit code" "$rc" 0
  log_has "$c" "act-undo-$user" "1 line of $user put back in $file: the key can log in again." "... it says that the key line is back"
  expect "$c" "... the key file is byte for byte what it was before the press, with its mode and its owner" \
    "$(if sudo -n cmp -s "$file" "$WORK/before.$user"; then echo same; else echo differs; fi) $(sudo -n stat -c '%a %U %G' "$file")" "same $NM_OWN"
  if [ -n "$F2B" ]; then
    log_has "$c" "act-undo-$user" "The block of $ADDR was taken off (fail2ban, jail sshd)." "... and that the block of the address was taken off"
    expect "$c" "... the address is out of fail2ban's list" "$(banned | grep -c -x -F -- "$ADDR")" 0
    got=$(knock "$ADDR")
    case $got in
      open:*) pass "$c" "... and a connection from $ADDR to the SSH port gets through again ($got)" ;;
      *) fail "$c" "... a connection from $ADDR to the SSH port is still turned away ($got)" ;;
    esac
  fi
  rc=0
  ssh_from "$key" "$user" || rc=$?
  if [ "$rc" = 0 ]; then pass "$c" "the login with that key works again, from $ADDR"
  else fail "$c" "the login with that key, from $ADDR, after the undo: ssh ended with $rc and said: $(ssh_said)"; fi
  act list >"$LOGS/act-list-$user-after.log" 2>&1 || true
  expect "$c" "auto-sec-act list no longer offers that button for an undo, and notes the undo itself" \
    "$(sed -n '/^What can be put back/,$p' "$LOGS/act-list-$user-after.log" | grep -c "^  ${code:0:8}  ") $(grep -c -E "^  20[0-9-]+ [0-9:]+ UTC  ${code:0:8}  undo  by root on the server  " "$LOGS/act-list-$user-after.log")" "0 1"
}

case_n() {
  local rc=0 base t0 got pid pos refd='[0-9]' file=/home/$U_NOTME/.ssh/authorized_keys
  echo "== n: \"Not me\", for real"
  # Role 03 first, as on a server that auto_sec looks after: it takes
  # fail2ban into its care (its own file with the values of the jail sshd,
  # one reload). The run after the real block must then find no change.
  if [ -n "$F2B" ]; then
    fwplay n-role03-first || rc=$?
    expect n "role 03 takes fail2ban into its care (site.yml --tags firewall, fail2ban_hardening_enabled: true): rc" "$rc" 0
    if [ "$rc" = 0 ] && f2b status sshd >/dev/null 2>&1; then ROLE03=yes
    else info n "after that run fail2ban's jail sshd is $(if f2b status sshd >/dev/null 2>&1; then echo active; else echo NOT active; fi): role 03's second run is not looked at"; fi
    if ! f2b status sshd >/dev/null 2>&1; then
      F2B=""
      fail n "fail2ban's jail sshd is not active any more after role 03's run: \"Not me\" is tested without a block of the address"
    fi
  fi

  # --- the first round: the key is in the account's home; with the watcher
  # The watcher must be "loud" here: a key that comes back by an undo must
  # be told in a note at once, and a truly new key would be an alert.
  loud_wait n
  got=$(key_patterns "$U_NOTME")
  case " $got " in
    *" .ssh/authorized_keys "*) pass n "for $U_NOTME the SSH server names the usual key file in the account's home (sshd -T: $got)" ;;
    *) fail n "for $U_NOTME the SSH server does not name .ssh/authorized_keys in the account's home (sshd -T: ${got:-no answer})" ;;
  esac
  expect n "the watcher knows the key of $U_NOTME in $file (its last look at the places)" "$(key_known "$file" "$FP_NOTME")" 1
  if notme_press n "$U_NOTME" "$KEYS/notme" "$FP_NOTME" "$file" yes; then
    # undo comes after the watcher has seen the key gone: only then is the
    # key that comes back something it has to judge.
    if seen_gone "$file" "$FP_NOTME"; then pass n "the watcher's next look no longer finds that key in the file"
    else fail n "the watcher still lists that key $(( $(now) - NM_T )) s after it was locked: $(places_view)"; fi
    base=$(settle)
    t0=$(now)
    notme_undo n "$U_NOTME" "$KEYS/notme" "$FP_NOTME" "$file"
    expect_msg n "the watcher files the key that undo put back under auto_sec's own changes: one note says so, at its next look" "$base" \
      "^auto_sec: $HOST \| Watched places changed while auto_sec itself was at work \(.*one of its buttons\): \| .*- auto_sec's buttons put a key back \(undo\): " \
      "$U_NOTME can log in again with ED25519 $FP_NOTME in $file" $(( PLACES_EVERY + 30 )) \
      || info n "$(( $(now) - t0 )) s after the undo the watcher sees it like this: $(places_view)"
    sleep 3
    no_msg n "no 'A new SSH key can log in' alert came for the key that undo put back" "$base" "A new SSH key can log in as $U_NOTME" "$(( $(now) - t0 ))"
  fi

  # --- the second round: the key file is in another place
  expect n "for $U_ELSE the SSH server names a key file in another place (sshd -T, the test's Match block)" "$(key_patterns "$U_ELSE")" "$ELSE_DIR/%u"
  if [ -z "$ELSE_OK" ]; then
    fail n "the SSH server of this runner took no login of $U_ELSE with the key in $ELSE_DIR/$U_ELSE (setup): this round cannot run"
  elif notme_press n "$U_ELSE" "$KEYS/elsewhere" "$FP_ELSE" "$ELSE_DIR/$U_ELSE" ""; then
    if [ -n "$ROLE03" ] && [ -n "$F2B" ]; then
      # With the address really blocked: role 03's own checks again.
      pid=$(systemctl show -p MainPID --value fail2ban.service)
      pos=$(sudo -n stat -c %s /var/log/fail2ban.log 2>/dev/null || echo 0)
      rc=0
      fwplay n-role03-again || rc=$?
      expect n "with the address blocked by the button, role 03 runs again: rc" "$rc" 0
      log_has2 n n-role03-again "03 firewall:" "no effective change, no reload" "... its line of the plan says: no effective change, no reload"
      log_has n n-role03-again "server: 0 files, 0 packages, 0 services (re)started, 0 firewall rules" "... the plan changes nothing on the server"
      got=$(changed_tasks n-role03-again | paste -sd'|' -)
      expect n "... and no task of that run changed anything" "${got:-none}" none
      expect n "... fail2ban is the same process, was not reloaded, and still blocks the address" \
        "$(systemctl show -p MainPID --value fail2ban.service) $(sudo -n tail -c "+$(( pos + 1 ))" /var/log/fail2ban.log 2>/dev/null | grep -c 'Reload') $(banned | grep -c -x -F -- "$ADDR")" "$pid 0 1"
    else
      info n "role 03's second run is not looked at (fail2ban's jail sshd is not there, or role 03's first run did not end well)"
    fi
    notme_undo n "$U_ELSE" "$KEYS/elsewhere" "$FP_ELSE" "$ELSE_DIR/$U_ELSE"
  fi

  # The daily message (asked for now; it also starts a new day of counts).
  [ -z "$HEARS" ] || refd='[1-9]'
  base=$(msg_count)
  sudo -n systemctl start auto-sec-alive.service
  expect_msg n "the daily message counts the buttons that were pressed and the presses that were refused" "$base" \
    "^auto_sec alive: $HOST \| .*- buttons pressed: [1-9][0-9]*; presses that were refused: $refd"
  if ssh_run "$KEYS/admin" true; then pass n "the run's own way in still works: root@127.0.0.1 logs in with the run's key"
  else fail n "root@127.0.0.1 does not log in with the run's key any more"; fi
  QUIET_SEEN=$(now)
}

case_s() {
  local base mid code label stamp res ssh0 got
  echo "== s: \"Stop\", for real"
  if ! webapp_up; then
    fail s "the test's own service does not start as $APP: $(sudo -n journalctl -u "$APP" -n 3 --no-pager -o cat 2>&1 | paste -sd'#' -)"
  else
    expect s "the test's own service runs, listens on 127.0.0.1 only, and starts at boot" \
      "$(systemctl is-active "$APP") $(listens "$APP_PORT") $(systemctl is-enabled "$APP" 2>/dev/null)" "active 127.0.0.1:$APP_PORT enabled"
    # The command sleeps a second first: the watcher reads a command line
    # when it works through the program's start. And the service is given
    # a few seconds first: in one run on Ubuntu 22.04 a request in the
    # service's very first second got no alert (the break-in live test
    # asks a service that is long up).
    sleep 5
    base=$(msg_count)
    hit 'sleep 1; id; uname -a'
    if expect_msg s "the service starts a command line: the break-in alert names the unit, and says that it has buttons" "$base" \
         "^auto_sec break-in alert: $HOST \| The service $APP_RE started a command line: \| .*Buttons work for 24 hours\.\$"; then
      read -r mid code label < <(under "$base" "The service $APP_RE started a command line")
      expect s "... one button is under it" "$label" "Stop $APP"
      if [[ $code =~ ^[0-9a-f]{32}$ ]]; then
        expect s "the sender's record for that button: stop that unit" "$(rjson "$ACTIONS/$code.json" kind) $(rjson "$ACTIONS/$code.json" unit)" "stop_unit $APP"
        if [ -n "$HEARS" ]; then
          tap s "a first tap, and then No" "$OWNER" "$mid" "a:$code" "Press Yes within a minute to do it." || true
          tap s "... the listener answers that nothing was done" "$OWNER" "$mid" "n:$code" "Nothing was done." || true
          expect s "... the first button is back under the message, no order was written, and the service still runs" \
            "$(keyboard_of "$mid") $(orders_waiting) $(systemctl is-active "$APP")" "Stop $APP 0 active"
        fi
        stamp=$(act_stamp)
        two_taps s "Stop $APP" "$mid" "$code"
        res=$(act_done "$stamp") || true
        expect s "$APATH started the acting program for that order, and it ended well" "$res" "ExecMainStatus=0 Result=success"
        expect_msg s "the result message: the service was stopped, it is not disabled, and how to start it again" "$base" \
          "^auto_sec: $HOST \| \"Stop $APP_RE\" was pressed for the service $APP_RE\. \| Pressed by Lab \(Telegram account $OWNER\) at 20[0-9-]+ [0-9:]+ UTC\. \| - $APP_RE was stopped\. It is now: inactive\. \| - It is not disabled\. To start it again: systemctl start $APP_RE\$" || true
        expect s "the service is stopped, for real: not active, nothing listens on its port. And it still starts at boot" \
          "$(systemctl is-active "$APP") $(listens "$APP_PORT" | wc -w | tr -d ' ') $(systemctl is-enabled "$APP" 2>/dev/null)" "inactive 0 enabled"
        got=$(sudo -n grep -c -E "^20[0-9-]+ [0-9:]+ UTC  ${code:0:8}  stop_unit  by $OWNER  $APP_RE was stopped\. " "$ACT/done.log" 2>/dev/null)
        expect s "the acting program's own list has a line for it: the time, the code, the kind, who pressed, the outcome" "$got" 1
      else
        fail s "... there is no button to press under that alert"
      fi
    fi
  fi

  # A record for ssh.service, made by hand in the folder of the records (no
  # alert gets such a button), and the two taps for it. The listener takes
  # the press: it decides nothing about what a button does. The acting
  # program must refuse.
  code=$(new_code)
  ssh0=$(systemctl show -p MainPID -p ActiveEnterTimestampMonotonic ssh.service 2>/dev/null | sort | paste -sd' ' -)
  base=$(settle)
  if hand_record "$code" ssh.service; then
    stamp=$(act_stamp)
    two_taps s "Stop ssh.service" 999999 "$code"
    res=$(act_done "$stamp") || true
    expect s "a record for ssh.service, made by hand, and the two taps for it: the acting program takes the order" "$res" "ExecMainStatus=0 Result=success"
    expect_msg s "... it refuses, and its message says so: auto_sec never stops ssh.service" "$base" \
      "^auto_sec: $HOST \| \"Stop ssh\.service\" was pressed for the service ssh\.service\. \| Pressed by .* \| - auto_sec never stops ssh\.service \(it is on the never-stop list\)\. Nothing was done\.\$" || true
  else
    fail s "the record for ssh.service could not be written into $ACTIONS"
  fi
  expect s "... the SSH server was not touched: the same process, started at the same moment, active" \
    "$(systemctl show -p MainPID -p ActiveEnterTimestampMonotonic ssh.service 2>/dev/null | sort | paste -sd' ' -) $(systemctl is-active ssh.service 2>/dev/null)" "$ssh0 active"
  if [ "$(systemctl is-active ssh.service 2>/dev/null)" != active ]; then
    info s "ssh.service is not active: it is started again here, so that the rest of the test can run"
    sudo -n systemctl start ssh.service || true
  fi
  if ssh_run "$KEYS/admin" true; then pass s "the run's own way in still works: root@127.0.0.1 logs in with the run's key"
  else fail s "root@127.0.0.1 does not log in with the run's key any more"; fi
  QUIET_SEEN=$(now)
}

case_k() {
  local base mid code label stamp res rc=0 lim typ b64 file=/home/$U_KEYS/.ssh/authorized_keys file_re
  local place="^auto_sec break-in alert: $HOST \| Something changed in a place intruders use to come back: \| "
  echo "== k: \"Lock this key\", for real, and two keys that try to hide"
  file_re=${file//./\\.}
  # A new key must be an alert at once here, with its button: so the
  # watcher must be "loud". One new key in one look: with two, no button
  # (nobody could tell which key "this" is).
  loud_wait k
  base=$(settle)
  b64=$(awk '{print $2}' "$KEYS/planted.pub")
  printf '%s\n' "$(cat "$KEYS/planted.pub")" | sudo -n tee -a "$file" >/dev/null
  # Up to 60 s until the watcher's next look, 2 s for the sender.
  if expect_msg k "a new key in the key file of $U_KEYS: the break-in alert names the key and the file, and says that it has buttons" "$base" \
       "${place}.*A new SSH key can log in as $U_KEYS: ED25519 SHA256:.* \(comment: ci-$NAME-planted\) in $file_re .*Buttons work for 24 hours\.\$" "$FP_PLANTED" $(( PLACES_EVERY + 30 )); then
    read -r mid code label < <(under "$base" "A new SSH key can log in as $U_KEYS: ")
    expect k "... one button is under it" "$label" "Lock this key"
    ssh_user "$KEYS/planted" "$U_KEYS" || rc=$?
    expect k "before the press the SSH server takes a login with that key: exit code of ssh" "$rc" 0
    if [[ $code =~ ^[0-9a-f]{32}$ ]]; then
      expect k "the sender's record for that button: lock that key of that account" \
        "$(rjson "$ACTIONS/$code.json" kind) $(rjson "$ACTIONS/$code.json" user) $(rjson "$ACTIONS/$code.json" fp)" "lock_key $U_KEYS $FP_PLANTED"
      stamp=$(act_stamp)
      two_taps k "Lock this key" "$mid" "$code"
      res=$(act_done "$stamp") || true
      expect k "$APATH started the acting program for that order, and it ended well" "$res" "ExecMainStatus=0 Result=success"
      expect_msg k "the result message: the key was locked, in that file, and how to put it back" "$base" \
        "^auto_sec: $HOST \| \"Lock this key\" was pressed for the SSH key SHA256:[^ ]+ of $U_KEYS\. \| Pressed by Lab \(Telegram account $OWNER\) at 20[0-9-]+ [0-9:]+ UTC\. \| - The key was locked: 1 line in $file_re\. \| To put the key back: auto-sec-act undo ${code:0:8} \(as root on the server\)\$" "$FP_PLANTED" || true
      expect k "the line of that key is a comment now, and the account's other key is as it was: locked lines, lines of that key that still log in, lines of the other key" \
        "$(locked_lines "$file" "$code" "$b64") $(open_lines "$file" "$b64") $(open_lines "$file" "$(awk '{print $2}' "$KEYS/base.pub")")" "1 0 1"
      rc=0
      ssh_user "$KEYS/planted" "$U_KEYS" || rc=$?
      if [ "$rc" != 0 ] && grep -q 'Permission denied' "$LOGS/ssh-last.err"; then pass k "a login with the locked key is refused by the SSH server: Permission denied"
      else fail k "a login with the locked key: ssh ended with $rc and said: $(ssh_said)"; fi
      rc=0
      ssh_user "$KEYS/base" "$U_KEYS" || rc=$?
      expect k "... and the account's other key still logs in: exit code of ssh" "$rc" 0
      LOCKED_CODE=$code
    else
      fail k "... there is no button to press under that alert"
    fi
  else
    info k "the watcher sees it like this: $(places_view)"
  fi

  # Two keys that 0.8.1's reader of key files missed (and the SSH server
  # takes): one behind 3000 comment lines, one with a NUL byte right behind
  # it (the line ends there for the SSH server). Both in one look: the
  # alert names both, and has no button.
  base=$(settle)
  read -r typ b64 _ <"$KEYS/nul.pub"
  {
    awk 'BEGIN { for (i = 0; i < 3000; i++) print "# nothing to see here" }'
    cat "$KEYS/far.pub"
    printf '%s %s\0x\n' "$typ" "$b64"
  } | sudo -n tee -a "$file" >/dev/null
  expect k "the key file of $U_KEYS now holds 3000 comment lines in front of one new key, and one NUL byte right behind the other: comment lines, NUL bytes" \
    "$(sudo -n grep -a -c '^# nothing to see here$' "$file") $(sudo -n cat "$file" | tr -d -c '\000' | wc -c | tr -d ' ')" "3000 1"
  rc=0
  ssh_user "$KEYS/far" "$U_KEYS" || rc=$?
  expect k "the SSH server of this runner takes a login with the key behind the 3000 comment lines: exit code of ssh" "$rc" 0
  rc=0
  ssh_user "$KEYS/nul" "$U_KEYS" || rc=$?
  expect k "... and with the key that has a NUL byte right behind it: exit code of ssh" "$rc" 0
  lim=$(( PLACES_EVERY + 30 ))
  expect_msg k "the watcher tells the key behind the comment lines: A new SSH key can log in" "$base" \
    "${place}.*A new SSH key can log in as $U_KEYS: ED25519 SHA256:.* \(comment: ci-$NAME-far\) in $file_re " "$FP_FAR" "$lim" || lim=5
  expect_msg k "... and the key in front of the NUL byte (its line ends there, so it has no comment)" "$base" \
    "${place}.*A new SSH key can log in as $U_KEYS: ED25519 SHA256:.* \(comment: none\) in $file_re " "$FP_NUL" "$lim" || lim=5
  if [ "$lim" = 5 ]; then info k "the watcher sees it like this: $(places_view)"; fi
}

case_x() {
  local rc=0 base t0 n0 code stamp res left file=/home/$U_KEYS/.ssh/authorized_keys
  echo "== x: off, on, out"
  # --- off: detection_buttons: false removes nothing, and switches the buttons off
  base=$(settle)
  t0=$(now)
  dplay x-off -e detection_buttons=false || rc=$?
  expect x "the run with detection_buttons: false: rc" "$rc" 0
  log_has x x-off "$N_FALSE_OFF" "its plan says that the buttons stay, switched off, and how to take them out (N08-17)"
  plan_has2 x x-off "$P_CONF" "$P_CONF_OFF" "... and that the settings are replaced: the buttons are off"
  expect x "nothing is removed: the acting program, the three unit files, the two links and the four folders are there" \
    "$(on_server "$ABIN" "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" "$UD/multi-user.target.wants/$BTN" "$UD/paths.target.wants/$APATH" "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" | wc -w | tr -d ' ')" 10
  expect x "the listener's unit and the unit that starts the acting program are still active" "$(units_active "$BTN $APATH")" 2
  expect x "the settings say buttons = false" "$(sudo -n grep -c -x 'buttons = false' "$CONF")" 1
  expect x "auto-sec-detect status: the buttons are off, login alerts and the watcher are on" "$(jget buttons_verdict) $(jget verdict) $(jget breakin_verdict)" "off on on"
  if sudo -n journalctl -u "$BTN" --since "@$t0" --no-pager -o cat 2>/dev/null | grep -Fq "buttons are off (buttons = false in $CONF): Telegram is not asked"; then
    pass x "the listener's journal says that Telegram is not asked"
  else
    fail x "the listener's journal does not say that Telegram is not asked: $(sudo -n journalctl -u "$BTN" --since "@$t0" --no-pager -o cat 2>/dev/null | tail -n 3 | cut -c1-300 | paste -sd'#' -)"
  fi
  n0=$(poll_count)
  t0=$(now)
  base=$(settle)
  ssh_user "$KEYS/base" "$U_KEYS" || fail x "the login of $U_KEYS failed ($(ssh_said))"
  expect_msg x "a login alert still comes" "$base" "$U_KEYS logged in over SSH with a key \(ED25519 SHA256:.*from: 127\.0\.0\.1 " "$FP_BASE" || true
  expect x "... and it has no button, and no line about buttons" \
    "$(under "$base" "$U_KEYS logged in over SSH with a key" | cut -d' ' -f2-) $(count_msgs "$base" 'Buttons work for 24 hours')" "- - 0"

  # A press that the listener takes in the seconds before a run switches the
  # buttons off cannot be made on purpose. So an order is written by hand,
  # as the listener would have written it a moment before.
  code=$(new_code)
  base=$(settle)
  stamp=$(act_stamp)
  hand_order "$code" "$OWNER" || fail x "the order could not be written into $ORDERS"
  res=$(act_done "$stamp") || true
  expect x "an order written by hand while the buttons are off: $APATH still starts the acting program, and it ends well" "$res" "ExecMainStatus=0 Result=success"
  expect_msg x "... its message says that the buttons are switched off on this server, and that nothing was done" "$base" \
    "^auto_sec: $HOST \| A button was pressed, but the buttons are switched off on this server\. Nothing was done\. \| Pressed by Lab \(Telegram account $OWNER\) at 20[0-9-]+ [0-9:]+ UTC\.\$" || true
  expect x "... the order is gone, and the acting program's own list says why nothing was done" \
    "$(orders_waiting) $(sudo -n grep -c -E "^20[0-9-]+ [0-9:]+ UTC  ${code:0:8}  -  by $OWNER  nothing done: buttons are off on this server\$" "$ACT/done.log" 2>/dev/null)" "0 1"
  wait_until $(( t0 + POLL_OPEN + 5 ))
  expect x "the listener asked the pretend Telegram nothing since that run ($(( $(now) - t0 )) s): questions before, now" "$(poll_count)" "$n0"

  # --- on again
  rc=0
  dplay x-on || rc=$?
  expect x "the run with detection_buttons: true again: rc" "$rc" 0
  expect x "... the settings say buttons = true, and the status says that the buttons are on" \
    "$(sudo -n grep -c -x 'buttons = true' "$CONF") $(jget buttons_verdict)" "1 on"
  t0=$(now)
  while [ "$(poll_count)" -le "$n0" ] && [ $(( $(now) - t0 )) -lt 20 ]; do sleep 1; done
  if [ "$(poll_count)" -gt "$n0" ]; then pass x "... and the listener asks the pretend Telegram again"
  else fail x "... the listener asked the pretend Telegram nothing in 20 s"; fi

  # --- out: the buttons alone
  collect before-buttons-out
  pam_sums >"$WORK/pam.before-out"
  base=$(settle)
  rc=0
  dplay x-out -e detection_buttons=false -e detection_buttons_remove=true || rc=$?
  expect x "the run with -e detection_buttons_remove=true: rc" "$rc" 0
  plan_has x x-out "$P_RM_BTN" "its plan lists the listener's unit, which is stopped first"
  plan_has x x-out "$P_RM_APATH" "... the unit that starts the acting program"
  plan_has x x-out "$P_RM_AJOB" "... the acting program's own unit, after an order it is working on"
  plan_has x x-out "$P_RM_ABIN" "... the acting program"
  plan_has x x-out "$P_RM_FILES" "... the buttons' own files in their four folders, the sender's list of the last logins, and the folders"
  plan_has2 x x-out "$P_CONF" "$P_CONF_OFF" "... and the settings, written again without the buttons"
  log_has x x-out "$N_UNDO_STAYS" "its notes say that what a button did stays as it is (N08-16)"
  log_lacks x x-out "$P_PAM_A" "no PAM change is planned: no line is added"
  log_lacks x x-out "$P_PAM_C" "... and none is taken out"
  expect x "... and no PAM file was touched" "$(pam_sums | sha256sum)" "$(sha256sum <"$WORK/pam.before-out")"
  expect x "the three units are gone: no unit file, no link, and systemd does not know them any more" \
    "$(on_server "$UD/$BTN" "$UD/$APATH" "$UD/$AJOB" "$UD/multi-user.target.wants/$BTN" "$UD/paths.target.wants/$APATH")$(systemctl show -p LoadState --value "$BTN" "$APATH" "$AJOB" 2>/dev/null | grep . | sort -u | paste -sd' ' -)" "not-found"
  expect x "... none of them is active, and no unit of auto_sec is failed" "$(units_active "$BTN $APATH $AJOB") $(failed_units)" "0 0"
  expect x "the acting program, the four folders and the list of the last logins are gone" \
    "$(on_server "$ABIN" "$ORDERS" "$LISTEN" "$ACTIONS" "$ACT" "$STATE/logins.json")" ""
  expect x "the settings say buttons = false" "$(sudo -n grep -c -x 'buttons = false' "$CONF")" 1
  if [ -n "$LOCKED_CODE" ]; then
    expect x "the key line that a button locked (part k) is still locked: locked lines, lines of that key that log in" \
      "$(locked_lines "$file" "$LOCKED_CODE" "$(awk '{print $2}' "$KEYS/planted.pub")") $(open_lines "$file" "$(awk '{print $2}' "$KEYS/planted.pub")")" "1 0"
  else
    info x "no button locked a key in this run (part k): whether a locked key stays locked is not looked at"
  fi
  expect x "the six units of the login alerts and the break-in alerts are active" "$(units_active "$UNITS08")" 6
  expect x "auto-sec-detect status: login alerts on, the watcher on, the buttons off" "$(jget verdict) $(jget breakin_verdict) $(jget buttons_verdict)" "on on off"
  no_msg x "the units of the buttons that the run stopped sent no 'was stopped' message" "$base" 'the watcher on .* was stopped' "$(( $(now) - QUIET_SEEN ))"
  base=$(settle)
  ssh_user "$KEYS/base" "$U_KEYS" || fail x "the login of $U_KEYS failed ($(ssh_said))"
  expect_msg x "login alerts still work" "$base" "$U_KEYS logged in over SSH with a key \(ED25519 SHA256:.*from: 127\.0\.0\.1 " "$FP_BASE" || true
  if webapp_up; then
    base=$(msg_count)
    hit 'cp /usr/bin/sleep /tmp/ci-btn-prog && /tmp/ci-btn-prog 1'
    expect_msg x "break-in alerts still work: the test's service runs a program from /tmp" "$base" \
      "^auto_sec break-in alert: $HOST \| The service $APP_RE ran a program from /tmp: \| - [^|]*/tmp/ci-btn-prog" || true
    expect x "... and that alert has no button" "$(under "$base" "The service $APP_RE ran a program from /tmp" | cut -d' ' -f2-)" "- -"
  else
    fail x "the test's own service does not start as $APP: no break-in alert can be asked for"
  fi

  # --- out: everything
  base=$(settle)
  rc=0
  dplay x-remove -e detection_enabled=false -e detection_breakin=false -e detection_buttons=false -e detection_remove=true || rc=$?
  expect x "the run with -e detection_remove=true: rc" "$rc" 0
  expect_msg x "one last message says that login alerts were taken out" "$base" \
    "auto_sec: login alerts are being taken out of $HOST by an auto_sec run" || true
  expect x "no unit is active" "$(units_active "$UNITS08 $BTN $APATH $AJOB")" 0
  # (what stays, as the removal says: role 02's automatic undo and its boot unit)
  left=$(sudo -n sh -c "ls -d $BIN /usr/local/sbin/auto-sec-login-hook $BBIN $ABIN /etc/auto-sec /var/spool/auto-sec $STATE $BSTATE $ACT \
    $UD/auto-sec-alert.* $UD/auto-sec-login-watch.service $UD/auto-sec-alive.* $UD/auto-sec-check.* $UD/auto-sec-notify@.service \
    $UD/$WUNIT $UD/auto-sec-act.* $UD/$BTN $UD/*.wants/auto-sec-a* $UD/*.wants/auto-sec-login-watch.service \
    $UD/*.wants/auto-sec-check.timer $UD/*.wants/$WUNIT $UD/*.wants/$BTN $PROFILE 2>/dev/null" | paste -sd' ' -)
  expect x "nothing of auto_sec's detection is left" "$left" ""
  expect x "no failed unit of auto_sec is left" "$(failed_units)" 0
}

run_part() { # letter: one part; when one of its checks failed, the server's state is kept in the logs
  local before=$FAILS t0
  t0=$(now)
  case $1 in
    u) case_u ;;
    a) case_a ;;
    c) case_c ;;
    h) case_h ;;
    n) case_n ;;
    s) case_s ;;
    k) case_k ;;
    x) case_x ;;
  esac
  info "$1" "this part took $(( $(now) - t0 )) s"
  [ "$FAILS" -eq "$before" ] || collect "after-$1"
}

setup
for p in u a c h n s k x; do
  want "$p" || continue
  run_part "$p"
  if [ "$p" = a ] && { [ "$(systemctl is-active auto-sec-alert.service 2>/dev/null)" != active ] || [ -z "$(on_server "$ABIN")" ]; }; then
    fail a "after the install the sender does not run, or the acting program is not there: the parts after this one need both and were not run"
    break
  fi
done
collect end
# The address and the line for the SSH server go, and the run's own way in
# must still be there.
teardown
sleep 1
expect end "the test's address is off the loopback device again, and its line is out of the SSH server's settings" \
  "$(ip -o addr show dev lo 2>/dev/null | grep -c -F -- "$ADDR/") $(there "$DROPIN")" "0 absent"
if ssh_run "$KEYS/admin" true; then pass end "root@127.0.0.1 still logs in with the run's key"
else fail end "root@127.0.0.1 does not log in with the run's key any more"; fi
info end "messages in the sink: $(msg_count); presses handed to the listener: $UPD; fail2ban: $(if [ -n "$F2B" ]; then echo "\"Not me\" was tested with a real block of $ADDR"; else echo "NOT there, no block of an address was tested"; fi)"
finish
