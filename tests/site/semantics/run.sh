#!/usr/bin/env bash
# site-semantics: site.yml's run-wide checks and the run plan (roles/00-plan),
# without root and without a server, on the current ansible-core and on 2.16
# (--ansible, repeatable).
#
#   s*  site.yml against hosts in TEST-NET-1 (192.0.2.0/24, RFC 5737), where
#       nothing answers: what refuses BEFORE the first connection (no
#       UNREACHABLE in the log), and where the first connection happens
#       s1  three hosts, no -l: R00-2 (s1b: an empty -l, "" or ",")
#       s2  -e autosec_confirm_hosts with the wrong count: R00-2
#       s3  -l h1: no R00-2; the first connection is pre-task 3 (R00-3)
#       s4  -e autosec_confirm_hosts=3: h1 unreachable (s4b: refused), h2 and h3
#           are never touched (serial 1, max_fail_percentage 0)
#       s5-s7  autosec_server missing, yes (a YAML boolean), New: R00-1
#       s8-s9  existing, new: the variable checks pass
#       s10-s13  a bad autosec_approve, autosec_serial, firewall_state or
#           cve_watch_hour stops at pre-task 2 (no connection)
#       s14 old detector variables (watcher_mode) do not stop a run
#       s15-s17  login alerts (role 08): no Telegram token (R08-1),
#           detection_remove with detection_enabled (R08-2) or root as a
#           quiet account stops at pre-task 2 (no connection); with a
#           token the checks pass
#       s18-s20  break-in alerts (role 08): detection_breakin without
#           detection_enabled (R08-9), detection_breakin_remove with
#           detection_breakin (R08-10) or a bad learning time stops at
#           pre-task 2 (no connection); with login alerts on the checks
#           pass
#       s21-s24  the buttons (role 08, 0.9): detection_buttons without
#           detection_enabled (R08-11), detection_buttons_remove with
#           detection_buttons (R08-12), an account that is no number
#           (R08-13), a key that is no fingerprint (R08-14) or a service
#           that is no unit name (R08-15) stops at pre-task 2 (no
#           connection); with login alerts on the checks pass
#       s25-s30  the way back out of the cage (role 12, -e cage_remove):
#           a bad shape or a name twice, all with cage_enabled true, a
#           name that is not in cage_sites, an empty cage_sites, a bad
#           entry (checked also with cage_enabled false), or tags that
#           leave the cage out stop at pre-task 2 with R12-9 (no
#           connection); all with cage_enabled false and --tags cage
#           passes
#       s31-s36  the cage's settings (role 12, vars.yml): cage_enabled or
#           cage_log_refused_calls that is not true or false, or a
#           cage_sites that is a word (s31); cage_enabled true with an
#           empty cage_sites (s32); one entry per message, each wrong in
#           one way, two runs (s33a-b); the wrong pairs: a name twice, two
#           apps with one account, a dir inside another app's dir (s34):
#           each stops at pre-task 2 (no connection) and shows the
#           message; cage_enabled false: the entries are not checked (s35);
#           one entry with every field, all right, passes (s36)
#   p*  the plan summary (tests/site/semantics/plan.yml) with fixture facts
#       p1  the canary: every line, "no change", no approval needed
#       p2-p5  same input: same id; a changed note: same id; a changed item
#           or another host: another id; a package no role lists (p4c-d):
#           approval needed and another id
#       p6-p12  approval: plan only, R00-4, R00-5, the right id, a list of
#           ids, --check, autosec_require_approval false
#       p13 a configured layer without a plan: NO PLAN, approval needed
#       p14 an item that breaks the contract: refused as a bug
#       p15-p16 not selected by --tags; ssh_hardening_enabled false
#       p17-p18 a note of role 01 (N01-R1, N01-R2): shown, not part of the
#           id, no approval needed; not shown when the tags leave role 01 out
#       p19 a boot link (do: enable) is "set to start at boot" in the
#           totals, not a service (re)started
#       x1  the canary's plan id is the same on every ansible-core
#   q*  role 02's plan lines (plan02.yml, a fake getent): keys present or
#       missing, deploy's key after role 01 creates it, a linked ~/.ssh, the
#       drop-in's lines from your values, comments only, the stock-file
#       migration, role 02 not selected
#   d*  the defaults that follow autosec_server (group_vars/all.yml), and
#       fail2ban_slow_scanners, login alerts, break-in alerts and the
#       buttons, which are off with both
#   t*  tests/site/semantics/static.py on the repository, and on a copy
#       with one planted violation per check (each must FAIL)
# Usage: tests/site/semantics/run.sh [--ansible PLAYBOOK]... [--keep]
# Each check is a condition followed by `ok "<what>" $?`: $? is meant to be
# the condition's status.
# shellcheck disable=SC2319
set -u -o pipefail
export LC_ALL=C.UTF-8
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
PY=${PYTHON:-python3}
ANSIBLES=()
KEEP=0
die() { echo "ERROR: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case $1 in
    --ansible) [ $# -ge 2 ] || die "--ansible needs a path"; ANSIBLES+=("$2"); shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ ${#ANSIBLES[@]} -gt 0 ] || ANSIBLES=("$(command -v ansible-playbook)") || die "no ansible-playbook"
"$PY" -c 'import yaml' 2>/dev/null || die "$PY cannot import yaml (set PYTHON=...)"
W=$(mktemp -d "${TMPDIR:-/tmp}/site-semantics.XXXXXX") || die "mktemp failed"
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $W" || rm -rf "$W"' EXIT

pass=0; fail=0
ok() { if [ "$2" = 0 ]; then echo "PASS  $1"; pass=$((pass + 1)); else echo "FAIL  $1"; fail=$((fail + 1)); fi; }
has() { grep -Fq -- "$2" "$1"; }

export ANSIBLE_NOCOLOR=1 ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
  ANSIBLE_DEPRECATION_WARNINGS=False ANSIBLE_INVENTORY_UNPARSED_FAILED=1 ANSIBLE_HOST_KEY_CHECKING=False \
  ANSIBLE_RETRY_FILES_ENABLED=False

site() { # log inventory args...: site.yml from the repository root; prints rc
  local log=$1 inv=$2 rc=0
  shift 2
  (cd "$ROOT" && "$PB" -i "$HERE/$inv" site.yml "$@") >"$log" 2>&1 || rc=$?
  echo "$rc"
}
plan() { # name host args...: the plan lab; prints rc, writes $W/<tag>-<name>.json
  local name=$1 host=$2 rc=0
  shift 2
  rm -f "$W/$tag-$name.json"
  (cd "$HERE" && ANSIBLE_ROLES_PATH="$ROOT/roles" "$PB" -i "$host," -c local plan.yml \
    -e "lab_out=$W/$tag-$name.json" "$@") >"$W/$tag-$name.log" 2>&1 || rc=$?
  echo "$rc"
}
js() { # file python-expression on d: prints the value
  "$PY" -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null
}
first_connect_task() { # log: the TASK line right before the first UNREACHABLE
  awk '/^TASK \[/ { t = $0 } /UNREACHABLE/ { print t; exit }' "$1"
}

# getent for the q cases: the lab accounts that have a folder under
# $LAB_HOME, and nobody else.
mkdir -p "$W/stub"
cat >"$W/stub/getent" <<'EOF'
#!/bin/sh
# lab stub: passwd entries for the lab accounts only
[ "$1" = passwd ] || exit 2
case $2 in
  labadmin|deploy) [ -d "$LAB_HOME/$2" ] || exit 2; printf '%s:x:4242:4242::%s:/bin/bash\n' "$2" "$LAB_HOME/$2" ;;
  *) exit 2 ;;
esac
EOF
chmod 755 "$W/stub/getent"

for PB in "${ANSIBLES[@]}"; do
  tag=$(basename "$(dirname "$(dirname "$PB")")")
  ver=$("$PB" --version 2>/dev/null | head -n 1)
  echo "== $tag: $ver"

  # --- s: site.yml before the first connection ---------------------------------
  L=$W/$tag-s1.log; rc=$(site "$L" three.yml)
  [ "$rc" != 0 ] && has "$L" "[R00-2]" && ! has "$L" UNREACHABLE; ok "$tag s1: three hosts without -l: R00-2, no connection" $?
  # An empty -l limits nothing in Ansible (an unset shell variable: -l "$SERVER").
  for lim in '' ',' ' , '; do
    L=$W/$tag-s1b.log; rc=$(site "$L" three.yml -l "$lim")
    [ "$rc" != 0 ] && has "$L" "[R00-2]" && ! has "$L" UNREACHABLE; ok "$tag s1b: -l '$lim' counts as no -l: R00-2, no connection" $?
  done
  L=$W/$tag-s2.log; rc=$(site "$L" three.yml -e autosec_confirm_hosts=2)
  [ "$rc" != 0 ] && has "$L" "[R00-2]" && has "$L" "autosec_confirm_hosts=3" && ! has "$L" UNREACHABLE
  ok "$tag s2: the wrong confirmed count: R00-2, no connection" $?
  L=$W/$tag-s3.log; rc=$(site "$L" three.yml -l h1)
  [ "$rc" != 0 ] && ! has "$L" "[R00-2]" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s3: -l h1 passes the guard and the variable checks; first connection at R00-3" $?
  L=$W/$tag-s4.log; rc=$(site "$L" three.yml -e autosec_confirm_hosts=3)
  [ "$rc" != 0 ] && ! has "$L" "[R00-2]" && grep -q 'h1.*UNREACHABLE' "$L" && ! grep -Eq '\[h[23]\]|^h[23] ' "$L"
  ok "$tag s4: confirmed count: h1 unreachable, h2 and h3 never run" $?
  L=$W/$tag-s4b.log; rc=$(site "$L" three.yml -e autosec_confirm_hosts=3 -e autosec_server=bogus)
  [ "$rc" != 0 ] && has "$L" "[R00-1]" && grep -q '\[h1\]' "$L" && ! grep -Eq '\[h[23]\]|^h[23] ' "$L"
  ok "$tag s4b: confirmed count: h1 refused, h2 and h3 never run" $?
  for c in v-missing v-yes v-cap; do
    L=$W/$tag-s5-$c.log; rc=$(site "$L" values.yml -l "$c")
    [ "$rc" != 0 ] && has "$L" "[R00-1]" && ! has "$L" UNREACHABLE; ok "$tag s5-7: autosec_server $c: R00-1, no connection" $?
  done
  grep -Eq 'or is \\?"True' "$W/$tag-s5-v-yes.log"; ok "$tag s6: R00-1 shows the boolean" $?
  for c in v-existing v-new; do
    L=$W/$tag-s8-$c.log; rc=$(site "$L" values.yml -l "$c")
    [ "$rc" != 0 ] && ! has "$L" "[R00-1]" && first_connect_task "$L" | grep -q 'R00-3'
    ok "$tag s8-9: autosec_server $c: variable checks pass, first connection at R00-3" $?
  done
  L=$W/$tag-s10.log; rc=$(site "$L" three.yml -l h1 -e autosec_approve=not-an-id)
  [ "$rc" != 0 ] && has "$L" "autosec_approve" && ! has "$L" UNREACHABLE; ok "$tag s10: a bad autosec_approve stops before any connection" $?
  L=$W/$tag-s11.log; rc=$(site "$L" three.yml -l h1 -e autosec_serial=0)
  [ "$rc" != 0 ] && has "$L" "autosec_serial" && ! has "$L" UNREACHABLE; ok "$tag s11: autosec_serial 0 stops before any connection" $?
  L=$W/$tag-s12.log; rc=$(site "$L" three.yml -l h1 -e '{"firewall_state": true}')
  [ "$rc" != 0 ] && has "$L" "a YAML boolean" && ! has "$L" UNREACHABLE; ok "$tag s12: firewall_state true stops before any connection" $?
  L=$W/$tag-s13.log; rc=$(site "$L" three.yml -l h1 -e cve_watch_hour=25)
  [ "$rc" != 0 ] && has "$L" "cve_watch_hour" && ! has "$L" UNREACHABLE; ok "$tag s13: a bad cve_watch_hour stops before any connection" $?
  L=$W/$tag-s14.log; rc=$(site "$L" three.yml -l h1 -e watcher_mode=active -e revshell_enabled=true)
  [ "$rc" != 0 ] && first_connect_task "$L" | grep -q 'R00-3'; ok "$tag s14: old detector variables stop nothing" $?
  # Login alerts (role 08): its variable checks are part of pre-task 2.
  L=$W/$tag-s15.log; rc=$(site "$L" three.yml -l h1 -e detection_enabled=true)
  [ "$rc" != 0 ] && has "$L" "[R08-1]" && ! has "$L" UNREACHABLE; ok "$tag s15: login alerts without a Telegram token: R08-1, no connection" $?
  L=$W/$tag-s15b.log
  rc=$(site "$L" three.yml -l h1 -e detection_enabled=true -e telegram_bot_token=12345678:TEST-TOKEN-ONLY-for-the-fake-sink -e telegram_chat_id=-100123)
  [ "$rc" != 0 ] && ! has "$L" "[R08-" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s15b: with a token and a chat id the variable checks pass; first connection at R00-3" $?
  L=$W/$tag-s16.log; rc=$(site "$L" three.yml -l h1 -e detection_enabled=true -e detection_remove=true)
  [ "$rc" != 0 ] && has "$L" "[R08-2]" && ! has "$L" UNREACHABLE; ok "$tag s16: detection_remove together with detection_enabled: R08-2, no connection" $?
  L=$W/$tag-s17.log; rc=$(site "$L" three.yml -l h1 -e '{"detection_quiet_accounts": ["root"]}')
  [ "$rc" != 0 ] && has "$L" "detection_quiet_accounts must not hold root" && ! has "$L" UNREACHABLE
  ok "$tag s17: root as a quiet account stops before any connection" $?
  # Break-in alerts (role 08, 0.8): the same pre-task.
  TG=(-e detection_enabled=true -e telegram_bot_token=12345678:TEST-TOKEN-ONLY-for-the-fake-sink -e telegram_chat_id=-100123)
  L=$W/$tag-s18.log; rc=$(site "$L" three.yml -l h1 -e detection_breakin=true)
  [ "$rc" != 0 ] && has "$L" "[R08-9]" && ! has "$L" UNREACHABLE
  ok "$tag s18: break-in alerts without login alerts: R08-9, no connection" $?
  L=$W/$tag-s18b.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_breakin=true)
  [ "$rc" != 0 ] && ! has "$L" "[R08-" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s18b: with login alerts on the variable checks pass; first connection at R00-3" $?
  L=$W/$tag-s19.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_breakin=true -e detection_breakin_remove=true)
  [ "$rc" != 0 ] && has "$L" "[R08-10]" && ! has "$L" UNREACHABLE
  ok "$tag s19: detection_breakin_remove together with detection_breakin: R08-10, no connection" $?
  L=$W/$tag-s20.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_breakin=true -e detection_breakin_learning_days=0)
  [ "$rc" != 0 ] && has "$L" "detection_breakin_learning_days must be a whole number from 1 to 30" && ! has "$L" UNREACHABLE
  ok "$tag s20: a learning time of 0 days stops before any connection" $?
  # The buttons (role 08, 0.9): the same pre-task.
  L=$W/$tag-s21.log; rc=$(site "$L" three.yml -l h1 -e detection_buttons=true)
  [ "$rc" != 0 ] && has "$L" "[R08-11]" && ! has "$L" UNREACHABLE
  ok "$tag s21: the buttons without login alerts: R08-11, no connection" $?
  L=$W/$tag-s21b.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_buttons=true -e '{"detection_buttons_users": [111111111]}')
  [ "$rc" != 0 ] && ! has "$L" "[R08-" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s21b: with login alerts on the variable checks pass; first connection at R00-3" $?
  L=$W/$tag-s22.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_buttons=true -e detection_buttons_remove=true)
  [ "$rc" != 0 ] && has "$L" "[R08-12]" && ! has "$L" UNREACHABLE
  ok "$tag s22: detection_buttons_remove together with detection_buttons: R08-12, no connection" $?
  L=$W/$tag-s23.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_buttons=true -e '{"detection_buttons_users": ["@owner"]}')
  [ "$rc" != 0 ] && has "$L" "[R08-13] detection_buttons_users item 1 is not the number of a Telegram account" && ! has "$L" UNREACHABLE
  ok "$tag s23: an account that is not a number: R08-13, no connection" $?
  L=$W/$tag-s24.log; rc=$(site "$L" three.yml -l h1 "${TG[@]}" -e detection_buttons=true \
    -e '{"detection_buttons_never_lock": ["SHA256:short"], "detection_buttons_never_stop": ["my service"]}')
  [ "$rc" != 0 ] && has "$L" "[R08-14] detection_buttons_never_lock item 1 is not a fingerprint" \
    && has "$L" "[R08-15] detection_buttons_never_stop item 1 is not a unit name" && ! has "$L" UNREACHABLE
  ok "$tag s24: a key that is no fingerprint and a service that is no unit name: R08-14 and R08-15, no connection" $?
  # The way back out of the cage (role 12, -e cage_remove): R12-9 is part
  # of the same pre-task.
  SHOP='{"cage_sites": [{"name": "shop", "dir": "/srv/shop", "node": "/usr/bin/node", "start": ["server.js"]}]}'
  L=$W/$tag-s25.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e 'cage_remove=shop;reboot')
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is all (every web app in cage_sites) or the names" && ! has "$L" UNREACHABLE
  ok "$tag s25: cage_remove of a bad shape: R12-9, no connection" $?
  L=$W/$tag-s25b.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_remove=shop,shop)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is all (every web app in cage_sites) or the names" && ! has "$L" UNREACHABLE
  ok "$tag s25b: a name twice in cage_remove: R12-9, no connection" $?
  L=$W/$tag-s26.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_enabled=true -e cage_remove=all)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is all and cage_enabled is true for h1. To take the cage out, set cage_enabled: false" \
    && ! has "$L" UNREACHABLE
  ok "$tag s26: cage_remove=all with cage_enabled true: R12-9, no connection" $?
  L=$W/$tag-s27.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_remove=shop,blog)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove names blog, and cage_sites has no web app of that name" && ! has "$L" UNREACHABLE
  ok "$tag s27: a name that is not in cage_sites: R12-9, no connection" $?
  L=$W/$tag-s28.log; rc=$(site "$L" three.yml -l h1 -e cage_remove=all)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is set, but cage_sites is empty" && ! has "$L" UNREACHABLE
  ok "$tag s28: cage_remove with an empty cage_sites: R12-9, no connection" $?
  L=$W/$tag-s28b.log
  rc=$(site "$L" three.yml -l h1 -e cage_remove=all -e '{"cage_sites": [{"name": "shop", "dir": "/tmp/shop", "node": "/usr/bin/node", "start": ["server.js"]}]}')
  [ "$rc" != 0 ] && has "$L" "dir cannot be in a home folder, in /tmp" && ! has "$L" UNREACHABLE
  ok "$tag s28b: with cage_remove every entry is checked, also with cage_enabled false: no connection" $?
  L=$W/$tag-s29.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_remove=all --tags base)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is set, but --tags or --skip-tags leave layer 12 (cage) out" && ! has "$L" UNREACHABLE
  ok "$tag s29: cage_remove while --tags leave the cage out: R12-9, no connection" $?
  L=$W/$tag-s29b.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_remove=all --skip-tags cage)
  [ "$rc" != 0 ] && has "$L" "[R12-9] cage_remove is set, but --tags or --skip-tags leave layer 12 (cage) out" && ! has "$L" UNREACHABLE
  ok "$tag s29b: cage_remove with --skip-tags cage: R12-9, no connection" $?
  L=$W/$tag-s30.log; rc=$(site "$L" three.yml -l h1 -e "$SHOP" -e cage_remove=all --tags cage)
  [ "$rc" != 0 ] && ! has "$L" "[R12-" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s30: cage_remove=all with cage_enabled false and --tags cage: the checks pass; first connection at R00-3" $?
  # The cage's other two checks (roles/12-app-cage/tasks/vars.yml), the
  # same pre-task. The first one: each value alone.
  CAGE1="cage_enabled and cage_log_refused_calls are true or false, and cage_sites is a list with one entry per web app"
  for c in 'cage_enabled=maybe' 'cage_log_refused_calls=maybe' 'cage_sites=shop'; do
    L=$W/$tag-s31-${c%%=*}.log; rc=$(site "$L" three.yml -l h1 -e "$c")
    [ "$rc" != 0 ] && has "$L" "$CAGE1" && ! has "$L" UNREACHABLE
    ok "$tag s31: $c: the cage's first check, no connection" $?
  done
  L=$W/$tag-s32.log; rc=$(site "$L" three.yml -l h1 -e cage_enabled=true)
  [ "$rc" != 0 ] && has "$L" "cage_sites has 1 wrong value(s): cage_enabled is true and cage_sites is empty" && ! has "$L" UNREACHABLE
  ok "$tag s32: cage_enabled true with an empty cage_sites: no connection" $?
  # Every message that one entry alone can give: one entry each, wrong in
  # one way (20 entries at most in one run, so two runs). The other values
  # of an entry are right; a bad name has an account of its own.
  cat >"$W/s33a.json" <<'EOF'
{"cage_enabled": true, "cage_sites": [
 {"name": "e1", "dir": "/srv/e1", "node": "/usr/bin/node", "start": ["server.js"], "colour": "red"},
 {"name": "Shop", "account": "site-e2", "dir": "/srv/e2", "node": "/usr/bin/node", "start": ["server.js"]},
 {"name": "e3", "account": "root", "dir": "/srv/e3", "node": "/usr/bin/node", "start": ["server.js"]},
 {"name": "e4", "dir": "/e4", "node": "/usr/bin/node", "start": ["server.js"]},
 {"name": "e5", "dir": "/home/e5/app", "node": "/usr/bin/node", "start": ["server.js"]},
 {"name": "e6", "dir": "/tmp/e6", "node": "/usr/bin/node", "start": ["server.js"]},
 {"name": "e7", "dir": "/srv/e7", "node": "node", "start": ["server.js"]},
 {"name": "e8", "dir": "/srv/e8", "node": "/usr/bin/node", "start": "server.js"},
 {"name": "e9", "dir": "/srv/e9", "node": "/usr/bin/node", "start": ["/srv/e9/server.js"]},
 {"name": "e10", "dir": "/srv/e10", "node": "/usr/bin/node", "start": ["../server.js"]},
 {"name": "e11", "dir": "/srv/e11", "node": "/usr/bin/node", "start": ["server.js", "-p 3000"]},
 {"name": "e12", "dir": "/srv/e12", "node": "/usr/bin/node", "start": ["server.js"], "writable": ["../up"]},
 {"name": "e13", "dir": "/srv/e13", "node": "/usr/bin/node", "start": ["server.js"], "writable": ["node_modules/x"]},
 {"name": "e14", "dir": "/srv/e14", "node": "/usr/bin/node", "start": ["server.js"], "writable": [".next/cache", ".next/cache/images"]},
 {"name": "e15", "dir": "/srv/e15", "node": "/usr/bin/node", "start": ["server.js"], "writable": [".next/cache", ".next/cache"]},
 {"name": "e16", "dir": "/srv/e16", "node": "/usr/bin/node", "start": ["server.js"], "writable": ".next/cache"},
 {"name": "e17", "account": "www-data", "dir": "/srv/e17", "node": "/usr/bin/node", "start": ["server.js"]}
]}
EOF
  cat >"$W/s33b.json" <<'EOF'
{"cage_enabled": true, "cage_sites": [
 "shop",
 {"name": "e2", "dir": "/srv/e2", "node": "/usr/bin/node", "start": ["server.js"], "secrets": ["../.env"]},
 {"name": "e3", "dir": "/srv/e3", "node": "/usr/bin/node", "start": ["server.js"], "writable": [".next/cache"], "secrets": [".next/cache/.env"]},
 {"name": "e4", "dir": "/srv/e4", "node": "/usr/bin/node", "start": ["server.js"], "secrets": [".env", ".env"]},
 {"name": "e5", "dir": "/srv/e5", "node": "/usr/bin/node", "start": ["server.js"], "secrets": ".env"},
 {"name": "e6", "dir": "/srv/e6", "node": "/usr/bin/node", "start": ["server.js"], "mode": "enforce"},
 {"name": "e7", "dir": "/srv/e7", "node": "/usr/bin/node", "start": ["server.js"], "mode": true},
 {"name": "e8", "dir": "/srv/e8", "node": "/usr/bin/node", "start": ["server.js"], "active": "maybe"},
 {"name": "e9", "dir": "/srv/e9", "node": "/usr/bin/node", "start": ["dist/server.js"], "writable": ["dist"]},
 {"name": "e10", "dir": "/srv/e10", "node": "/usr/bin/node", "start": ["server.js"], "writable": [".next"]},
 {"name": "e11", "dir": "/srv/e11", "node": "/usr/bin/node", "start": ["server.js"], "writable": [".next/server", ".next/cache"]}
]}
EOF
  L=$W/$tag-s33a.log; rc=$(site "$L" three.yml -l h1 -e "@$W/s33a.json")
  r=0
  [ "$rc" != 0 ] && ! has "$L" UNREACHABLE && has "$L" "cage_sites has 17 wrong value(s): " || r=1
  for m in "entry 1 (e1): a field of that name is not known (colour)" \
    "entry 2: name is 1 to 20 small letters, digits or -, a letter first" \
    "entry 3 (e3): account is a name that starts with site- (an account of the app's own, not one that something else uses)" \
    "entry 4 (e4): dir is the full path of the app, two folders deep at least" \
    "entry 5 (e5): dir cannot be in a home folder, in /tmp or in a folder of the system" \
    "entry 6 (e6): dir cannot be in a home folder, in /tmp or in a folder of the system" \
    "entry 7 (e7): node is the full path of the node program" \
    "entry 8 (e8): start is a list: the program node starts (a path inside dir), then its arguments" \
    "entry 9 (e9): the first value of start is a path inside dir" \
    "entry 10 (e10): the first value of start is a path inside dir" \
    "entry 11 (e11): an argument in start has a space or a sign that is not allowed" \
    "entry 12 (e12): writable holds paths inside dir, like .next/cache" \
    "entry 13 (e13): node_modules cannot be writable" \
    "entry 14 (e14): a writable folder is inside another one (.next/cache/images)" \
    "entry 15 (e15): a writable folder is named twice" \
    "entry 16 (e16): writable is a list of folders inside dir (12 at most)" \
    "entry 17 (e17): account is a name that starts with site- (an account of the app's own, not one that something else uses)"; do
    has "$L" "$m" || { r=1; echo "      missing in $L: $m"; }
  done
  ok "$tag s33a: 17 entries, each wrong in one way: every message, in one run, no connection" "$r"
  L=$W/$tag-s33b.log; rc=$(site "$L" three.yml -l h1 -e "@$W/s33b.json")
  r=0
  [ "$rc" != 0 ] && ! has "$L" UNREACHABLE && has "$L" "cage_sites has 11 wrong value(s): " || r=1
  for m in "entry 1 is not a set of fields" \
    "entry 2 (e2): secrets holds paths of files inside dir, like .env.local" \
    "entry 3 (e3): a file in secrets is inside a writable folder, where the app could swap it (.next/cache/.env)" \
    "entry 4 (e4): a file in secrets is named twice" \
    "entry 5 (e5): secrets is a list of files inside dir (12 at most)" \
    "entry 6 (e6): mode is report (try-out: nothing is refused) or refuse" \
    "entry 7 (e7): mode is report (try-out: nothing is refused) or refuse" \
    "entry 8 (e8): active is true or false" \
    "entry 9 (e9): writable holds the app's own program (dist): the app could rewrite what it runs" \
    "entry 10 (e10): .next and .next/server cannot be writable (the built app is in them)" \
    "entry 11 (e11): .next and .next/server cannot be writable (the built app is in them)"; do
    has "$L" "$m" || { r=1; echo "      missing in $L: $m"; }
  done
  ok "$tag s33b: 11 more entries (secrets, mode, the YAML value true as a mode, active, writable and the app's own program): every message, no connection" "$r"
  # The pairs: a name twice, two apps with one account, a dir inside another app's dir.
  L=$W/$tag-s34.log
  rc=$(site "$L" three.yml -l h1 -e '{"cage_enabled": true, "cage_sites": [
    {"name": "shop", "dir": "/srv/shop", "node": "/usr/bin/node", "start": ["server.js"]},
    {"name": "shop", "account": "site-shop2", "dir": "/srv/shop2", "node": "/usr/bin/node", "start": ["server.js"]},
    {"name": "twin", "account": "site-shop", "dir": "/srv/twin", "node": "/usr/bin/node", "start": ["server.js"]},
    {"name": "blog", "dir": "/srv/shop/blog", "node": "/usr/bin/node", "start": ["server.js"]}]}')
  [ "$rc" != 0 ] && ! has "$L" UNREACHABLE && has "$L" "cage_sites has 3 wrong value(s): " \
    && has "$L" "entry 2 (shop): the name is used twice" \
    && has "$L" "entry 3 (twin): two web apps cannot share one account" \
    && has "$L" "entry 4 (blog): dir is the folder of another web app, or inside it"
  ok "$tag s34: a name twice, two apps with one account, a dir inside another app's dir: no connection" $?
  # Off means off: with cage_enabled false and no cage_remove the entries
  # are not checked.
  L=$W/$tag-s35.log; rc=$(site "$L" three.yml -l h1 -e '{"cage_sites": [{"name": "Shop!", "dir": "/tmp", "start": "x"}]}')
  [ "$rc" != 0 ] && ! has "$L" "wrong value(s)" && ! has "$L" "[R12-" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s35: cage_enabled false: a wrong entry is not checked; first connection at R00-3" $?
  L=$W/$tag-s36.log
  rc=$(site "$L" three.yml -l h1 -e '{"cage_enabled": true, "cage_log_refused_calls": false, "cage_sites": [{"name": "shop",
    "dir": "/srv/shop", "node": "/usr/bin/node", "start": ["node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", "3000"],
    "writable": [".next/cache", ".next/server/route-cache"], "secrets": [".env.local"], "mode": "refuse", "account": "site-shop",
    "active": true}]}')
  [ "$rc" != 0 ] && ! has "$L" "wrong value(s)" && ! has "$L" "$CAGE1" && first_connect_task "$L" | grep -q 'R00-3'
  ok "$tag s36: one entry with every field, all right: the checks pass; first connection at R00-3" $?

  # --- p: the plan summary ---------------------------------------------------------
  rc=$(plan p1 canary -e @cases/canary.json); F=$W/$tag-p1.json
  ok "$tag p1: canary plan: rc 0 with autosec_require_approval true" "$rc"
  want=$(cat <<'EOF'
  01 base:      no change
  02 ssh:       no change
  03 firewall:  ufw active, kept (no ufw command); fail2ban: keep (no install, no file, no reload)
  04-07:        skipped (not configured)
  08 detection: off (detection_enabled: false)
  09 watcher:   not managed (no change)
  10 report:    writes reports/security-report-canary.md on this computer; nothing on the server
  11 cve:       skipped (cve_watch_enabled: false)
  12 cage:      skipped (cage_enabled: false)
  packages:     nothing to install
  server: 0 files, 0 packages, 0 services (re)started, 0 firewall rules
EOF
)
  got=$(js "$F" '"\n".join(d["lines"][1:-1])')
  [ "$got" = "$want" ]; ok "$tag p1: canary plan lines" $?
  [ "$(js "$F" 'd["lines"][0]')" = "auto_sec $(tr -d '[:space:]' <"$ROOT/VERSION") plan for canary (autosec_server: existing)" ]
  ok "$tag p1: header names the release and autosec_server" $?
  [ "$(js "$F" 'd["status"]')" = "no server change: approval not needed" ] && [ "$(js "$F" 'd["need_approval"]')" = False ]
  ok "$tag p1: no server change, approval not needed" $?
  js "$F" 'd["id"]' | grep -Eq '^[0-9a-f]{12}$'; ok "$tag p1: plan id is 12 hex digits" $?
  ID1=$(js "$F" 'd["id"]')
  eval "ID_CANARY_${tag//[^A-Za-z0-9]/_}=\$ID1"
  rc=$(plan p2 canary -e @cases/canary.json)
  [ "$(js "$W/$tag-p2.json" 'd["id"]')" = "$ID1" ]; ok "$tag p2: same input, same id" $?
  rc=$(plan p3 canary -e @cases/canary.json \
    -e '{"_plan_10": [{"role": "10", "part": "report", "do": "local-file", "what": "reports/security-report-canary.md on this computer; nothing on the server", "note": "another note"}]}')
  [ "$(js "$W/$tag-p3.json" 'd["id"]')" = "$ID1" ]; ok "$tag p3: a changed note keeps the id" $?
  P4='{"_plan_01": [{"role": "01", "part": "timezone", "do": "write", "what": "timezone UTC", "note": ""}]}'
  rc=$(plan p4 canary -e @cases/canary.json -e "$P4" -e autosec_require_approval=false)
  [ "$(js "$W/$tag-p4.json" 'd["id"]')" != "$ID1" ] && [ "$(js "$W/$tag-p4.json" 'd["server_changes"]')" = 1 ]
  ok "$tag p4: a changed item changes the id" $?
  rc=$(plan p4b canary -e @cases/canary.json -e "$P4")
  [ "$rc" != 0 ] && has "$W/$tag-p4b.log" "[R00-4]"; ok "$tag p4: and needs approval (R00-4)" $?
  # A package no role lists as an item (python3-systemd for fail2ban's
  # systemd backend) is still a server change, part of the id.
  rc=$(plan p4c canary -e @cases/canary.json -e '{"_aptg_pf_missing": ["python3-systemd"]}')
  [ "$rc" != 0 ] && has "$W/$tag-p4c.log" "[R00-4]"; ok "$tag p4c: a package to install alone needs approval (R00-4)" $?
  rc=$(plan p4d canary -e @cases/canary.json -e '{"_aptg_pf_missing": ["python3-systemd"]}' -e autosec_require_approval=false)
  [ "$(js "$W/$tag-p4d.json" 'd["id"]')" != "$ID1" ] && [ "$(js "$W/$tag-p4d.json" 'd["server_changes"]')" = 1 ]
  ok "$tag p4d: and changes the id" $?
  rc=$(plan p5 other-host -e @cases/canary.json)
  [ "$(js "$W/$tag-p5.json" 'd["id"]')" != "$ID1" ]; ok "$tag p5: another host, another id" $?

  rc=$(plan p6 fresh -e @cases/new.json -e autosec_plan_only=true)
  NID=$(js "$W/$tag-p6.json" 'd["id"]')
  [ "$rc" = 0 ] && [ "$(js "$W/$tag-p6.json" 'd["status"]')" = "plan only: nothing changes in this run" ] \
    && has "$W/$tag-p6.log" "server: 3 files, 2 packages, 1 services (re)started, 2 firewall rules, 1 account(s), ufw turned on"
  ok "$tag p6: plan only: rc 0, totals, stops" $?
  ! grep -q 'R00-4' "$W/$tag-p6.log"; ok "$tag p6: plan only asks no approval" $?
  rc=$(plan p7 fresh -e @cases/new.json)
  [ "$rc" != 0 ] && has "$W/$tag-p7.log" "[R00-4]" && has "$W/$tag-p7.log" "autosec_approve=$NID"
  ok "$tag p7: no approval: R00-4 names the id" $?
  rc=$(plan p8 fresh -e @cases/new.json -e autosec_approve=000000000000)
  [ "$rc" != 0 ] && has "$W/$tag-p8.log" "[R00-5]" && has "$W/$tag-p8.log" "approved 000000000000, now $NID"
  ok "$tag p8: another id: R00-5" $?
  rc=$(plan p9 fresh -e @cases/new.json -e "autosec_approve=$NID")
  [ "$rc" = 0 ] && [ "$(js "$W/$tag-p9.json" 'd["status"]')" = approved ]; ok "$tag p9: the right id: approved" $?
  rc=$(plan p10 fresh -e @cases/new.json -e "autosec_approve=000000000000,$NID")
  [ "$rc" = 0 ]; ok "$tag p10: a list of ids that holds this one" $?
  rc=$(plan p11 fresh -e @cases/new.json --check)
  [ "$rc" = 0 ] && [ "$(js "$W/$tag-p11.json" 'd["status"]')" = "--check: nothing changes, approval not needed" ]
  ok "$tag p11: --check needs no approval" $?
  rc=$(plan p12 fresh -e @cases/new.json -e autosec_require_approval=false)
  [ "$rc" = 0 ] && [ "$(js "$W/$tag-p12.json" 'd["need_approval"]')" = False ]; ok "$tag p12: autosec_require_approval false" $?
  rc=$(plan p13 canary -e @cases/canary.json -e '{"_layer_04": true}')
  [ "$rc" != 0 ] && grep -q '04 fwknop:    NO PLAN' "$W/$tag-p13.log" && has "$W/$tag-p13.log" "[R00-4]"
  ok "$tag p13: a configured layer without a plan: NO PLAN, needs approval" $?
  rc=$(plan p14 canary -e @cases/canary.json -e '{"_plan_01": [{"role": "01", "part": "x", "do": "delete", "what": "y", "note": ""}]}')
  [ "$rc" != 0 ] && has "$W/$tag-p14.log" "auto_sec bug"; ok "$tag p14: an item outside the contract is refused" $?
  rc=$(plan p15 canary -e @cases/canary.json -e '{"_sel_10": false, "_base_role_runs": false}')
  F=$W/$tag-p15.json
  js "$F" 'd["lines"]' | grep -q "10 report:    not selected by --tags" \
    && js "$F" 'd["lines"]' | grep -q "01 base:      not selected by --tags" \
    && [ "$(js "$F" 'd["id"]')" != "$ID1" ]
  ok "$tag p15: roles the tags leave out" $?
  rc=$(plan p16 canary -e @cases/canary.json -e '{"_ssh_enabled": false}')
  js "$W/$tag-p16.json" 'd["lines"]' | grep -q "02 ssh:       off (ssh_hardening_enabled: false)"
  ok "$tag p16: ssh_hardening_enabled false" $?
  # A note of role 01 (N01-R1: the hosting provider may know root's
  # password; N01-R2: root's password is empty) is shown under the plan.
  # It is not part of the id, and it needs no approval.
  for nid in N01-R1 N01-R2; do
    rc=$(plan "p17-$nid" canary -e @cases/canary.json -e "{\"_plan_01_notes\": [\"[$nid] a note of role 01, with {braces}\"]}"); F=$W/$tag-p17-$nid.json
    [ "$rc" = 0 ] && [ "$(js "$F" 'd["id"]')" = "$ID1" ] && [ "$(js "$F" 'd["status"]')" = "no server change: approval not needed" ] \
      && [ "$(js "$F" '[n for n in d["notes"] if "N01-R" in n]')" = "['  01 base: [$nid] a note of role 01, with ?braces?']" ] \
      && has "$W/$tag-p17-$nid.log" "Notes (not part of the plan id):"
    ok "$tag p17: note $nid of role 01 is shown under the plan: same id, no approval needed" $?
    rc=$(plan "p18-$nid" canary -e @cases/canary.json -e "{\"_plan_01_notes\": [\"[$nid] a note of role 01\"], \"_base_role_runs\": false}")
    [ "$(js "$W/$tag-p18-$nid.json" '[n for n in d["notes"] if "N01-R" in n]')" = "[]" ]
    ok "$tag p18: the tags leave role 01 out: the plan does not show note $nid (role 01 prints it itself)" $?
  done
  # A boot link (role 12's enable) starts nothing: it is counted on its own,
  # not among the services (re)started.
  rc=$(plan p19 canary -e @cases/canary.json -e autosec_require_approval=false -e '{"_cage_cfg": true, "_sel_12": true, "_plan_12": [
    {"role": "12", "part": "cage", "do": "enable", "what": "auto-sec-cage-shop.service: the web app shop starts at boot", "note": ""},
    {"role": "12", "part": "cage", "do": "start", "what": "auto-sec-cage-shop.service: the web app shop (start)", "note": ""}]}')
  [ "$rc" = 0 ] && js "$W/$tag-p19.json" 'd["lines"]' | grep -qF "server: 0 files, 0 packages, 1 services (re)started, 0 firewall rules, 1 set to start at boot"
  ok "$tag p19: a boot link is counted as set to start at boot, not as a service (re)started" $?

  # --- q: role 02's plan lines (roles/02-ssh-hardening/tasks/plan.yml) --------------
  q() { # name overrides-json: prints rc; writes $W/<tag>-<name>.json
    local name=$1 rc=0
    "$PY" - "$2" "$W/$tag-$name.vars.json" <<'PYQ'
import json, sys
k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID4wyqWFtlxp6ylF6k1E2uurTRYwnUcK/mmCT8hwXSv/ lab-admin"
k2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMLGKwdZwDYLbvEntWLMv+Ta5BOLp0bz1wczfZk0+g9j lab-deploy"
f = {"_ssh_enabled": True, "_ssh_role_runs": True, "_ssh_admin": "labadmin", "_ssh_admin_keys": [k1],
     "_ssh_deploy_keys": [k2], "_ssh_needs_write": False, "_ssh_migrate_kind": "none", "_ssh_diff": [],
     "_ssh_deferred": False, "_ssh_deferred_reason": "", "_ssh_local_mode": False, "_ssh_controller_ip": "",
     "_base_role_runs": True, "_base_user_plan": "keep"}
v = {"deploy_user": "deploy", "ssh_permit_root_login": "keep", "ssh_password_authentication": "keep",
     "ssh_allow_users": [], "ssh_extra_settings": {}}
o = json.loads(sys.argv[1])
f.update(o.pop("lab_facts", {}))
v.update(o)
v["lab_facts"] = f
json.dump(v, open(sys.argv[2], "w"))
PYQ
    rm -f "$W/$tag-$name.json"
    (cd "$HERE" && PATH="$W/stub:$PATH" LAB_HOME="$W/home" ANSIBLE_ROLES_PATH="$ROOT/roles" \
      "$PB" -i localhost, plan02.yml -e "@$W/$tag-$name.vars.json" -e "lab_out=$W/$tag-$name.json") \
      >"$W/$tag-$name.log" 2>&1 || rc=$?
    echo "$rc"
  }
  K1B=AAAAC3NzaC1lZDI1NTE5AAAAID4wyqWFtlxp6ylF6k1E2uurTRYwnUcK/mmCT8hwXSv/
  rm -rf "${W:?}/home"; mkdir -p "$W/home/labadmin/.ssh"
  printf 'ssh-ed25519 %s hand-added\n' "$K1B" >"$W/home/labadmin/.ssh/authorized_keys"
  rc=$(q q1 '{}'); F=$W/$tag-q1.json
  [ "$rc" = 0 ] && [ "$(js "$F" 'd["items"]')" = "[]" ] && js "$F" 'd["notes"]' | grep -q 'deploy does not exist; its key waits'
  ok "$tag q1: keys present, nothing to write: no change; deploy's key waits (note)" $?
  rc=$(q q2 '{"lab_facts": {"_base_user_plan": "create"}}'); F=$W/$tag-q2.json
  [ "$(js "$F" '[(i["part"], i["do"], i["note"]) for i in d["items"]]')" = "[('keys', 'write', 'after role 01 creates the account')]" ] \
    && js "$F" 'd["items"][0]["what"]' | grep -q '^~deploy/.ssh/authorized_keys: add ssh-ed25519 key \.\.\.'
  ok "$tag q2: deploy created by role 01: its key is planned" $?
  printf 'ssh-ed25519 AAAAother other\n' >"$W/home/labadmin/.ssh/authorized_keys"
  rc=$(q q3 '{}'); F=$W/$tag-q3.json
  [ "$(js "$F" 'len(d["items"])')" = 1 ] \
    && [ "$(js "$F" 'd["items"][0]["what"]')" = "~labadmin/.ssh/authorized_keys: add ssh-ed25519 key ...${K1B: -12}" ]
  ok "$tag q3: a missing admin key is planned (its last 12 characters shown)" $?
  rm -rf "$W/home/labadmin/.ssh"; mkdir -p "$W/home/elsewhere"; ln -s "$W/home/elsewhere" "$W/home/labadmin/.ssh"
  rc=$(q q4 '{}'); F=$W/$tag-q4.json
  [ "$(js "$F" 'd["items"]')" = "[]" ] && js "$F" 'd["notes"]' | grep -q 'is a link or not a plain file'
  ok "$tag q4: a linked ~/.ssh: no item, a note" $?
  rm -f "$W/home/labadmin/.ssh"; mkdir -p "$W/home/labadmin/.ssh"
  printf 'ssh-ed25519 %s hand-added\n' "$K1B" >"$W/home/labadmin/.ssh/authorized_keys"
  rc=$(q q5 '{"ssh_permit_root_login": "prohibit-password", "ssh_password_authentication": "no", "ssh_extra_settings": {"MaxAuthTries": 4}, "lab_facts": {"_ssh_needs_write": true, "_ssh_diff": ["passwordauthentication", "permitrootlogin"], "_ssh_controller_ip": "203.0.113.9"}}')
  F=$W/$tag-q5.json
  [ "$(js "$F" '[(i["part"], i["do"]) for i in d["items"]]')" = "[('sshd', 'write'), ('undo', 'write'), ('sshd', 'reload')]" ] \
    && [ "$(js "$F" 'd["items"][0]["what"]')" = "/etc/ssh/sshd_config.d/00-autosec.conf: PermitRootLogin prohibit-password; PasswordAuthentication no; MaxAuthTries 4" ] \
    && [ "$(js "$F" 'd["items"][0]["note"]')" = "sshd -T changes passwordauthentication, permitrootlogin" ] \
    && js "$F" 'd["notes"]' | grep -q 'runtime only'
  ok "$tag q5: a write: the drop-in's lines from your values, the undo, the reload; sshd -T keys in the note" $?
  rc=$(q q6 '{"lab_facts": {"_ssh_needs_write": true}}'); F=$W/$tag-q6.json
  [ "$(js "$F" 'd["items"][0]["what"]')" = "/etc/ssh/sshd_config.d/00-autosec.conf: comments only (every setting keep)" ]
  ok "$tag q6: keep/keep on a host without the drop-in: a comments-only file" $?
  rc=$(q q7 '{"lab_facts": {"_ssh_needs_write": true, "_ssh_migrate_kind": "stock"}}'); F=$W/$tag-q7.json
  [ "$(js "$F" '[(i["part"], i["do"]) for i in d["items"]][0]')" = "('sshd', 'replace')" ]
  ok "$tag q7: migrating to the stock sshd_config is a replace" $?
  rc=$(q q8 '{"lab_facts": {"_ssh_role_runs": false, "_ssh_needs_write": true}}'); F=$W/$tag-q8.json
  [ "$(js "$F" 'd["items"]')" = "[]" ] && [ "$(js "$F" 'd["notes"]')" = "[]" ]
  ok "$tag q8: role 02 not selected: no lines" $?

  # --- d: defaults that follow autosec_server ---------------------------------------
  dflt() { # name args...: prints the rendered JSON
    (cd "$HERE" && "$PB" -i localhost, defaults.yml -e "lab_out=$W/$tag-$1.json" "${@:2}") >"$W/$tag-$1.log" 2>&1
    cat "$W/$tag-$1.json" 2>/dev/null
  }
  sel='[d["deploy_user_account"], d["unattended_upgrades_enabled"], d["fail2ban_hardening_enabled"], d["firewall_state"], d["cve_watch_enabled"], d["autosec_require_approval"], d["egress_lockdown"], d["firewall_inbound"]]'
  dflt d1 -e autosec_server=existing >/dev/null
  [ "$(js "$W/$tag-d1.json" "$sel")" = "['keep', 'keep', 'keep', 'keep', 'False', 'False', 'False', []]" ]
  ok "$tag d1: existing: keep everywhere, CVE watch off" $?
  dflt d2 -e autosec_server=new >/dev/null
  [ "$(js "$W/$tag-d2.json" "$sel")" = "['create', 'auto', 'true', 'enabled', 'False', 'False', 'False', []]" ]
  ok "$tag d2: new: create, auto, true, enabled; CVE watch off" $?
  dflt d3 -e autosec_server=new -e ssh_admin_user=root >/dev/null
  [ "$(js "$W/$tag-d3.json" 'd["deploy_user_account"]')" = keep ]; ok "$tag d3: new with root as the admin: no account" $?
  dflt d4 -e autosec_server=new -e deploy_user=root >/dev/null
  [ "$(js "$W/$tag-d4.json" 'd["deploy_user_account"]')" = keep ]; ok "$tag d4: new with deploy_user root: no account" $?
  dflt d5 -e autosec_server=new -e ssh_admin_user=alice >/dev/null
  [ "$(js "$W/$tag-d5.json" 'd["deploy_user_account"]')" = keep ]; ok "$tag d5: new with another admin account: no account" $?
  [ "$(js "$W/$tag-d1.json" 'd["fail2ban_slow_scanners"]')" = False ] && [ "$(js "$W/$tag-d2.json" 'd["fail2ban_slow_scanners"]')" = False ]
  ok "$tag d6: fail2ban_slow_scanners is off with existing and with new" $?
  det='[d["detection_enabled"], d["detection_breakin"], d["detection_breakin_remove"]]'
  [ "$(js "$W/$tag-d1.json" "$det")" = "['False', 'False', 'False']" ] && [ "$(js "$W/$tag-d2.json" "$det")" = "['False', 'False', 'False']" ]
  ok "$tag d7: login alerts and break-in alerts are off with existing and with new" $?
  btn='[d["detection_buttons"], d["detection_buttons_remove"], d["detection_buttons_block"], d["detection_buttons_users"]]'
  [ "$(js "$W/$tag-d1.json" "$btn")" = "['False', 'False', 'True', []]" ] && [ "$(js "$W/$tag-d2.json" "$btn")" = "['False', 'False', 'True', []]" ]
  ok "$tag d8: the buttons are off with existing and with new, and no account is named" $?
done

# --- x: the plan id does not depend on the ansible-core version -----------------------
if [ ${#ANSIBLES[@]} -gt 1 ]; then
  ids=$(for v in $(compgen -v ID_CANARY_); do echo "${!v}"; done | sort -u | wc -l)
  [ "$ids" = 1 ]; ok "x1: the canary's plan id is the same on every ansible-core" $?
fi

# --- t: static checks ------------------------------------------------------------------
"$PY" "$HERE/static.py" "$ROOT" >"$W/t1.log" 2>&1
ok "t1: static checks on the repository" $?
grep -c '^PASS' "$W/t1.log" | grep -qx 19; ok "t1: all 19 static checks ran" $?
N=$W/neg
mkdir -p "$N"
cp -r "$ROOT/roles" "$ROOT/site.yml" "$N/"
cat >"$N/roles/03-firewall/tasks/zz-neg.yml" <<'EOF'
---
- name: neg apt
  ansible.builtin.apt: {name: curl}
- name: neg cron
  ansible.builtin.cron: {name: x, job: "true"}
- name: neg sysctl
  ansible.builtin.lineinfile: {path: /etc/sysctl.conf, line: x=1}
- name: neg audit
  ansible.builtin.command:
    argv: [sh, -c, "augenrules --load"]
- name: neg sudoers
  ansible.builtin.copy: {dest: /etc/sudoers.d/x, content: x}
- name: neg enable
  ansible.builtin.systemd: {name: x, enabled: true}
- name: neg id
  ansible.builtin.debug: {msg: "[R01-A3] not role 01"}
EOF
cat >"$N/roles/08-detection/tasks/zz-neg.yml" <<'EOF'
---
- name: neg absent
  ansible.builtin.file: {path: /etc/audit/rules.d/hardening.rules, state: absent}
EOF
sed -i 's/_plan_10:/_plan_x10:/' "$N/roles/10-report/tasks/plan.yml"
"$PY" "$HERE/static.py" "$N" >"$W/t2.log" 2>&1
[ $? = 1 ]; ok "t2: the planted violations fail the static checks" $?
for c in plan-10 ids modules sysctl audit absent sudoers enable; do
  grep -q "^FAIL  \[static\] $c" "$W/t2.log"; ok "t2: $c catches its planted violation" $?
done

echo "site-semantics: $pass passed, $fail failed"
[ "$fail" = 0 ]
