#!/usr/bin/env bash
# report-semantics: role 10 (#10) renders and writes the report without root,
# on the current ansible-core and on 2.16 (--ansible, repeatable).
#   r1 nothing optional set (no client_name/client_domain, report_prepared_by
#      still "Your Company"), ufw not installed, fail2ban keep: no failure,
#      those header lines left out, "ufw is not installed"
#   r2 everything set, ufw active (status text with braces and a backtick),
#      fail2ban running: header lines present, host text filtered
#   r3 --check: nothing written
#   r4-r16 the line about root's password (role 01's B14): the provider
#      note with and without the SSH sentence (root with keys only,
#      ssh_hardening_enabled false, an AuthenticationMethods list), changed
#      on a later day than a day cloud-init's log names root or than a mark,
#      an empty password, no record of cloud-init setting root's password,
#      and facts of an odd shape, which read "not checked"; r1 has no facts
#      (not checked), r2 a locked password
#   r17-r18 break-in alerts (role 08's facts): its line, what the watcher
#      learned and the watched places that changed, each as a code block,
#      with text from the server that holds braces, a backtick, a link and
#      a control character (filtered, 42 lines at most); with the watcher
#      on, the last line of section 4 no longer says that programs and
#      file changes are not checked; facts of an odd shape count as not
#      there. Every other case has no such fact: "not checked in this run"
#   r19-r20 the buttons (role 08's facts): its line, and the last lines of
#      what the acting program wrote down, as a code block of 10 lines at
#      most, with text from the server that holds braces, a backtick, a
#      link and a control character (filtered, 300 characters a line);
#      facts of an odd shape count as not there. Every other case has no
#      such fact: "not checked in this run", and no list
#   r21-r27 the cage (role 12's _cage_report), right before the web
#      server's line in section 1: off (r21); a list of lines, nested under
#      one line (r22); the cage of an earlier run that stays (r23); lines
#      from the server that hold braces, a backtick, a link and a control
#      character, too many and too long (r24: filtered, 20 lines of 300
#      characters at most); facts of an odd shape count as not there: a
#      list with a value that is not a text (r25), an unknown kind (r26),
#      not a mapping (r27). Every other case has no such fact: "Cage for a
#      web app: not checked in this run"
#   every case: none of the removed, unmeasured claims is in the file, and
#   the file is 0600 in a 0700 folder on this computer
# Usage: tests/report/semantics/run.sh [--ansible PLAYBOOK]... [--keep]
# Each check is a condition followed by `ok "<what>" $?`: $? is meant to be
# the condition's status.
# shellcheck disable=SC2319
set -u -o pipefail
export LC_ALL=C.UTF-8
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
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
W=$(mktemp -d "${TMPDIR:-/tmp}/report-semantics.XXXXXX") || die "mktemp failed"
trap '[ "$KEEP" = 1 ] && echo "work dir kept: $W" || rm -rf "$W"' EXIT

pass=0; fail=0
ok() { if [ "$2" = 0 ]; then echo "PASS  $1"; pass=$((pass + 1)); else echo "FAIL  $1"; fail=$((fail + 1)); fi; }

mkdir -p "$W/stub-on" "$W/stub-off"
cat >"$W/stub-on/ufw" <<'S'
#!/bin/sh
printf 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\n'
printf 'To                         Action      From\n22/tcp                     LIMIT IN    Anywhere   # {{ x }} `id`\n'
S
cat >"$W/stub-on/fail2ban-client" <<'S'
#!/bin/sh
printf 'Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n'
S
chmod 755 "$W/stub-on/ufw" "$W/stub-on/fail2ban-client"

# Claims 0.1-0.5 printed without measuring them (#10, #15). (The fwknop
# claim is named in full: role 12's measured line "its cage is set up" is
# not one of them.)
REMOVED='No database on this server|NO delete permission|Restore verification|Ransomware early warning|All alerts delivered|Web server hardened|least privilege|Response mode|default deny on all inbound traffic|\(fwknop\) is set up|Breach detection suite|Backup success/failure monitored'

# Root's password (role 01's B14 sets _base_rootpw; here it comes from
# -e @<case>.json, with role 02's sshd values for root).
RPTEXT="root's password was set by cloud-init on 2026-05-11 (cloud-init's log names root), and it was not changed on a later day. The password file records only the day, so a change later that day does not show. The hosting provider's panel can set root's password through cloud-init, so the provider's systems may hold this password. Change it inside the server with \`passwd\`. A reset in the panel hands the new password to the provider again."
RPEMPTY="With the default settings of Ubuntu and Debian, anyone at the server's console, and any account on the server with \`su\`, can become root without a password. Set one inside the server with \`passwd\`."
sshd_json() { # permitrootlogin passwordauthentication [authenticationmethods]: role 02's _ssh_after
  printf '{"admin": {"permitrootlogin": "%s", "passwordauthentication": "%s", "pubkeyauthentication": "yes"}, "root": {"permitrootlogin": "%s", "passwordauthentication": "%s", "pubkeyauthentication": "yes", "authenticationmethods": "%s"}}' \
    "$1" "$2" "$1" "$2" "${3:-any}"
}
rp_json() { # case verdict changed cloud kind text [more JSON members]
  printf '{"_base_rootpw": {"verdict": "%s", "changed": "%s", "cloud": "%s", "kind": "%s", "text": "%s"}%s}\n' \
    "$2" "$3" "$4" "$5" "$6" "${7:+, $7}" >"$W/$1.json"
}
rp_json r4 provider 2026-05-11 2026-05-11 named "$RPTEXT" "\"_ssh_after\": $(sshd_json yes yes)"
rp_json r5 provider 2026-05-11 2026-05-11 named "$RPTEXT" "\"_ssh_after\": $(sshd_json prohibit-password yes)"
rp_json r6 provider 2026-05-11 2026-05-11 named "$RPTEXT" "\"_ssh_after\": $(sshd_json yes yes), \"ssh_hardening_enabled\": false"
rp_json r7 provider 2026-05-11 2026-05-11 named "$RPTEXT" "\"_ssh_after\": $(sshd_json yes yes publickey)"
rp_json r8 later 2026-07-01 2026-05-11 named ""
rp_json r9 empty 2026-05-11 2026-05-11 named "$RPEMPTY"
rp_json r10 no-evidence 2026-03-02 "" "" ""
rp_json r11 later "2026-07-01 <b>" 2026-05-11 named ""
rp_json r12 provider 2026-05-11 2026-05-11 named ""
rp_json r13 later 2026-07-01 2026-05-11 mark ""
rp_json r14 later 2026-07-01 2026-05-11 yes ""
rp_json r15 empty 2026-05-11 2026-05-11 named ""
printf '{"_base_rootpw": "provider"}\n' >"$W/r16.json"
# Break-in alerts (role 08 sets _det_bk_report, _det_bk_status, _det_bk_learned
# and _det_bk_quiet). The two lists are text from the server: !unsafe marks
# them as role 08's facts are marked, so only the template's own filter
# stands between a brace and the file.
BKLINE="break-in alerts: learning until 2026-12-06 09:12 UTC (213 programs of 41 services known)"
{
  printf '_det_bk_report: "%s"\n' "$BKLINE"
  printf '_det_bk_status: {verdict: "on", line: "x", mode: learning, test_mode: false}\n'
  printf '_det_bk_learned:\n  - "cron.service: /usr/sbin/cron, /bin/sh"\n'
  # shellcheck disable=SC2016  # a literal backtick, not an expansion
  printf '  - !unsafe "evil.service: /tmp/{{ 7 * 7 }} `id` [click](http://203.0.113.9/) {%% raw %%} \\e[31m"\n'
  printf '  - 7\n  - [x]\n'
  for i in $(seq 1 60); do printf '  - "svc%02d.service: /usr/bin/p%d"\n' "$i" "$i"; done
  printf '_det_bk_quiet:\n  - "2026-12-03 14:02 UTC: A service was changed: /etc/systemd/system/x.service"\n'
  printf '  - !unsafe "2026-12-03 14:03 UTC: # not a heading {{ lookup(%s, %s) }}"\n' "'pipe'" "'id'"
} >"$W/r17.yml"
printf '_det_bk_report: ""\n_det_bk_status: "on"\n_det_bk_learned: "one string"\n_det_bk_quiet: {a: 1}\n' >"$W/r18.yml"
# The buttons (role 08 sets _det_btn_report and _det_btn_log). The list is
# text from the server (what the acting program wrote down), marked !unsafe
# as role 08's facts are. 16 lines that are texts: the report shows the
# last 10.
BTNLINE="on, 2 account(s) may press, last answer from Telegram 2026-12-01 09:59:58 UTC"
{
  printf '_det_btn_report: "%s"\n' "$BTNLINE"
  printf '_det_btn_log:\n'
  for i in 1 2 3 4 5 6; do printf '  - "2026-12-01 08:0%d:00 UTC  0000000%d  stop_unit  by 111111111  too old to show"\n' "$i" "$i"; done
  printf '  - "2026-12-01 09:14:02 UTC  0123abcd  not_me  by 111111111  the login was ended, the key was locked"\n'
  # shellcheck disable=SC2016  # a literal backtick, not an expansion
  printf '  - !unsafe "2026-12-01 09:15:00 UTC  {{ 7 * 7 }}  `id` [click](http://203.0.113.9/) {%% raw %%} \\e[31m"\n'
  printf '  - 7\n  - [x]\n'
  printf '  - "2026-12-01 09:16:00 UTC  %s"\n' "$(printf 'long %.0s' $(seq 1 100))"
  for i in 1 2 3 4 5 6 7; do printf '  - "2026-12-01 09:2%d:00 UTC  89abcde%d  lock_key  by 111111111  the key was locked"\n' "$i" "$i"; done
} >"$W/r19.yml"
printf '_det_btn_report: ""\n_det_btn_log: "one string"\n' >"$W/r20.yml"
# The cage (role 12 sets _cage_report: {kind, lines}). r24's lines are
# marked !unsafe, as text from the server would be: only the template's own
# filter stands between a brace and the file. 25 lines: the report shows 20.
CG1="shop: runs in its cage in try-out mode: nothing is refused, the list only reports. Starts at boot."
CG2="twin: runs in its cage. What is not on its short list is refused. Does not start at boot."
CGLEFT="off in the settings (cage_enabled is false), but the cage of an earlier run is still on this server and keeps working: auto-sec-cage-shop.service"
printf '_cage_report: {kind: "off", lines: []}\n' >"$W/r21.yml"
printf '_cage_report:\n  kind: apps\n  lines:\n    - "%s"\n    - "%s"\n' "$CG1" "$CG2" >"$W/r22.yml"
printf '_cage_report:\n  kind: left\n  lines:\n    - "%s"\n' "$CGLEFT" >"$W/r23.yml"
{
  printf '_cage_report:\n  kind: apps\n  lines:\n'
  # shellcheck disable=SC2016  # a literal backtick, not an expansion
  printf '    - !unsafe "shop: {{ 7 * 7 }} `id` [click](http://203.0.113.9/) {%% raw %%} \\e[31m"\n'
  printf '    - "twin: %s"\n' "$(printf 'long %.0s' $(seq 1 100))"
  for i in $(seq 3 25); do printf '    - "app%02d: its cage is set up, but the app does not run in it. Does not start at boot."\n' "$i"; done
} >"$W/r24.yml"
printf '_cage_report: {kind: apps, lines: ["shop: fine", 7]}\n' >"$W/r25.yml"
printf '_cage_report: {kind: cage, lines: ["shop: fine"]}\n' >"$W/r26.yml"
printf '_cage_report: "apps"\n' >"$W/r27.yml"
cage_lines() { # the lines of report $f from the cage's line up to the web server's line
  awk '/^- (Web apps in a cage|Cage for a web app)/ { on = 1 } /^- Web server: / { exit } on { print }' "$f"
}
RPLEAD="- **The hosting provider may know root's password** (read during this run): $RPTEXT"
RPSSH=" Root can also log in over SSH with this password."
rp_want() { # case: sets want, the one line about root's password the report must have
  case $1 in
    r1|r11|r12|r14|r15|r16|r17|r18|r19|r20|r2[1-7]) want="- Root's password: not checked in this run" ;;
    r2) want="- Root's password (read during this run): locked, so root cannot log in with a password" ;;
    r4) want="$RPLEAD$RPSSH" ;;
    r5|r6|r7) want="$RPLEAD" ;;
    r8) want="- Root's password (read during this run): last changed on 2026-07-01, after cloud-init set it on this server (2026-05-11)" ;;
    r9) want="- **Root's password is empty** (read during this run): $RPEMPTY" ;;
    r10) want="- Root's password (read during this run): root has one, last changed on 2026-03-02. Whether the hosting provider's panel set it was not checked: this server has no record of cloud-init setting a password for root" ;;
    r13) want="- Root's password (read during this run): last changed on 2026-07-01, after cloud-init's password step ran on this server (2026-05-11)" ;;
    *) want="(no such case)" ;;
  esac
}
block() { # the lines of the code block of report $f that follows the first line starting with $1
  # shellcheck disable=SC2016  # the backticks are awk's pattern, not an expansion
  awk -v head="$1" 'index($0, head) == 1 { on = 1; next } on && /^```$/ { n++; if (n == 2) exit; next } on && n == 1 { print }' "$f"
}

for pb in "${ANSIBLES[@]}"; do
  tag=$(basename "$(dirname "$(dirname "$pb")")")
  for c in r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 r13 r14 r15 r16 r17 r18 r19 r20 r21 r22 r23 r24 r25 r26 r27; do
    d="$W/$tag-$c"; mkdir -p "$d"; cp "$HERE/play.yml" "$d/play.yml"
    case $c in
      r17|r18|r19|r20|r2[1-7]) ev='{"ssh_port": 22}'; path="$W/stub-on:/usr/bin:/bin"; extra=(-e "@$W/$c.yml") ;;
      r1) ev='{"_f2b_report": "fail2ban is not managed by auto_sec (fail2ban_hardening_enabled: keep)", "report_prepared_by": "Your Company", "ssh_port": 22}'
          path="$W/stub-off:/usr/bin:/bin"; extra=() ;;
      r2) ev='{"client_name": "Example Client", "client_domain": "app.example.com", "report_prepared_by": "Example Ops", "_fw_report": "ufw is on. Default: deny (incoming), allow (outgoing), disabled (routed)", "_f2b_report": "sshd jail: maxretry 5", "ssh_port": 22, "paranoia_level": "high", "_base_rootpw": {"verdict": "locked", "changed": "2026-05-11", "cloud": "2026-05-11", "kind": "named", "text": ""}}'
          path="$W/stub-on:/usr/bin:/bin"; extra=() ;;
      r3) ev='{"ssh_port": 22}'; path="$W/stub-on:/usr/bin:/bin"; extra=(--check) ;;
      *) ev='{"ssh_port": 22}'; path="$W/stub-on:/usr/bin:/bin"; extra=(-e "@$W/$c.json") ;;
    esac
    (cd "$d" && PATH="$path" ANSIBLE_ROLES_PATH="$ROOT/roles" ANSIBLE_NOCOLOR=1 ANSIBLE_LOCALHOST_WARNING=False \
      ANSIBLE_INVENTORY_UNPARSED_WARNING=False ANSIBLE_DEPRECATION_WARNINGS=False \
      "$pb" -i localhost, play.yml -e "$ev" "${extra[@]}" >"$d/log" 2>&1)
    rc=$?
    f="$d/reports/security-report-localhost.md"
    ok "$tag $c: rc 0" "$rc"
    if [ "$c" = r3 ]; then
      if [ -e "$f" ]; then r=1; else r=0; fi; ok "$tag r3: --check wrote no report" "$r"
      continue
    fi
    if [ -f "$f" ]; then r=0; else r=1; fi; ok "$tag $c: report written on this computer" "$r"
    [ "$(stat -c %a "$f" 2>/dev/null)" = 600 ] && [ "$(stat -c %a "$d/reports" 2>/dev/null)" = 700 ]
    ok "$tag $c: file 0600, folder 0700" $?
    ! grep -Eq "$REMOVED" "$f"; ok "$tag $c: none of the removed claims" $?
    grep -qx -- '- Login alerts (read during this run): not checked in this run' "$f" && grep -q 'Backups: not checked by auto_sec' "$f"
    ok "$tag $c: unmeasured parts say so" $?
    grep -qx '## 4. Detection and response' "$f"; ok "$tag $c: the heading of section 4 is a line of its own" $?
    # shellcheck disable=SC2016  # a literal backtick, not an expansion
    ! grep -q '{{' "$f" && ! grep -q '`id`' "$f"; ok "$tag $c: no braces or backticks from the host" $?
    # Break-in alerts: role 08's line and its two lists (r17), or no fact at all.
    if [ "$c" = r17 ]; then
      grep -Fxq -- "- Break-in alerts (read during this run): $BKLINE" "$f"; ok "$tag r17: the break-in line is role 08's own line" $?
      learned=$(block '- What auto_sec learned so far')
      if [ "$(printf '%s\n' "$learned" | wc -l)" = 42 ] \
        && [ "$(printf '%s\n' "$learned" | sed -n 1p)" = "cron.service: /usr/sbin/cron, /bin/sh" ] \
        && [ "$(printf '%s\n' "$learned" | sed -n 2p)" = "evil.service: /tmp/?? 7 * 7 ?? 'id' [click](http://203.0.113.9/) ?% raw %? ?[31m" ] \
        && [ "$(printf '%s\n' "$learned" | sed -n 3p)" = "svc01.service: /usr/bin/p1" ]; then r=0; else r=1; fi
      ok "$tag r17: what the watcher learned: a code block of 42 lines at most, only texts, braces, backtick and control character filtered" "$r"
      quiet=$(block '- Watched places that changed')
      if [ "$(printf '%s\n' "$quiet" | wc -l)" = 2 ] \
        && [ "$(printf '%s\n' "$quiet" | sed -n 2p)" = "2026-12-03 14:03 UTC: # not a heading ?? lookup('pipe', 'id') ??" ]; then r=0; else r=1; fi
      ok "$tag r17: the watched places that changed, as a code block (a '#' in a name is no heading there)" "$r"
      grep -qx -- '- Other detection (network traffic, changes to files outside the places' "$f" \
        && ! grep -q 'programs that are started, file changes' "$f"
      ok "$tag r17: with the watcher on, the last line no longer says that programs and file changes are not checked" $?
      # shellcheck disable=SC2016  # literal backticks, not an expansion
      fences=$(grep -cx '```' "$f")
      [ "$fences" = 8 ] && ! printf '%s\n' "$learned" | grep -q '49'
      ok "$tag r17: every code block is closed, and no text from the server was run as a template" $?
    else
      # shellcheck disable=SC2016  # literal backticks, not an expansion
      fences=$(grep -cx '```' "$f")
      if [ "$c" = r19 ]; then wantf=6; else wantf=4; fi
      [ "$fences" = "$wantf" ] && grep -qx -- '- Break-in alerts (read during this run): not checked in this run' "$f" \
        && grep -qx -- '- Other detection (programs that are started, file changes, network' "$f" \
        && ! grep -q 'What auto_sec learned so far' "$f" && ! grep -q 'Watched places that changed' "$f"
      ok "$tag $c: break-in alerts: not checked, no list, and programs and file changes are named as not checked" $?
    fi
    # The buttons: role 08's line and the last lines of what they did (r19), or no fact at all.
    if [ "$c" = r19 ]; then
      grep -Fxq -- "- Buttons on the alerts (read during this run): $BTNLINE" "$f"; ok "$tag r19: the buttons' line is role 08's own line" $?
      did=$(block '- What the buttons did')
      if [ "$(printf '%s\n' "$did" | wc -l)" = 10 ] \
        && [ "$(printf '%s\n' "$did" | sed -n 1p)" = "2026-12-01 09:14:02 UTC  0123abcd  not_me  by 111111111  the login was ended, the key was locked" ] \
        && [ "$(printf '%s\n' "$did" | sed -n 2p)" = "2026-12-01 09:15:00 UTC  ?? 7 * 7 ??  'id' [click](http://203.0.113.9/) ?% raw %? ?[31m" ] \
        && [ "$(printf '%s\n' "$did" | sed -n 3p | wc -c)" = 301 ] \
        && [ "$(printf '%s\n' "$did" | sed -n 10p)" = "2026-12-01 09:27:00 UTC  89abcde7  lock_key  by 111111111  the key was locked" ] \
        && ! printf '%s\n' "$did" | grep -Eq 'too old to show|49'; then r=0; else r=1; fi
      ok "$tag r19: what the buttons did: a code block of the last 10 lines, only texts, 300 characters a line, braces, backtick and control character filtered" "$r"
      grep -q "^- What the buttons did: the last 10 lines that the acting program wrote down" "$f"; ok "$tag r19: the list says what it is" $?
    else
      grep -qx -- '- Buttons on the alerts (read during this run): not checked in this run' "$f" && ! grep -q 'What the buttons did' "$f"
      ok "$tag $c: the buttons: not checked, and no list" $?
    fi
    # The cage (role 12): its line right before the web server's, in section 1.
    cg=$(cage_lines)
    case $c in
      r21) want_cg="- Cage for a web app (role 12, read during this run): off (cage_enabled is false), and no cage of an earlier run is on this server" ;;
      r22) want_cg=$(printf '%s\n' "- Web apps in a cage (role 12, read during this run):" "  - $CG1" "  - $CG2") ;;
      r23) want_cg="- Cage for a web app (role 12, read during this run): $CGLEFT" ;;
      r24) want_cg="" ;;
      *) want_cg="- Cage for a web app: not checked in this run" ;;
    esac
    if [ "$c" = r24 ]; then
      if [ "$(printf '%s\n' "$cg" | wc -l)" = 21 ] \
        && [ "$(printf '%s\n' "$cg" | sed -n 1p)" = "- Web apps in a cage (role 12, read during this run):" ] \
        && [ "$(printf '%s\n' "$cg" | sed -n 2p)" = "  - shop: ?? 7 * 7 ?? 'id' [click](http://203.0.113.9/) ?% raw %? ?[31m" ] \
        && [ "$(printf '%s\n' "$cg" | sed -n 3p | wc -c)" = 305 ] \
        && [ "$(printf '%s\n' "$cg" | sed -n 21p)" = "  - app20: its cage is set up, but the app does not run in it. Does not start at boot." ]; then r=0; else r=1; fi
      ok "$tag r24: the cage's lines: 20 at most, 300 characters each, braces, backtick and control character filtered" "$r"
    else
      [ "$cg" = "$want_cg" ]; ok "$tag $c: the cage: ${want_cg:0:70}..." $?
    fi
    sed -n '/^## 1\. /,/^## 2\. /p' "$f" | awk '/^- (Web apps in a cage|Cage for a web app)/ { r = NR } /^- Web server: / { w = NR } END { exit !(r && w && r < w) }'
    ok "$tag $c: the cage's line is in section 1, before the web server's" $?
    if [ "$c" = r1 ]; then
      ! grep -Eq '^\*\*(Client|Domain|Prepared by):' "$f"; ok "$tag r1: unset header lines left out" $?
      grep -q 'Firewall (ufw, read during this run): ufw is not installed' "$f"; ok "$tag r1: ufw not installed" $?
    elif [ "$c" = r2 ]; then
      grep -q '^\*\*Client:\*\* Example Client' "$f" && grep -q '^\*\*Prepared by:\*\* Example Ops' "$f"
      ok "$tag r2: header lines present" $?
      grep -q 'ufw is on. Default: deny (incoming)' "$f" && grep -q 'Jail list' "$f"; ok "$tag r2: measured ufw and fail2ban" $?
    fi
    rp_want "$c"
    grep -Fxq -- "$want" "$f"; ok "$tag $c: root's password: ${want:0:58}..." $?
    if [ "$c" = r4 ]; then n=1; else n=0; fi
    awk -v n="$n" "/oot's password/ { a++ } /over SSH with this password/ { b++ } END { exit !(a == 1 && b + 0 == n) }" "$f"
    ok "$tag $c: one line about root's password; SSH is named only where sshd lets root in with a password" $?
    sed -n '/^## 1\. /,/^## 2\. /p' "$f" | awk "/oot's password/ { r = NR } /^- Firewall / { w = NR } END { exit !(r && w && r < w) }"
    ok "$tag $c: the line is in section 1 (preventive measures), before the firewall line" $?
  done
done
echo "== $pass passed, $fail failed"
[ "$fail" = 0 ]
