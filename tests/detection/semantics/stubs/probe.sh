#!/bin/sh
# LAB stand-in for the kernel probe of the break-in alerts
# (`auto-sec-breakin probe`, run by role 08's preflight; R08-8).
# tests/detection/semantics/test_role.py sets _det_breakin_probe to this
# file.
#
# The real probe asks the kernel for process events and fanotify. That
# needs root, and the lab has none: there the real probe always answers
# no (test_role.py uses exactly that for one of its R08-8 checks). This
# stub answers what a kernel that allows both answers, or what $LAB_PROBE
# says:
#   ok (or not set)  the yes line (with "audit", as since 0.10), exit 0
#   old              the yes line of 0.8/0.9 (without "audit"), exit 0
#   no               a kernel without fanotify, exit 1
#   short            a JSON line without the probe's fields, exit 0
#   twice            a line that names "ok" twice (no, then yes), exit 0
#   text             a line that is not JSON, exit 0
#   rc               the yes line, but exit 1
#   braces           a no with a reason made of braces, exit 1
#   $LAB_SD/probe.calls  one line per call
echo probe >> "${LAB_SD:?}/probe.calls"
case ${LAB_PROBE:-ok} in
  ok) echo '{"audit": true, "fanotify": true, "ok": true, "proc_events": true, "why": ""}' ;;
  old) echo '{"fanotify": true, "ok": true, "proc_events": true, "why": ""}' ;;
  no)
    echo '{"fanotify": false, "ok": false, "proc_events": true, "why": "fanotify: ENOSYS (this kernel does not have it)"}'
    exit 1 ;;
  short) echo '{"ok": true}' ;;
  twice) echo '{"ok": false, "ok": true, "proc_events": true, "fanotify": true, "why": ""}' ;;
  text) echo 'ok: the kernel can be watched' ;;
  rc)
    echo '{"fanotify": true, "ok": true, "proc_events": true, "why": ""}'
    exit 1 ;;
  braces)
    echo '{"fanotify": false, "ok": false, "proc_events": false, "why": "{{ 7 * 7 }} and {% raw %}"}'
    exit 1 ;;
  *) exit 2 ;;
esac
exit 0
