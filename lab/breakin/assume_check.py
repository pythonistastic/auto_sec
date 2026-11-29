#!/usr/bin/python3 -I
"""assume_check.py - LAB ONLY. Prints what round 4 found (lab/breakin/assume.sh).

Usage: assume_check.py OUT_DIR
It judges nothing by itself beyond a few yes/no lines: the lead reads it.
"""
import json
import os
import re
import sys

OUT = sys.argv[1]


def events(name):
    path = os.path.join(OUT, name)
    rows, start, end = [], {}, {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if "start" in rec:
                    start = rec
                elif "end" in rec:
                    end = rec
                else:
                    rows.append(rec)
    except OSError:
        return None, {}, {}
    return rows, start, end


def base(path):
    return (path or "?").rsplit("/", 1)[-1]


print("-- A. the watcher under each set of protections (20 requests x 4 programs, 3 special cases)")
for v in ("lab-w-plain", "lab-w-caps", "lab-w-strict", "lab-w-mdwe"):
    rows, start, end = events(v + ".jsonl")
    if rows is None:
        print("  %-13s NO OUTPUT (the service did not start or wrote nothing)" % v)
        continue
    app = [r for r in rows if r.get("unit") == "lab-webapp-root.service"]
    named = [r for r in app if r.get("exe") and not base(r["exe"]).startswith("ld-")]
    marks = start.get("marks", {})
    nmarks = sum(len(x) for kinds in marks.values() if isinstance(kinds, dict) for x in kinds.values())
    special = {"root": any(r.get("exe") == "/root/lab-a" for r in app),
               "tmp": any(r.get("exe") == "/tmp/lab-a" for r in app),
               "memfd": any("memfd" in (r.get("now") or "") for r in app)}
    argv = sum(1 for r in app if r.get("argv"))
    print("  %-13s execs %4d, of the web app %3d (named %3d, with command %3d); marks %d; special %s; counters %s"
          % (v, len(rows), len(app), len(named), argv, nmarks, special,
             {k: end.get("count", {}).get(k) for k in ("fan_overflow", "nl_overflow", "max_pids")}))

rows, start, end = events("cases.jsonl")
rows = rows or []
by_pid = {}
for r in rows:
    by_pid.setdefault(r.get("pid"), []).append(r)


def chain(rec, limit=8):
    """The parents of an exec, as far as the events know them."""
    out, pid, n = [], rec.get("ppid"), 0
    while pid and n < limit:
        recs = by_pid.get(pid)
        out.append("%s(%s)" % (base(recs[-1].get("exe")) if recs else "?", pid))
        if not recs:
            break
        pid = recs[-1].get("ppid")
        n += 1
    return " <- ".join(out) or "?"


def show(title, pick, limit=12):
    print("-- " + title)
    got = [r for r in rows if pick(r)]
    for r in got[:limit]:
        print("  unit=%-28s pid=%-7s ppid=%-7s exe=%-34s src=%-4s how=%-6s argv=%s"
              % (r.get("unit"), r.get("pid"), r.get("ppid"), r.get("exe"), r.get("src"), r.get("unit_how"),
                 " ".join(r.get("argv") or [])[:60]))
    if not got:
        print("  (nothing)")
    return got


show("C. a unit's own commands (lab-pre.service): which have parent 1?", lambda r: r.get("unit") == "lab-pre.service")
show("F. PrivateTmp service (lab-ptmp.service): the path of the program in its own /tmp",
     lambda r: r.get("unit") == "lab-ptmp.service")
show("F. transient units", lambda r: re.match(r"^(run-|lab-named)", r.get("unit") or "") is not None)
show("F. a file system mounted after the start (/mnt/lab-new/lab-n)",
     lambda r: "lab-n" in (r.get("exe") or "") or "lab-n" in (r.get("now") or ""))
cron = show("F. cron's job", lambda r: (r.get("unit") or "").startswith("cron") and base(r.get("exe")) in ("whoami", "dash", "sh", "bash"))
for r in cron[:3]:
    print("    parents of %s: %s" % (base(r.get("exe")), chain(r)))

print("-- D. the SSH session")
sess = {}
try:
    with open(os.path.join(OUT, "ssh-session.txt"), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                sess[k] = v
except OSError:
    pass
accepted = []
try:
    with open(os.path.join(OUT, "accepted.jsonl"), encoding="utf-8") as fh:
        accepted = [json.loads(x) for x in fh if x.strip()]
except (OSError, ValueError):
    pass
print("  session %s, LEADER=%s, service=%s, remote=%s, user=%s" % (
    sess.get("SESSION"), sess.get("LEADER"), sess.get("SERVICE"), sess.get("REMOTE_HOST"), sess.get("USER")))
print("  Accepted lines: %s" % [(a.get("pid"), a.get("exe"), a.get("ident")) for a in accepted])
if sess.get("LEADER"):
    print("  LEADER is the pid of an Accepted line: %s" % (sess["LEADER"] in [a.get("pid") for a in accepted]))
scope = "session-%s.scope" % sess.get("SESSION")
got = show("D. programs in %s" % scope, lambda r: r.get("unit") == scope, 20)
if got:
    print("    parents of the first one: %s" % chain(got[0]))
    kids = [r for r in rows if str(r.get("ppid")) == str(sess.get("LEADER"))]
    print("    execs whose parent is the LEADER: %s" % [(base(r.get("exe")), r.get("unit")) for r in kids[:6]])
    lead = by_pid.get(int(sess["LEADER"])) if (sess.get("LEADER") or "").isdigit() else None
    print("    execs of the LEADER itself: %s" % [(base(r.get("exe")), r.get("unit")) for r in (lead or [])])
other = [r for r in rows if base(r.get("exe")) in ("hostname", "uptime", "su", "sudo") and r.get("unit") != "lab-webapp-root.service"]
print("  su, sudo and what they ran: %s" % [(base(r.get("exe")), r.get("unit")) for r in other[:8]])
units = {}
for r in rows:
    units[r.get("unit")] = units.get(r.get("unit"), 0) + 1
print("-- units seen in the cases run: %s" % sorted(units.items(), key=lambda kv: -kv[1])[:25])
print("-- counters: %s" % end.get("count"))
sys.exit(0)
