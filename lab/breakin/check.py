#!/usr/bin/python3 -I
"""check.py - LAB ONLY: reads what exec_watch_lab.py wrote and prints the answers.

Usage: check.py OUT_DIR N
"""
import collections
import json
import os
import sys


def load(path):
    head, tail, events = {}, {}, []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if "start" in rec:
                    head = rec
                elif "end" in rec:
                    tail = rec
                else:
                    events.append(rec)
    except OSError as exc:
        print("cannot read %s: %s" % (path, exc))
    return head, tail, events


def base(path):
    return os.path.basename(path.replace(" (deleted)", "")) if path else "?"


def pct(a, b):
    return "%d of %d (%.1f%%)" % (a, b, 100.0 * a / b) if b else "0 of 0"


def main():
    out_dir, n = sys.argv[1], int(sys.argv[2])
    head, tail, ev = load(os.path.join(out_dir, "scenario.jsonl"))
    cnt = tail.get("count", {})

    print("-- which file systems could be watched (fanotify marks)")
    for typ, hows in sorted(head.get("marks", {}).items()):
        print("   %-10s %s" % (typ, "; ".join("%s: %d" % (how, len(mps)) for how, mps in sorted(hows.items()))))
        for how, mps in hows.items():
            if how.startswith("FAILED"):
                print("              %s on %s" % (how, ", ".join(mps[:4])))

    print("-- counters of the watcher: %s" % json.dumps(cnt, sort_keys=True))

    lab = [e for e in ev if e.get("unit", "").startswith("lab-webapp-")]
    per = collections.Counter((e["unit"], base(e["exe"])) for e in lab)
    print("-- the break-in: programs started by the two web apps (%d events)" % len(lab))
    want = {
        "lab-webapp-root.service": {"dash": n, "id": n, "uname": n, "cat": n},
        "lab-webapp-www.service": {"dash": n, "id": n, "uname": n, "cat": n, "true": 300},
    }
    seen_total = want_total = 0
    for unit in sorted(want):
        for prog, expected in sorted(want[unit].items()):
            got = per.get((unit, prog), 0)
            seen_total += min(got, expected)
            want_total += expected
            print("   %-26s %-6s seen %5d, at least %5d expected  %s" % (unit, prog, got, expected, "ok" if got >= expected else "MISSED %d" % (expected - got)))
    print("ANSWER 1 (does it see every program a web app starts?): %s" % pct(seen_total, want_total))

    # every exec the kernel reported, whatever the unit
    src = collections.Counter(e.get("src") for e in ev)
    how = collections.Counter(e.get("unit_how") for e in ev)
    argv = sum(1 for e in ev if e.get("argv"))
    print("ANSWER 2 (does it know WHICH program?): path from fanotify %s; from /proc %d; not known %d"
          % (pct(src.get("fan", 0), len(ev)), src.get("proc", 0), src.get("none", 0)))
    print("ANSWER 3 (does it know WHICH service?): unit known for %s (read at once: %d, from its parent at the fork: %d, by walking up: %d)"
          % (pct(len(ev) - how.get("none", 0), len(ev)), how.get("direct", 0), how.get("cached", 0), how.get("parent", 0)))
    print("ANSWER 4 (the command line, best effort): read for %s" % pct(argv, len(ev)))
    lab_argv = sum(1 for e in lab if e.get("argv"))
    lab_fan = sum(1 for e in lab if e.get("src") == "fan")
    lab_unit_direct = sum(1 for e in lab if e.get("unit_how") == "direct")
    print("   for the web apps' own programs: path from fanotify %s; unit read at once %s; command line %s"
          % (pct(lab_fan, len(lab)), pct(lab_unit_direct, len(lab)), pct(lab_argv, len(lab))))

    print("-- the harder cases")

    def find(what, test):
        hits = [e for e in ev if test(e)]
        if hits:
            e = hits[0]
            print("   %-34s FOUND x%d: unit %s, program %s (from %s), opened %s, command line %s"
                  % (what, len(hits), e.get("unit") or "?", e.get("exe") or "?", e.get("src"), e.get("opened"), e.get("argv")))
        else:
            print("   %-34s NOT SEEN" % what)
        return bool(hits)

    ok = 0
    ok += find("a program run from /tmp", lambda e: e["exe"].startswith("/tmp/lab-id"))
    ok += find("a program run from /dev/shm", lambda e: e["exe"].startswith("/dev/shm/lab-id"))
    ok += find("a script run from /tmp", lambda e: "/tmp/lab-s.sh" in (e.get("opened") or []) or e["exe"] == "/tmp/lab-s.sh")
    ok += find("a program run from memory (memfd)", lambda e: "memfd:" in e["exe"] or (e.get("argv") or [""])[0] == "labmem")
    ok += find("curl", lambda e: base(e["exe"]) == "curl" and e.get("unit", "").startswith("lab-webapp-"))
    ok += find("wget", lambda e: base(e["exe"]) == "wget" and e.get("unit", "").startswith("lab-webapp-"))
    ok += find("bash", lambda e: base(e["exe"]) == "bash" and e.get("unit", "").startswith("lab-webapp-"))
    nested = [e for e in lab if e["unit"] == "lab-webapp-www.service" and base(e["exe"]) == "dash"]
    print("   %-34s %d shells seen for the www app (200 requests + 3 nested + 1 for the burst = %d expected)"
          % ("nested shells", len(nested), n + 4))
    ses = [e for e in ev if e.get("unit", "").startswith("session-") and base(e["exe"]) in ("id", "uname", "cat", "whoami")]
    print("   %-34s %s" % ("commands in an SSH login session",
                           ("seen %d, unit %s" % (len(ses), sorted({e["unit"] for e in ses}))) if ses else "NOT SEEN (or no sshd)"))
    print("ANSWER 5 (the harder cases): %d of 7 found" % ok)

    _h, itail, idle = load(os.path.join(out_dir, "idle.jsonl"))
    pairs = collections.Counter((e.get("unit") or "?", base(e["exe"])) for e in idle)
    print("-- 45 seconds of doing nothing: %d programs started, by %d (unit, program) pairs" % (len(idle), len(pairs)))
    for (unit, prog), c in pairs.most_common(15):
        print("   %5d  %-45s %s" % (c, unit, prog))
    print("   counters: %s" % json.dumps(itail.get("count", {}), sort_keys=True))
    lost = cnt.get("fan_overflow", 0) + cnt.get("nl_overflow", 0)
    print("ANSWER 6 (did the watcher lose events?): %s" % ("no" if lost == 0 else "YES: %d overflow(s)" % lost))
    return 0


if __name__ == "__main__":
    sys.exit(main())
