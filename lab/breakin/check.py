#!/usr/bin/python3 -I
"""check.py - LAB ONLY: reads what exec_watch_lab.py wrote and prints the answers.

Usage: check.py OUT_DIR N M
  N  requests to each web app in the main run (scenario.jsonl)
  M  requests to each web app while the watcher ran as a locked-down
     systemd service (svc.jsonl)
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


def is_lab(e):
    return e.get("unit", "").startswith("lab-webapp-")


def marks(head):
    for typ, hows in sorted(head.get("marks", {}).items()):
        print("   %-10s %s" % (typ, "; ".join("%s: %d" % (how, len(mps)) for how, mps in sorted(hows.items()))))
        for how, mps in hows.items():
            if how.startswith("FAILED"):
                print("              %s on %s" % (how, ", ".join(mps[:4])))


def bulk(ev, n, extra_true):
    """The n requests to each app: sh, id, uname, cat once per request."""
    lab = [e for e in ev if is_lab(e)]
    per = collections.Counter((e["unit"], base(e["exe"])) for e in lab)
    want = {"lab-webapp-root.service": {"dash": n, "id": n, "uname": n, "cat": n},
            "lab-webapp-www.service": {"dash": n, "id": n, "uname": n, "cat": n}}
    if extra_true:
        want["lab-webapp-www.service"]["true"] = extra_true
    seen_total = want_total = 0
    for unit in sorted(want):
        for prog, expected in sorted(want[unit].items()):
            got = per.get((unit, prog), 0)
            seen_total += min(got, expected)
            want_total += expected
            print("   %-26s %-6s seen %5d, at least %5d expected  %s"
                  % (unit, prog, got, expected, "ok" if got >= expected else "MISSED %d" % (expected - got)))
    return seen_total, want_total, lab


def quality(ev, lab):
    src = collections.Counter(e.get("src") for e in ev)
    how = collections.Counter(e.get("unit_how") for e in ev)
    argv = sum(1 for e in ev if e.get("argv"))
    only_loader = [e for e in ev if e.get("opened") and all(base(p).startswith("ld-") for p in e["opened"])]
    print("   WHICH program: path from fanotify %s; from /proc %d; not known %d; only the loader was seen: %d"
          % (pct(src.get("fan", 0), len(ev)), src.get("proc", 0), src.get("none", 0), len(only_loader)))
    for e in only_loader[:4]:
        print("       loader only: unit %s, /proc said %s, command line %s" % (e.get("unit"), e.get("now") or "?", e.get("argv")))
    print("   WHICH service: unit known for %s (read at once: %d, from its parent at the fork: %d, by walking up: %d)"
          % (pct(len(ev) - how.get("none", 0), len(ev)), how.get("direct", 0), how.get("cached", 0), how.get("parent", 0)))
    print("   the command line (best effort): read for %s" % pct(argv, len(ev)))
    wrong = [e for e in lab if e.get("src") == "fan" and e.get("now") and e["exe"] != e["now"]
             and e["now"] not in (e.get("opened") or [])]
    print("   for the web apps' programs: fanotify's path and /proc/<pid>/exe disagree in %d of %d" % (len(wrong), len(lab)))
    for e in wrong[:4]:
        print("       %s vs %s (opened %s)" % (e["exe"], e["now"], e.get("opened")))


def find(ev, what, test):
    hits = [e for e in ev if test(e)]
    if hits:
        e = hits[0]
        print("   %-34s FOUND x%d: unit %s, program %s (from %s; /proc said %s), opened %s, command line %s"
              % (what, len(hits), e.get("unit") or "?", e.get("exe") or "?", e.get("src"), e.get("now") or "?",
                 e.get("opened"), e.get("argv")))
    else:
        print("   %-34s NOT SEEN" % what)
    return bool(hits)


def memfd(e):
    return "memfd:" in (e.get("exe") or "") or "memfd:" in (e.get("now") or "") or (e.get("argv") or [""])[0] == "labmem"


def main():
    out_dir, n, m = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])

    # ---- the main run
    head, tail, ev = load(os.path.join(out_dir, "scenario.jsonl"))
    cnt = tail.get("count", {})
    print("-- which file systems could be watched (fanotify marks)")
    marks(head)
    print("-- counters of the watcher: %s" % json.dumps(cnt, sort_keys=True))
    print("-- the break-in: programs started by the two web apps")
    seen, want, lab = bulk(ev, n, 300)
    print("ANSWER 1 (does it see every program a web app starts?): %s" % pct(seen, want))
    print("-- what it knows about each program (%d execs in all)" % len(ev))
    quality(ev, lab)
    print("-- the harder cases")
    ok = 0
    ok += find(ev, "a program run from /tmp", lambda e: e["exe"].startswith("/tmp/lab-id"))
    ok += find(ev, "a program run from /dev/shm", lambda e: e["exe"].startswith("/dev/shm/lab-id"))
    ok += find(ev, "a script run from /tmp", lambda e: "/tmp/lab-s.sh" in (e.get("opened") or []) or e["exe"] == "/tmp/lab-s.sh")
    ok += find(ev, "a program run from memory (memfd)", memfd)
    ok += find(ev, "curl", lambda e: base(e["exe"]) == "curl" and is_lab(e))
    ok += find(ev, "wget", lambda e: base(e["exe"]) == "wget" and is_lab(e))
    ok += find(ev, "bash", lambda e: base(e["exe"]) == "bash" and is_lab(e))
    nested = [e for e in lab if e["unit"] == "lab-webapp-www.service" and base(e["exe"]) == "dash"]
    print("   %-34s %d shells seen for the www app (%d requests, 1 + 3 nested, 1 for the burst = %d expected)"
          % ("nested shells", len(nested), n, n + 5))
    ses = [e for e in ev if e.get("unit", "").startswith("session-") and base(e["exe"]) in ("id", "uname", "cat", "whoami")]
    print("   %-34s %s" % ("commands in an SSH login session",
                           ("seen %d, unit %s" % (len(ses), sorted({e["unit"] for e in ses}))) if ses else "NOT SEEN (or no sshd)"))
    print("ANSWER 2 (the harder cases): %d of 7 found" % ok)

    # ---- the watcher as a locked-down service
    shead, stail, sev = load(os.path.join(out_dir, "svc.jsonl"))
    print("-- the watcher as a locked-down systemd service (%d execs seen)" % len(sev))
    marks(shead)
    print("   counters: %s" % json.dumps(stail.get("count", {}), sort_keys=True))
    sseen, swant, slab = bulk(sev, m, 0)
    quality(sev, slab)
    sok = 0
    sok += find(sev, "a program run from /tmp", lambda e: "lab-id2" in e["exe"] and "/tmp/" in e["exe"] and "/var/tmp" not in e["exe"])
    sok += find(sev, "a program run from /dev/shm", lambda e: e["exe"].endswith("/dev/shm/lab-id2"))
    sok += find(sev, "a program run from /root", lambda e: e["exe"].endswith("/root/lab-id2"))
    sok += find(sev, "a program run from /var/tmp", lambda e: e["exe"].endswith("/var/tmp/lab-id2"))
    sok += find(sev, "a program run from memory (memfd)", memfd)
    print("ANSWER 3 (does a locked-down service see the same?): %s of the web apps' programs; %d of 5 harder cases"
          % (pct(sseen, swant), sok))

    # ---- load
    _lh, ltail, lev = load(os.path.join(out_dir, "load.jsonl"))
    trues = [e for e in lev if base(e["exe"]) == "true"]
    lc = ltail.get("count", {})
    print("-- load: 20000 short programs, four at a time")
    print("   seen %s; path from fanotify %s; unit read at once %s, from the parent %d; command line %s"
          % (pct(len(trues), 20000), pct(sum(1 for e in trues if e.get("src") == "fan"), len(trues)),
             pct(sum(1 for e in trues if e.get("unit_how") == "direct"), len(trues)),
             sum(1 for e in trues if e.get("unit_how") in ("cached", "parent")),
             pct(sum(1 for e in trues if e.get("argv")), len(trues))))
    print("   counters: %s" % json.dumps(lc, sort_keys=True))
    print("ANSWER 4 (under load): %s seen, %d event(s) lost by the kernel queues, at most %d process entries in memory"
          % (pct(len(trues), 20000), lc.get("fan_overflow", 0) + lc.get("nl_overflow", 0), lc.get("max_pids", 0)))

    # ---- doing nothing
    _h, itail, idle = load(os.path.join(out_dir, "idle.jsonl"))
    pairs = collections.Counter((e.get("unit") or "?", base(e["exe"])) for e in idle)
    print("-- 45 seconds of doing nothing: %d programs started, by %d (unit, program) pairs" % (len(idle), len(pairs)))
    for (unit, prog), c in pairs.most_common(12):
        print("   %5d  %-45s %s" % (c, unit, prog))
    lost = sum(t.get("count", {}).get(k, 0) for t in (tail, stail, ltail, itail) for k in ("fan_overflow", "nl_overflow"))
    print("ANSWER 5 (did the watcher lose events anywhere?): %s" % ("no" if lost == 0 else "YES: %d overflow(s)" % lost))
    return 0


if __name__ == "__main__":
    sys.exit(main())
